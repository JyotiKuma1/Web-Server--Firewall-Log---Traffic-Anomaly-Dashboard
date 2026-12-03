"""Chunked ETL CLI pipeline, reconciliation assertions, and Parquet/CSV star-schema export."""

from __future__ import annotations

import json
import logging
import time
import uuid
from collections import Counter
from collections.abc import Iterator
from datetime import UTC, datetime
from itertools import islice
from pathlib import Path
from typing import Annotated, Any

import pandas as pd
import psycopg
import typer
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from src.config import ConfigurationError, Settings, load_settings
from src.etl.loader import (
    BatchResult,
    DatabaseLoadError,
    build_engine,
    compute_file_sha256,
    load_chunks_transactionally,
)
from src.etl.parsers import (
    FIREWALL_COLUMNS,
    FormatDetectionError,
    QuarantineWriter,
    detect_format,
    parse_firewall_lines,
    parse_web_lines,
)
from src.etl.reporting import evaluate_ground_truth, generate_reports
from src.etl.transformers import (
    make_ip_anonymizer,
    transform_firewall_chunk,
    transform_web_chunk,
)

logger = logging.getLogger(__name__)

app = typer.Typer(
    name="log-pipeline",
    help="Ingest web and firewall logs into PostgreSQL with reconciliation and exports.",
    no_args_is_help=False,
)


class ReconciliationError(Exception):
    """Raised when row-accounting conservation invariants fail."""


class QuarantineThresholdError(Exception):
    """Raised when malformed line ratio exceeds MAX_QUARANTINE_RATE."""


class _JsonBatchFormatter(logging.Formatter):
    """Structured JSON log formatter embedding run_id and batch_id when present."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for field in ("run_id", "batch_id", "chunk", "elapsed_ms"):
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


def configure_logging(level: str = "INFO") -> None:
    """Configure root logger for structured JSON pipeline logs."""
    root = logging.getLogger()
    numeric_level = getattr(logging, level.upper(), logging.INFO)
    root.setLevel(numeric_level)
    if not root.handlers:
        stream_handler = logging.StreamHandler()
        stream_handler.setFormatter(_JsonBatchFormatter())
        root.addHandler(stream_handler)
    else:
        for existing_handler in root.handlers:
            existing_handler.setFormatter(_JsonBatchFormatter())


def assert_reconciliation(
    *,
    total_lines_read: int,
    parsed_successfully: int,
    malformed_quarantined: int,
    rows_loaded: int,
    duplicates_skipped: int,
) -> None:
    """Enforce FR-20 conservation laws; raise ReconciliationError on mismatch."""
    if total_lines_read != parsed_successfully + malformed_quarantined:
        raise ReconciliationError(
            "Reconciliation mismatch (conservation 1): "
            f"lines_read={total_lines_read} != "
            f"parsed_ok={parsed_successfully} + quarantined={malformed_quarantined}"
        )
    if parsed_successfully != rows_loaded + duplicates_skipped:
        raise ReconciliationError(
            "Reconciliation mismatch (conservation 2): "
            f"parsed_ok={parsed_successfully} != "
            f"rows_loaded={rows_loaded} + duplicates_skipped={duplicates_skipped}"
        )


def _stream_file_chunks(
    *,
    input_path: Path,
    source_type: str,
    chunk_size: int,
    quarantine_writer: QuarantineWriter,
    anonymize_ip: bool,
    anonymize_mode: str,
    hmac_key: str,
    batch_id: str,
    run_id: str,
) -> Iterator[tuple[pd.DataFrame, int, int]]:
    """Yield transformed chunks from disk without loading full files into RAM."""
    occurrence_counts: Counter[bytes] = Counter()
    line_num = 0
    chunk_idx = 0
    header_checked = source_type != "firewall"

    with input_path.open("r", encoding="utf-8", errors="replace") as handle:
        while True:
            raw_slice = list(islice(handle, chunk_size))
            if not raw_slice:
                break
            chunk_idx += 1
            chunk_started = time.monotonic()
            numbered: list[tuple[int, str]] = []
            for raw_line in raw_slice:
                line_num += 1
                if not header_checked:
                    header_checked = True
                    cols = tuple(c.strip() for c in raw_line.strip().split(","))
                    if cols == FIREWALL_COLUMNS:
                        continue
                numbered.append((line_num, raw_line))

            if not numbered:
                continue

            if source_type == "web":
                parsed_df, lines_read, quarantined = parse_web_lines(
                    numbered, quarantine_writer=quarantine_writer
                )
                transformed_df = transform_web_chunk(
                    parsed_df,
                    occurrence_counts=occurrence_counts,
                    anonymize_ip=anonymize_ip,
                    anonymize_mode=anonymize_mode,
                    hmac_key=hmac_key,
                )
            else:
                parsed_df, lines_read, quarantined = parse_firewall_lines(
                    numbered, quarantine_writer=quarantine_writer, expect_header=False
                )
                transformed_df = transform_firewall_chunk(
                    parsed_df,
                    occurrence_counts=occurrence_counts,
                    anonymize_ip=anonymize_ip,
                    anonymize_mode=anonymize_mode,
                    hmac_key=hmac_key,
                )

            elapsed_ms = round((time.monotonic() - chunk_started) * 1000, 2)
            logger.info(
                "Processed chunk %d (%d lines, %d valid, %d quarantined)",
                chunk_idx,
                lines_read,
                len(transformed_df),
                quarantined,
                extra={
                    "run_id": run_id,
                    "batch_id": batch_id,
                    "chunk": chunk_idx,
                    "elapsed_ms": elapsed_ms,
                },
            )
            yield transformed_df, lines_read, quarantined


def _enforce_dt_utc(df: pd.DataFrame, cols: tuple[str, ...]) -> pd.DataFrame:
    result = df.copy()
    for col in cols:
        if col in result.columns:
            result[col] = pd.to_datetime(result[col], utc=True)
    return result


def export_star_schema(
    *,
    engine: Engine,
    settings: Settings,
    out_dir: Path = Path("data/processed"),
) -> dict[str, int]:
    """Export star-schema Parquet and CSV tables from PostgreSQL."""
    out_dir.mkdir(parents=True, exist_ok=True)
    counts: dict[str, int] = {}

    with engine.connect() as conn:
        fact_requests = pd.read_sql_query(
            text(
                """
                SELECT
                    id, batch_id, dedup_key, event_time, hour_bucket, day_of_week,
                    ip_address, method, raw_endpoint, endpoint_path, protocol,
                    status_code, status_category, bytes_sent, client_type
                FROM server_logs
                ORDER BY event_time, id
                """
            ),
            conn,
        )
        fact_requests = _enforce_dt_utc(fact_requests, ("event_time", "hour_bucket"))
        for col in (
            "batch_id",
            "dedup_key",
            "ip_address",
            "method",
            "raw_endpoint",
            "endpoint_path",
            "protocol",
        ):
            fact_requests[col] = fact_requests[col].astype("string")
        for col in ("status_category", "client_type"):
            fact_requests[col] = fact_requests[col].astype("category")

        fact_firewall = pd.read_sql_query(
            text(
                """
                SELECT
                    id, batch_id, dedup_key, event_time, hour_bucket,
                    src_ip, dst_ip, dst_port, protocol, action, rule_id, bytes_transferred
                FROM firewall_logs
                ORDER BY event_time, id
                """
            ),
            conn,
        )
        fact_firewall = _enforce_dt_utc(fact_firewall, ("event_time", "hour_bucket"))
        for col in ("batch_id", "dedup_key", "src_ip", "dst_ip", "protocol", "rule_id"):
            fact_firewall[col] = fact_firewall[col].astype("string")
        fact_firewall["action"] = fact_firewall["action"].astype("category")

        dim_ip = pd.read_sql_query(
            text("SELECT * FROM dim_ip_profiles ORDER BY total_requests DESC, ip_address"),
            conn,
        )
        dim_ip = _enforce_dt_utc(dim_ip, ("first_seen", "last_seen", "updated_at"))
        dim_ip["ip_address"] = dim_ip["ip_address"].astype("string")
        dim_ip["dominant_client_type"] = dim_ip["dominant_client_type"].astype("category")

        dim_endpoint = pd.read_sql_query(
            text("SELECT * FROM dim_endpoints ORDER BY total_requests DESC, endpoint_path"),
            conn,
        )
        dim_endpoint = _enforce_dt_utc(dim_endpoint, ("first_seen", "last_seen", "updated_at"))
        dim_endpoint["endpoint_path"] = dim_endpoint["endpoint_path"].astype("string")
        dim_endpoint["sensitivity_class"] = dim_endpoint["sensitivity_class"].astype("category")

        # Derive dim_date, dim_hour, dim_status deterministically from facts
        dim_date = pd.read_sql_query(
            text(
                """
                WITH all_dates AS (
                    SELECT DISTINCT (event_time AT TIME ZONE 'UTC')::date AS date_utc
                    FROM server_logs
                    UNION
                    SELECT DISTINCT (event_time AT TIME ZONE 'UTC')::date AS date_utc
                    FROM firewall_logs
                )
                SELECT
                    TO_CHAR(date_utc, 'YYYYMMDD')::integer AS date_key,
                    date_utc,
                    EXTRACT(YEAR FROM date_utc)::smallint AS year,
                    EXTRACT(MONTH FROM date_utc)::smallint AS month,
                    EXTRACT(DAY FROM date_utc)::smallint AS day,
                    (EXTRACT(ISODOW FROM date_utc)::smallint - 1) AS day_of_week,
                    (EXTRACT(ISODOW FROM date_utc) IN (6, 7)) AS is_weekend
                FROM all_dates
                ORDER BY date_utc
                """
            ),
            conn,
        )

        dim_hour = pd.read_sql_query(
            text(
                """
                WITH all_hours AS (
                    SELECT DISTINCT hour_bucket FROM server_logs
                    UNION
                    SELECT DISTINCT hour_bucket FROM firewall_logs
                )
                SELECT
                    TO_CHAR(hour_bucket AT TIME ZONE 'UTC', 'YYYYMMDDHH24') AS hour_key,
                    hour_bucket,
                    EXTRACT(HOUR FROM hour_bucket AT TIME ZONE 'UTC')::smallint AS hour_of_day,
                    (EXTRACT(ISODOW FROM hour_bucket AT TIME ZONE 'UTC')::smallint - 1)
                        AS day_of_week,
                    (EXTRACT(HOUR FROM hour_bucket AT TIME ZONE 'UTC') BETWEEN 9 AND 17)
                        AS is_business_hours
                FROM all_hours
                ORDER BY hour_bucket
                """
            ),
            conn,
        )
        dim_hour = _enforce_dt_utc(dim_hour, ("hour_bucket",))
        dim_hour["hour_key"] = dim_hour["hour_key"].astype("string")

        dim_status = pd.read_sql_query(
            text(
                """
                SELECT DISTINCT
                    status_code,
                    status_category,
                    (status_code >= 400) AS is_error,
                    (status_code >= 500) AS is_server_error
                FROM server_logs
                ORDER BY status_code
                """
            ),
            conn,
        )
        dim_status["status_category"] = dim_status["status_category"].astype("category")

        view_exists = conn.execute(
            text("SELECT to_regclass('public.vw_ip_threat_scorecard') IS NOT NULL")
        ).scalar_one()
        if view_exists:
            scorecard = pd.read_sql_query(text("SELECT * FROM vw_ip_threat_scorecard"), conn)
        else:
            scorecard = _compute_fallback_scorecard(conn, settings)

    tables: dict[str, pd.DataFrame] = {
        "fact_requests": fact_requests,
        "fact_firewall_events": fact_firewall,
        "dim_ip": dim_ip,
        "dim_endpoint": dim_endpoint,
        "dim_date": dim_date,
        "dim_hour": dim_hour,
        "dim_status": dim_status,
        "ip_threat_scorecard": scorecard,
    }
    for name, frame in tables.items():
        frame.to_parquet(out_dir / f"{name}.parquet", index=False)
        frame.to_csv(out_dir / f"{name}.csv", index=False)
        counts[name] = len(frame)
    return counts


def _compute_fallback_scorecard(conn: Any, settings: Settings) -> pd.DataFrame:
    """Compute scorecard from base tables when SQL views are not yet applied."""
    ts = settings.thresholds.threat_score
    w = ts.weights
    c = ts.normalization_caps
    b = ts.action_bands
    df = pd.read_sql_query(
        text(
            """
            WITH total_web AS (
                SELECT GREATEST(COUNT(*), 1)::double precision AS n FROM server_logs
            ),
            scan_404 AS (
                SELECT
                    ip_address,
                    COUNT(DISTINCT endpoint_path) FILTER (WHERE status_code = 404) AS distinct_404s
                FROM server_logs
                GROUP BY ip_address
            ),
            auth_fail AS (
                SELECT
                    ip_address,
                    COUNT(*) FILTER (WHERE status_code IN (401, 403)) AS auth_failures
                FROM server_logs
                GROUP BY ip_address
            ),
            fw_ports AS (
                SELECT
                    src_ip AS ip_address,
                    COUNT(DISTINCT dst_port) FILTER (WHERE action = 'DROP') AS dropped_ports
                FROM firewall_logs
                GROUP BY src_ip
            )
            SELECT
                p.ip_address,
                p.total_requests,
                p.dominant_client_type,
                COALESCE(a.auth_failures, 0) AS auth_failures,
                COALESCE(s.distinct_404s, 0) AS distinct_404s,
                COALESCE(f.dropped_ports, 0) AS dropped_ports,
                LEAST(100.0, ROUND((
                    100.0 * (
                        :w_bf * LEAST(1.0, COALESCE(a.auth_failures, 0)::double precision / :c_bf)
                        + :w_ds * LEAST(1.0, COALESCE(s.distinct_404s, 0)::double precision / :c_ds)
                        + :w_vol * LEAST(1.0, (100.0 * p.total_requests / tw.n) / :c_vol)
                        + :w_fw * LEAST(1.0, COALESCE(f.dropped_ports, 0)::double precision / :c_fw)
                    )
                )::numeric, 2))::double precision AS threat_score
            FROM dim_ip_profiles p
            CROSS JOIN total_web tw
            LEFT JOIN auth_fail a ON a.ip_address = p.ip_address
            LEFT JOIN scan_404 s ON s.ip_address = p.ip_address
            LEFT JOIN fw_ports f ON f.ip_address = p.ip_address
            ORDER BY threat_score DESC, p.ip_address
            """
        ),
        conn,
        params={
            "w_bf": w.brute_force,
            "w_ds": w.directory_scan,
            "w_vol": w.volumetric_share,
            "w_fw": w.firewall_drops,
            "c_bf": c.brute_force_failures,
            "c_ds": c.directory_scan_paths,
            "c_vol": c.volumetric_share_pct,
            "c_fw": c.firewall_drops,
        },
    )
    if df.empty:
        return df.assign(recommended_action=pd.Series(dtype="string"))
    scores = df["threat_score"].to_numpy()
    actions = [
        "Block IP Immediately"
        if sc >= b.block_min
        else "Apply Rate Limit"
        if sc >= b.rate_limit_min
        else "Monitor"
        if sc >= b.monitor_min
        else "Normal"
        for sc in scores
    ]
    return df.assign(
        ip_address=df["ip_address"].astype("string"),
        dominant_client_type=df["dominant_client_type"].astype("category"),
        recommended_action=pd.Series(actions, index=df.index, dtype="string"),
    )


def run_pipeline(
    *,
    inputs: list[Path],
    fmt: str = "auto",
    chunk_size: int | None = None,
    force: bool = False,
    anonymize_ip: bool = False,
    anonymize_mode: str = "hmac",
    export: bool = False,
    evaluate: Path | None = None,
    config_path: Path = Path("config/thresholds.yaml"),
    env_path: Path | None = Path(".env"),
    dry_run: bool = False,
    log_level: str | None = None,
    quarantine_dir: Path = Path("data/quarantine"),
    export_dir: Path = Path("data/processed"),
    reports_dir: Path = Path("reports"),
    reconciliation_hook: Any | None = None,
) -> tuple[list[BatchResult], int]:
    """Execute the full chunked ETL pipeline and return (results, exit_code)."""
    try:
        settings = load_settings(
            thresholds_path=config_path,
            env_path=env_path if (env_path is not None and env_path.is_file()) else None,
        )
    except ConfigurationError as exc:
        logger.error("Configuration error: %s", exc)
        return [], 6

    active_level = log_level or settings.etl.log_level
    configure_logging(active_level)

    active_chunk_size = chunk_size if chunk_size is not None else settings.etl.chunk_size
    if active_chunk_size <= 0:
        logger.error("chunk_size must be positive, got %d", active_chunk_size)
        return [], 2

    if not inputs and evaluate is None:
        logger.error("At least one --input file or --evaluate manifest is required.")
        return [], 2

    if evaluate is not None:
        if dry_run:
            logger.error("--evaluate cannot run in --dry-run mode without database views.")
            return [], 2
        if not evaluate.is_file():
            logger.error("Evaluation ground-truth file not found: %s", evaluate)
            return [], 2

    ip_redactor = None
    if anonymize_ip:
        try:
            ip_redactor = make_ip_anonymizer(anonymize_mode, settings.etl.anon_hmac_key)
        except ValueError as exc:
            logger.error("Invalid anonymization configuration: %s", exc)
            return [], 2

    run_id = str(uuid.uuid4())
    results: list[BatchResult] = []
    engine: Engine | None = None

    if not dry_run:
        try:
            engine = build_engine(settings)
            with engine.connect() as probe_conn:
                probe_conn.execute(text("SELECT 1"))
        except (SQLAlchemyError, psycopg.Error, OSError) as exc:
            logger.error("Database connection failure: %s", exc, extra={"run_id": run_id})
            return [], 5

    try:
        for input_path in inputs:
            if not input_path.is_file():
                logger.error(
                    "Input file missing or unreadable: %s",
                    input_path,
                    extra={"run_id": run_id},
                )
                return results, 3

            try:
                source_type = detect_format(input_path, fmt)
            except FormatDetectionError as exc:
                logger.error("Format detection error: %s", exc, extra={"run_id": run_id})
                return results, 2
            except OSError as exc:
                logger.error("Unable to read input file: %s", exc, extra={"run_id": run_id})
                return results, 3

            batch_id = str(uuid.uuid4())
            file_sha256 = compute_file_sha256(input_path)

            def _validate_batch_checks(
                *,
                total_lines_read: int,
                parsed_successfully: int,
                malformed_quarantined: int,
                rows_loaded: int,
                duplicates_skipped: int,
                _hook: Any = reconciliation_hook,
            ) -> None:
                if _hook is not None:
                    _hook(
                        total_lines_read=total_lines_read,
                        parsed_successfully=parsed_successfully,
                        malformed_quarantined=malformed_quarantined,
                        rows_loaded=rows_loaded,
                        duplicates_skipped=duplicates_skipped,
                    )
                assert_reconciliation(
                    total_lines_read=total_lines_read,
                    parsed_successfully=parsed_successfully,
                    malformed_quarantined=malformed_quarantined,
                    rows_loaded=rows_loaded,
                    duplicates_skipped=duplicates_skipped,
                )
                if total_lines_read > 0:
                    quar_rate = malformed_quarantined / float(total_lines_read)
                    if quar_rate > settings.etl.max_quarantine_rate:
                        raise QuarantineThresholdError(
                            f"Quarantine rate {quar_rate:.4f} exceeded max "
                            f"{settings.etl.max_quarantine_rate:.4f}"
                        )

            with QuarantineWriter(
                quarantine_dir,
                batch_id,
                source_type,
                ip_redactor=ip_redactor,
            ) as q_writer:
                chunk_iter = _stream_file_chunks(
                    input_path=input_path,
                    source_type=source_type,
                    chunk_size=active_chunk_size,
                    quarantine_writer=q_writer,
                    anonymize_ip=anonymize_ip,
                    anonymize_mode=anonymize_mode,
                    hmac_key=settings.etl.anon_hmac_key,
                    batch_id=batch_id,
                    run_id=run_id,
                )

                if dry_run:
                    t0 = time.monotonic()
                    tot_read = 0
                    tot_parsed = 0
                    tot_quar = 0
                    for chunk_df, c_read, c_quar in chunk_iter:
                        tot_read += c_read
                        tot_parsed += len(chunk_df)
                        tot_quar += c_quar
                    try:
                        _validate_batch_checks(
                            total_lines_read=tot_read,
                            parsed_successfully=tot_parsed,
                            malformed_quarantined=tot_quar,
                            rows_loaded=tot_parsed,
                            duplicates_skipped=0,
                        )
                    except ReconciliationError as exc:
                        logger.error(str(exc), extra={"run_id": run_id, "batch_id": batch_id})
                        return results, 4
                    except QuarantineThresholdError as exc:
                        logger.error(str(exc), extra={"run_id": run_id, "batch_id": batch_id})
                        return results, 7

                    results.append(
                        BatchResult(
                            batch_id=batch_id,
                            source_type=source_type,
                            source_file=str(input_path),
                            file_sha256=file_sha256,
                            status="DRY_RUN_OK",
                            total_lines_read=tot_read,
                            parsed_successfully=tot_parsed,
                            malformed_quarantined=tot_quar,
                            duplicates_skipped=0,
                            rows_loaded=tot_parsed,
                            execution_seconds=round(time.monotonic() - t0, 4),
                            anonymized=anonymize_ip,
                        )
                    )
                    continue

                assert engine is not None
                try:
                    batch_res = load_chunks_transactionally(
                        engine=engine,
                        settings=settings,
                        source_type=source_type,
                        source_file=input_path,
                        file_sha256=file_sha256,
                        chunks=chunk_iter,
                        batch_id=batch_id,
                        force=force,
                        anonymized=anonymize_ip,
                        reconciliation_hook=_validate_batch_checks,
                    )
                    results.append(batch_res)
                except DatabaseLoadError as exc:
                    cause = exc.__cause__
                    if (
                        isinstance(cause, ReconciliationError)
                        or "reconciliation" in str(exc).lower()
                    ):
                        logger.error(str(exc), extra={"run_id": run_id, "batch_id": batch_id})
                        return results, 4
                    if isinstance(cause, QuarantineThresholdError):
                        logger.error(str(exc), extra={"run_id": run_id, "batch_id": batch_id})
                        return results, 7
                    logger.error(
                        "Database load error: %s",
                        exc,
                        extra={"run_id": run_id, "batch_id": batch_id},
                    )
                    return results, 5

        if export and not dry_run and engine is not None:
            try:
                exported = export_star_schema(engine=engine, settings=settings, out_dir=export_dir)
                logger.info(
                    "Exported star-schema tables: %s",
                    exported,
                    extra={"run_id": run_id},
                )
            except (SQLAlchemyError, psycopg.Error, OSError) as exc:
                logger.error("Star-schema export failed: %s", exc, extra={"run_id": run_id})
                return results, 5

        if evaluate is not None and not dry_run and engine is not None:
            try:
                eval_res = evaluate_ground_truth(
                    engine=engine,
                    settings=settings,
                    ground_truth_path=evaluate,
                    reports_dir=reports_dir,
                    run_id=run_id,
                )
                logger.info(
                    "Evaluation complete: recall=%.4f precision=%.4f f1=%.4f json=%s md=%s",
                    eval_res.overall_recall,
                    eval_res.overall_precision,
                    eval_res.overall_f1,
                    eval_res.json_report_path,
                    eval_res.md_report_path,
                    extra={"run_id": run_id},
                )
            except (ValueError, json.JSONDecodeError) as exc:
                logger.error("Invalid ground-truth manifest: %s", exc, extra={"run_id": run_id})
                return results, 6
            except (SQLAlchemyError, psycopg.Error, OSError) as exc:
                logger.error("Evaluation failed: %s", exc, extra={"run_id": run_id})
                return results, 5
    except Exception as exc:  # pragma: no cover - unexpected safety net
        logger.exception("Unexpected internal error: %s", exc, extra={"run_id": run_id})
        return results, 1
    finally:
        if engine is not None:
            engine.dispose()

    return results, 0


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    input_paths: Annotated[
        list[Path] | None,
        typer.Option("--input", help="Input log file(s) to ingest."),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "--type", help="Input format: web, firewall, or auto."),
    ] = "auto",
    chunk_size: Annotated[
        int | None,
        typer.Option("--chunk-size", help="Lines per streaming chunk (default 50000)."),
    ] = None,
    force: Annotated[
        bool,
        typer.Option("--force", help="Force re-ingest of previously loaded files."),
    ] = False,
    anonymize_ip: Annotated[
        bool,
        typer.Option("--anonymize-ip", help="Pseudonymize or truncate IP addresses."),
    ] = False,
    anonymize_mode: Annotated[
        str,
        typer.Option("--anonymize-mode", help="IP anonymization mode: hmac or truncate."),
    ] = "hmac",
    export: Annotated[
        bool,
        typer.Option("--export", help="Export Parquet and CSV star-schema tables."),
    ] = False,
    evaluate: Annotated[
        Path | None,
        typer.Option(
            "--evaluate",
            help="Evaluate SQL detections against a ground_truth_incidents.json manifest.",
        ),
    ] = None,
    config: Annotated[
        Path,
        typer.Option("--config", help="Path to thresholds.yaml configuration."),
    ] = Path("config/thresholds.yaml"),
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Parse, validate, and reconcile without DB writes."),
    ] = False,
    log_level: Annotated[
        str | None,
        typer.Option("--log-level", help="Logging verbosity (INFO, DEBUG, WARNING, ERROR)."),
    ] = None,
) -> None:
    """Run the chunked web/firewall log ETL pipeline."""
    if ctx.invoked_subcommand is not None:
        return

    _, exit_code = run_pipeline(
        inputs=input_paths or [],
        fmt=fmt,
        chunk_size=chunk_size,
        force=force,
        anonymize_ip=anonymize_ip,
        anonymize_mode=anonymize_mode,
        export=export,
        evaluate=evaluate,
        config_path=config,
        dry_run=dry_run,
        log_level=log_level,
    )
    if exit_code != 0:
        raise typer.Exit(code=exit_code)


@app.command("report")
def report_command(
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", help="Directory for Markdown/CSV summary and mitigation files."),
    ] = Path("reports"),
    config: Annotated[
        Path,
        typer.Option("--config", help="Path to thresholds.yaml configuration."),
    ] = Path("config/thresholds.yaml"),
    aggregate_cidr: Annotated[
        bool,
        typer.Option(
            "--aggregate-cidr/--no-aggregate-cidr",
            help="Collapse >= N offending IPs sharing a /24 subnet into CIDR rules.",
        ),
    ] = True,
    cidr_min_ips: Annotated[
        int | None,
        typer.Option(
            "--cidr-min-ips",
            help="Override minimum offending IPs in a /24 subnet before CIDR aggregation.",
        ),
    ] = None,
    log_level: Annotated[
        str | None,
        typer.Option("--log-level", help="Logging verbosity (INFO, DEBUG, WARNING, ERROR)."),
    ] = None,
) -> None:
    """Export reconciled weekly anomaly summary (MD/CSV) and mitigation CSV."""
    try:
        settings = load_settings(
            thresholds_path=config,
            env_path=Path(".env") if Path(".env").is_file() else None,
        )
    except ConfigurationError as exc:
        logger.error("Configuration error: %s", exc)
        raise typer.Exit(code=6) from exc

    configure_logging(log_level or settings.etl.log_level)
    engine: Engine | None = None
    try:
        engine = build_engine(settings)
        bundle = generate_reports(
            engine=engine,
            settings=settings,
            out_dir=out_dir,
            aggregate_cidr=aggregate_cidr,
            cidr_min_ips=cidr_min_ips,
        )
        logger.info(
            "Reports generated: weekly_md=%s weekly_csv=%s mitigation_csv=%s rows=%d",
            bundle.weekly_md_path,
            bundle.weekly_csv_path,
            bundle.mitigation_csv_path,
            bundle.mitigation_row_count,
        )
    except (SQLAlchemyError, psycopg.Error, OSError) as exc:
        logger.error("Report generation failed: %s", exc)
        raise typer.Exit(code=5) from exc
    finally:
        if engine is not None:
            engine.dispose()


if __name__ == "__main__":
    app()
