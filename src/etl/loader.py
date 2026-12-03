"""Transactional PostgreSQL COPY loader, idempotency checks, and dimension refresh."""

from __future__ import annotations

import hashlib
import logging
import time
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine

from src.config import Settings

logger = logging.getLogger(__name__)

_WEB_DB_COLUMNS: tuple[str, ...] = (
    "batch_id",
    "dedup_key",
    "event_time",
    "hour_bucket",
    "day_of_week",
    "ip_address",
    "ident",
    "remote_user",
    "method",
    "raw_endpoint",
    "endpoint_path",
    "protocol",
    "status_code",
    "status_category",
    "bytes_sent",
    "referer",
    "user_agent",
    "client_type",
)

_FW_DB_COLUMNS: tuple[str, ...] = (
    "batch_id",
    "dedup_key",
    "event_time",
    "hour_bucket",
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
    "action",
    "rule_id",
    "bytes_transferred",
)


class DatabaseLoadError(Exception):
    """Raised when loading data into PostgreSQL fails."""


@dataclass(frozen=True)
class BatchResult:
    """Outcome and reconciliation counters of a single pipeline load."""

    batch_id: str
    source_type: str
    source_file: str
    file_sha256: str
    status: str
    total_lines_read: int
    parsed_successfully: int
    malformed_quarantined: int
    duplicates_skipped: int
    rows_loaded: int
    execution_seconds: float
    anonymized: bool
    error_message: str | None = None


def compute_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of an input file without loading it all into RAM."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_engine(settings: Settings, *, read_only: bool = False) -> Engine:
    """Create a SQLAlchemy 2.x engine backed by psycopg v3."""
    return create_engine(
        settings.database.sqlalchemy_url(read_only=read_only),
        pool_pre_ping=True,
    )


def upsert_config_thresholds(conn: Any, settings: Settings) -> None:
    """Upsert active YAML thresholds and config_hash into config_thresholds."""
    t = settings.thresholds
    conn.execute(
        text(
            """
            INSERT INTO config_thresholds (
                id,
                brute_force_window_minutes,
                brute_force_min_failures,
                directory_scan_window_minutes,
                directory_scan_min_distinct_404,
                volumetric_rolling_window_hours,
                volumetric_z_score_threshold,
                endpoint_min_requests,
                endpoint_warning_5xx_pct,
                endpoint_high_5xx_pct,
                port_scan_window_minutes,
                port_scan_min_distinct_ports,
                weight_brute_force,
                weight_directory_scan,
                weight_volumetric_share,
                weight_firewall_drops,
                cap_brute_force_failures,
                cap_directory_scan_paths,
                cap_volumetric_share_pct,
                cap_firewall_drops,
                band_block_min,
                band_rate_limit_min,
                band_monitor_min,
                config_hash,
                updated_at
            ) VALUES (
                1,
                :bf_win, :bf_min,
                :ds_win, :ds_min,
                :va_win, :va_z,
                :ep_min, :ep_warn, :ep_high,
                :ps_win, :ps_min,
                :w_bf, :w_ds, :w_vol, :w_fw,
                :c_bf, :c_ds, :c_vol, :c_fw,
                :b_block, :b_rate, :b_mon,
                :config_hash,
                NOW()
            )
            ON CONFLICT (id) DO UPDATE SET
                brute_force_window_minutes = EXCLUDED.brute_force_window_minutes,
                brute_force_min_failures = EXCLUDED.brute_force_min_failures,
                directory_scan_window_minutes = EXCLUDED.directory_scan_window_minutes,
                directory_scan_min_distinct_404 = EXCLUDED.directory_scan_min_distinct_404,
                volumetric_rolling_window_hours = EXCLUDED.volumetric_rolling_window_hours,
                volumetric_z_score_threshold = EXCLUDED.volumetric_z_score_threshold,
                endpoint_min_requests = EXCLUDED.endpoint_min_requests,
                endpoint_warning_5xx_pct = EXCLUDED.endpoint_warning_5xx_pct,
                endpoint_high_5xx_pct = EXCLUDED.endpoint_high_5xx_pct,
                port_scan_window_minutes = EXCLUDED.port_scan_window_minutes,
                port_scan_min_distinct_ports = EXCLUDED.port_scan_min_distinct_ports,
                weight_brute_force = EXCLUDED.weight_brute_force,
                weight_directory_scan = EXCLUDED.weight_directory_scan,
                weight_volumetric_share = EXCLUDED.weight_volumetric_share,
                weight_firewall_drops = EXCLUDED.weight_firewall_drops,
                cap_brute_force_failures = EXCLUDED.cap_brute_force_failures,
                cap_directory_scan_paths = EXCLUDED.cap_directory_scan_paths,
                cap_volumetric_share_pct = EXCLUDED.cap_volumetric_share_pct,
                cap_firewall_drops = EXCLUDED.cap_firewall_drops,
                band_block_min = EXCLUDED.band_block_min,
                band_rate_limit_min = EXCLUDED.band_rate_limit_min,
                band_monitor_min = EXCLUDED.band_monitor_min,
                config_hash = EXCLUDED.config_hash,
                updated_at = NOW()
            """
        ),
        {
            "bf_win": t.brute_force.window_minutes,
            "bf_min": t.brute_force.min_failures,
            "ds_win": t.directory_scan.window_minutes,
            "ds_min": t.directory_scan.min_distinct_404_paths,
            "va_win": t.volumetric_anomaly.rolling_window_hours,
            "va_z": t.volumetric_anomaly.z_score_threshold,
            "ep_min": t.endpoint_reliability.min_requests,
            "ep_warn": t.endpoint_reliability.warning_5xx_pct,
            "ep_high": t.endpoint_reliability.high_5xx_pct,
            "ps_win": t.port_scan.window_minutes,
            "ps_min": t.port_scan.min_distinct_dropped_ports,
            "w_bf": t.threat_score.weights.brute_force,
            "w_ds": t.threat_score.weights.directory_scan,
            "w_vol": t.threat_score.weights.volumetric_share,
            "w_fw": t.threat_score.weights.firewall_drops,
            "c_bf": t.threat_score.normalization_caps.brute_force_failures,
            "c_ds": t.threat_score.normalization_caps.directory_scan_paths,
            "c_vol": t.threat_score.normalization_caps.volumetric_share_pct,
            "c_fw": t.threat_score.normalization_caps.firewall_drops,
            "b_block": t.threat_score.action_bands.block_min,
            "b_rate": t.threat_score.action_bands.rate_limit_min,
            "b_mon": t.threat_score.action_bands.monitor_min,
            "config_hash": settings.config_hash,
        },
    )


def refresh_dimensions(conn: Any) -> None:
    """Recompute dim_endpoints and dim_ip_profiles from current warehouse facts."""
    conn.execute(text("TRUNCATE TABLE dim_endpoints, dim_ip_profiles"))

    conn.execute(
        text(
            """
            INSERT INTO dim_endpoints (
                endpoint_path,
                sensitivity_class,
                first_seen,
                last_seen,
                total_requests,
                updated_at
            )
            SELECT
                endpoint_path,
                CASE
                    WHEN endpoint_path ~* (
                        '(\\.env|\\.git|wp-admin|wp-login|phpmyadmin|\\.bak|\\.sql|'
                        'passwd|actuator|server-status|phpinfo|\\.htaccess|\\.aws|\\.ssh|'
                        'xmlrpc|cgi-bin|swagger|eval-stdin|secrets|oldsitedb)'
                    )
                        THEN 'sensitive_probe_target'
                    WHEN endpoint_path ~* '^/(api/)?(login|auth|logout|oauth|token)(/|$)'
                        THEN 'auth'
                    WHEN endpoint_path ~* '^/(admin|administrator|console|manager)(/|$)'
                        THEN 'admin'
                    WHEN endpoint_path LIKE '/api/%'
                        THEN 'api'
                    WHEN endpoint_path LIKE '/static/%'
                        OR endpoint_path ~* '\\.(css|js|png|jpg|jpeg|gif|svg|ico|woff2?|map)$'
                        THEN 'static'
                    ELSE 'public'
                END AS sensitivity_class,
                MIN(event_time) AS first_seen,
                MAX(event_time) AS last_seen,
                COUNT(*) AS total_requests,
                NOW() AS updated_at
            FROM server_logs
            GROUP BY endpoint_path
            """
        )
    )

    conn.execute(
        text(
            """
            WITH ip_agg AS (
                SELECT
                    ip_address,
                    MIN(event_time) AS first_seen,
                    MAX(event_time) AS last_seen,
                    COUNT(*) AS total_requests,
                    COALESCE(SUM(bytes_sent), 0) AS total_bytes,
                    COUNT(*) FILTER (WHERE status_code BETWEEN 400 AND 499) AS error_4xx_count,
                    COUNT(*) FILTER (WHERE status_code BETWEEN 500 AND 599) AS error_5xx_count
                FROM server_logs
                GROUP BY ip_address
            ),
            dominant_ua AS (
                SELECT DISTINCT ON (ip_address)
                    ip_address,
                    client_type
                FROM (
                    SELECT
                        ip_address,
                        client_type,
                        COUNT(*) AS ct_count
                    FROM server_logs
                    GROUP BY ip_address, client_type
                ) ranked
                ORDER BY ip_address, ct_count DESC, client_type ASC
            ),
            fw_drops AS (
                SELECT
                    src_ip AS ip_address,
                    COUNT(*) FILTER (WHERE action = 'DROP') AS firewall_drop_count
                FROM firewall_logs
                GROUP BY src_ip
            )
            INSERT INTO dim_ip_profiles (
                ip_address,
                first_seen,
                last_seen,
                total_requests,
                total_bytes,
                error_4xx_count,
                error_5xx_count,
                dominant_client_type,
                firewall_drop_count,
                updated_at
            )
            SELECT
                a.ip_address,
                a.first_seen,
                a.last_seen,
                a.total_requests,
                a.total_bytes,
                a.error_4xx_count,
                a.error_5xx_count,
                d.client_type AS dominant_client_type,
                COALESCE(f.firewall_drop_count, 0) AS firewall_drop_count,
                NOW() AS updated_at
            FROM ip_agg a
            JOIN dominant_ua d ON d.ip_address = a.ip_address
            LEFT JOIN fw_drops f ON f.ip_address = a.ip_address
            """
        )
    )


def _record_audit_batch(engine: Engine, result: BatchResult) -> None:
    """Persist a terminal batch audit entry (SKIPPED or FAILED) in its own transaction."""
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                INSERT INTO ingestion_batches (
                    batch_id,
                    source_type,
                    source_file,
                    file_sha256,
                    config_hash,
                    status,
                    total_lines_read,
                    parsed_successfully,
                    malformed_quarantined,
                    duplicates_skipped,
                    rows_loaded,
                    execution_seconds,
                    anonymized,
                    error_message,
                    started_at,
                    finished_at
                ) VALUES (
                    :batch_id,
                    :source_type,
                    :source_file,
                    :file_sha256,
                    :config_hash,
                    :status,
                    :total_lines_read,
                    :parsed_successfully,
                    :malformed_quarantined,
                    :duplicates_skipped,
                    :rows_loaded,
                    :execution_seconds,
                    :anonymized,
                    :error_message,
                    NOW(),
                    NOW()
                )
                ON CONFLICT (batch_id) DO UPDATE SET
                    status = EXCLUDED.status,
                    total_lines_read = EXCLUDED.total_lines_read,
                    parsed_successfully = EXCLUDED.parsed_successfully,
                    malformed_quarantined = EXCLUDED.malformed_quarantined,
                    duplicates_skipped = EXCLUDED.duplicates_skipped,
                    rows_loaded = EXCLUDED.rows_loaded,
                    execution_seconds = EXCLUDED.execution_seconds,
                    error_message = EXCLUDED.error_message,
                    finished_at = NOW()
                """
            ),
            {
                "batch_id": result.batch_id,
                "source_type": result.source_type,
                "source_file": result.source_file,
                "file_sha256": result.file_sha256,
                "config_hash": "",
                "status": result.status,
                "total_lines_read": result.total_lines_read,
                "parsed_successfully": result.parsed_successfully,
                "malformed_quarantined": result.malformed_quarantined,
                "duplicates_skipped": result.duplicates_skipped,
                "rows_loaded": result.rows_loaded,
                "execution_seconds": result.execution_seconds,
                "anonymized": result.anonymized,
                "error_message": result.error_message,
            },
        )


def _copy_chunk_to_table(
    raw_cursor: Any,
    chunk_df: pd.DataFrame,
    *,
    batch_id: str,
    target_table: str,
    columns: tuple[str, ...],
) -> tuple[int, int]:
    """COPY one transformed chunk to temp staging table and upsert with ON CONFLICT DO NOTHING."""
    if chunk_df.empty:
        return 0, 0

    stage_name = f"tmp_stage_{target_table}"
    col_list = ", ".join(columns)
    raw_cursor.execute(
        f"CREATE TEMP TABLE IF NOT EXISTS {stage_name} ON COMMIT DROP AS "
        f"SELECT {col_list} FROM {target_table} WITH NO DATA"
    )
    raw_cursor.execute(f"TRUNCATE TABLE {stage_name}")

    chunk_len = len(chunk_df)
    batch_col = [batch_id] * chunk_len
    col_arrays: list[list[Any]] = [batch_col]
    for col_name in columns[1:]:
        series = chunk_df[col_name]
        if isinstance(series.dtype, pd.DatetimeTZDtype):
            col_arrays.append(series.dt.to_pydatetime().tolist())
        else:
            col_arrays.append(series.tolist())

    with raw_cursor.copy(f"COPY {stage_name} ({col_list}) FROM STDIN") as copy:
        for row_tuple in zip(*col_arrays, strict=True):
            copy.write_row(row_tuple)

    raw_cursor.execute(
        f"INSERT INTO {target_table} ({col_list}) "
        f"SELECT {col_list} FROM {stage_name} "
        "ON CONFLICT (dedup_key) DO NOTHING"
    )
    inserted = int(raw_cursor.rowcount) if raw_cursor.rowcount is not None else 0
    duplicates = chunk_len - inserted
    return inserted, duplicates


def load_chunks_transactionally(
    *,
    engine: Engine,
    settings: Settings,
    source_type: str,
    source_file: Path,
    file_sha256: str,
    chunks: Iterable[tuple[pd.DataFrame, int, int]],
    batch_id: str | None = None,
    force: bool = False,
    anonymized: bool = False,
    reconciliation_hook: Any | None = None,
) -> BatchResult:
    """Load transformed chunks into PostgreSQL atomically with idempotency and audit."""
    if source_type not in ("web", "firewall"):
        raise ValueError(f"Unsupported source_type: {source_type!r}")

    active_batch_id = batch_id or str(uuid.uuid4())
    started_monotonic = time.monotonic()
    started_at = datetime.now(UTC)

    # Check SHA-256 idempotency before streaming file chunks.
    with engine.connect() as check_conn:
        existing_rows = check_conn.execute(
            text(
                """
                SELECT batch_id
                FROM ingestion_batches
                WHERE file_sha256 = :sha
                  AND source_type = :source_type
                  AND status = 'SUCCESS'
                """
            ),
            {"sha": file_sha256, "source_type": source_type},
        ).fetchall()

    if existing_rows and not force:
        elapsed = round(time.monotonic() - started_monotonic, 4)
        skipped = BatchResult(
            batch_id=active_batch_id,
            source_type=source_type,
            source_file=str(source_file),
            file_sha256=file_sha256,
            status="SKIPPED_ALREADY_LOADED",
            total_lines_read=0,
            parsed_successfully=0,
            malformed_quarantined=0,
            duplicates_skipped=0,
            rows_loaded=0,
            execution_seconds=elapsed,
            anonymized=anonymized,
        )
        _record_audit_batch(engine, skipped)
        logger.info(
            "Batch %s skipped (%s already loaded)",
            active_batch_id,
            source_file,
            extra={"batch_id": active_batch_id},
        )
        return skipped

    target_table = "server_logs" if source_type == "web" else "firewall_logs"
    columns = _WEB_DB_COLUMNS if source_type == "web" else _FW_DB_COLUMNS

    total_lines_read = 0
    parsed_successfully = 0
    malformed_quarantined = 0
    duplicates_skipped = 0
    rows_loaded = 0

    try:
        with engine.begin() as conn:
            upsert_config_thresholds(conn, settings)

            if force and existing_rows:
                prior_ids = [r[0] for r in existing_rows]
                conn.execute(
                    text(f"DELETE FROM {target_table} WHERE batch_id = ANY(:ids)"),
                    {"ids": prior_ids},
                )

            conn.execute(
                text(
                    """
                    INSERT INTO ingestion_batches (
                        batch_id,
                        source_type,
                        source_file,
                        file_sha256,
                        config_hash,
                        status,
                        anonymized,
                        started_at
                    ) VALUES (
                        :batch_id,
                        :source_type,
                        :source_file,
                        :file_sha256,
                        :config_hash,
                        'RUNNING',
                        :anonymized,
                        :started_at
                    )
                    """
                ),
                {
                    "batch_id": active_batch_id,
                    "source_type": source_type,
                    "source_file": str(source_file),
                    "file_sha256": file_sha256,
                    "config_hash": settings.config_hash,
                    "anonymized": anonymized,
                    "started_at": started_at,
                },
            )

            raw_conn = conn.connection.driver_connection
            if raw_conn is None:
                raise DatabaseLoadError("Underlying psycopg connection is unavailable.")

            with raw_conn.cursor() as raw_cursor:
                for chunk_df, chunk_lines, chunk_quarantined in chunks:
                    total_lines_read += chunk_lines
                    malformed_quarantined += chunk_quarantined
                    parsed_successfully += len(chunk_df)

                    inserted, dups = _copy_chunk_to_table(
                        raw_cursor,
                        chunk_df,
                        batch_id=active_batch_id,
                        target_table=target_table,
                        columns=columns,
                    )
                    rows_loaded += inserted
                    duplicates_skipped += dups

            if reconciliation_hook is not None:
                reconciliation_hook(
                    total_lines_read=total_lines_read,
                    parsed_successfully=parsed_successfully,
                    malformed_quarantined=malformed_quarantined,
                    rows_loaded=rows_loaded,
                    duplicates_skipped=duplicates_skipped,
                )

            refresh_dimensions(conn)

            elapsed = round(time.monotonic() - started_monotonic, 4)
            conn.execute(
                text(
                    """
                    UPDATE ingestion_batches
                    SET
                        status = 'SUCCESS',
                        total_lines_read = :total_lines_read,
                        parsed_successfully = :parsed_successfully,
                        malformed_quarantined = :malformed_quarantined,
                        duplicates_skipped = :duplicates_skipped,
                        rows_loaded = :rows_loaded,
                        execution_seconds = :execution_seconds,
                        finished_at = NOW()
                    WHERE batch_id = :batch_id
                    """
                ),
                {
                    "batch_id": active_batch_id,
                    "total_lines_read": total_lines_read,
                    "parsed_successfully": parsed_successfully,
                    "malformed_quarantined": malformed_quarantined,
                    "duplicates_skipped": duplicates_skipped,
                    "rows_loaded": rows_loaded,
                    "execution_seconds": elapsed,
                },
            )
    except Exception as exc:
        elapsed = round(time.monotonic() - started_monotonic, 4)
        status = "FAILED_RECONCILIATION" if "reconciliation" in str(exc).lower() else "FAILED"
        failed_result = BatchResult(
            batch_id=active_batch_id,
            source_type=source_type,
            source_file=str(source_file),
            file_sha256=file_sha256,
            status=status,
            total_lines_read=total_lines_read,
            parsed_successfully=parsed_successfully,
            malformed_quarantined=malformed_quarantined,
            duplicates_skipped=duplicates_skipped,
            rows_loaded=0,
            execution_seconds=elapsed,
            anonymized=anonymized,
            error_message=str(exc)[:500],
        )
        try:
            _record_audit_batch(engine, failed_result)
        except Exception:  # pragma: no cover - defensive when DB itself is offline
            logger.exception("Unable to record FAILED batch audit row for %s", active_batch_id)
        raise DatabaseLoadError(str(exc)) from exc

    return BatchResult(
        batch_id=active_batch_id,
        source_type=source_type,
        source_file=str(source_file),
        file_sha256=file_sha256,
        status="SUCCESS",
        total_lines_read=total_lines_read,
        parsed_successfully=parsed_successfully,
        malformed_quarantined=malformed_quarantined,
        duplicates_skipped=duplicates_skipped,
        rows_loaded=rows_loaded,
        execution_seconds=elapsed,
        anonymized=anonymized,
    )
