"""Tests for chunked ETL CLI pipeline, reconciliation laws, exit codes, and exports."""

from __future__ import annotations

import logging
import os
import time
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
import psutil
import psycopg
import pytest
from sqlalchemy import text
from src.etl.loader import build_engine
from src.etl.parsers import parse_web_lines
from src.etl.run_pipeline import (
    ReconciliationError,
    app,
    assert_reconciliation,
    run_pipeline,
)
from src.etl.transformers import transform_web_chunk
from typer.testing import CliRunner


def test_assert_reconciliation_enforces_conservation_laws() -> None:
    assert_reconciliation(
        total_lines_read=100,
        parsed_successfully=95,
        malformed_quarantined=5,
        rows_loaded=90,
        duplicates_skipped=5,
    )

    with pytest.raises(ReconciliationError, match="conservation 1"):
        assert_reconciliation(
            total_lines_read=100,
            parsed_successfully=94,
            malformed_quarantined=5,
            rows_loaded=94,
            duplicates_skipped=0,
        )

    with pytest.raises(ReconciliationError, match="conservation 2"):
        assert_reconciliation(
            total_lines_read=100,
            parsed_successfully=95,
            malformed_quarantined=5,
            rows_loaded=90,
            duplicates_skipped=4,
        )


def test_cli_exit_codes_dry_run_and_structured_logging(
    repo_root: Path,
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    runner = CliRunner()

    # Exit code 2: missing --input
    res_no_input = runner.invoke(app, ["--dry-run"])
    assert res_no_input.exit_code == 2

    # Exit code 3: missing input file
    res_missing = runner.invoke(app, ["--input", str(tmp_path / "does_not_exist.log"), "--dry-run"])
    assert res_missing.exit_code == 3

    # Exit code 6: invalid config YAML
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("bad_key: 1\n", encoding="utf-8")
    sample_web = tmp_path / "web.log"
    sample_web.write_text(
        "198.51.100.1 - - [01/Oct/2026:12:00:00 +0000] "
        '"GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )
    res_bad_cfg = runner.invoke(
        app, ["--input", str(sample_web), "--config", str(bad_cfg), "--dry-run"]
    )
    assert res_bad_cfg.exit_code == 6

    # Exit code 2: ambiguous/mixed input format
    mixed = tmp_path / "mixed.log"
    mixed.write_text(
        '198.51.100.1 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n'
        "2026-10-01T12:00:00Z,198.51.100.1,10.0.0.1,443,TCP,ALLOW,R1,512\n",
        encoding="utf-8",
    )
    res_mixed = runner.invoke(
        app,
        [
            "--input",
            str(mixed),
            "--config",
            str(repo_root / "config" / "thresholds.yaml"),
            "--dry-run",
        ],
    )
    assert res_mixed.exit_code == 2

    # Exit code 7: quarantine rate > MAX_QUARANTINE_RATE
    bad_rate_file = tmp_path / "mostly_bad.log"
    bad_rate_file.write_text(
        '198.51.100.1 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 100 "-" "UA"\n'
        "MALFORMED_1\n"
        "MALFORMED_2\n",
        encoding="utf-8",
    )
    res_qrate = runner.invoke(
        app,
        [
            "--input",
            str(bad_rate_file),
            "--format",
            "web",
            "--config",
            str(repo_root / "config" / "thresholds.yaml"),
            "--dry-run",
        ],
    )
    assert res_qrate.exit_code == 7

    # Exit code 0: valid dry-run + structured batch_id log record
    caplog.set_level(logging.INFO)
    results, code = run_pipeline(
        inputs=[sample_web],
        fmt="auto",
        chunk_size=1,
        config_path=repo_root / "config" / "thresholds.yaml",
        env_path=None,
        dry_run=True,
        quarantine_dir=tmp_path / "q",
    )
    assert code == 0
    assert len(results) == 1
    assert results[0].status == "DRY_RUN_OK"
    assert results[0].rows_loaded == 1
    assert any(hasattr(rec, "batch_id") for rec in caplog.records)


def test_dry_run_reconciliation_hook_exit_4(repo_root: Path, tmp_path: Path) -> None:
    sample_web = tmp_path / "web.log"
    sample_web.write_text(
        "198.51.100.1 - - [01/Oct/2026:12:00:00 +0000] "
        '"GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n',
        encoding="utf-8",
    )

    def _break_reconciliation(**kwargs: Any) -> None:
        assert_reconciliation(
            total_lines_read=kwargs["total_lines_read"] + 1,
            parsed_successfully=kwargs["parsed_successfully"],
            malformed_quarantined=kwargs["malformed_quarantined"],
            rows_loaded=kwargs["rows_loaded"],
            duplicates_skipped=kwargs["duplicates_skipped"],
        )

    _, code = run_pipeline(
        inputs=[sample_web],
        config_path=repo_root / "config" / "thresholds.yaml",
        env_path=None,
        dry_run=True,
        quarantine_dir=tmp_path / "q",
        reconciliation_hook=_break_reconciliation,
    )
    assert code == 4


@pytest.mark.db
def test_pipeline_db_ingest_export_and_reconciliation_rollback(
    repo_root: Path, tmp_path: Path
) -> None:
    from src.config import load_settings

    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    engine = build_engine(settings)
    with engine.begin() as conn:
        conn.exec_driver_sql(schema_sql)
        conn.execute(
            text(
                "TRUNCATE TABLE server_logs, firewall_logs, ingestion_batches, "
                "dim_endpoints, dim_ip_profiles RESTART IDENTITY CASCADE"
            )
        )

    web_file = tmp_path / "access.log"
    web_file.write_text(
        "198.51.100.10 - - [01/Oct/2026:12:00:00 +0000] "
        '"GET / HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n'
        "198.51.100.11 - - [01/Oct/2026:13:00:00 +0000] "
        '"POST /api/login HTTP/1.1" 401 64 "-" "curl/8"\n',
        encoding="utf-8",
    )
    fw_file = tmp_path / "firewall.csv"
    fw_file.write_text(
        "event_time,src_ip,dst_ip,dst_port,protocol,action,rule_id,bytes_transferred\n"
        "2026-10-01T12:00:00Z,198.51.100.11,10.0.0.1,22,TCP,DROP,R1,64\n",
        encoding="utf-8",
    )

    export_dir = tmp_path / "processed"
    results, code = run_pipeline(
        inputs=[web_file, fw_file],
        fmt="auto",
        chunk_size=1,
        export=True,
        config_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env",
        quarantine_dir=tmp_path / "quarantine",
        export_dir=export_dir,
    )
    assert code == 0
    assert [r.rows_loaded for r in results] == [2, 1]

    expected_tables = [
        "fact_requests",
        "fact_firewall_events",
        "dim_ip",
        "dim_endpoint",
        "dim_date",
        "dim_hour",
        "dim_status",
        "ip_threat_scorecard",
    ]
    for tbl in expected_tables:
        pq = export_dir / f"{tbl}.parquet"
        csv_f = export_dir / f"{tbl}.csv"
        assert pq.is_file()
        assert csv_f.is_file()

    fact_req = pd.read_parquet(export_dir / "fact_requests.parquet")
    assert len(fact_req) == 2
    assert isinstance(fact_req["event_time"].dtype, pd.DatetimeTZDtype)
    assert str(fact_req["event_time"].dtype.tz) == "UTC"

    # Reconciliation failure in DB mode rolls back and returns exit code 4
    web_file_2 = tmp_path / "access2.log"
    web_file_2.write_text(
        '198.51.100.12 - - [01/Oct/2026:14:00:00 +0000] "GET /new HTTP/1.1" 200 10 "-" "UA"\n',
        encoding="utf-8",
    )

    def _force_mismatch(**kwargs: Any) -> None:
        raise ReconciliationError("Reconciliation forced failure")

    _, fail_code = run_pipeline(
        inputs=[web_file_2],
        config_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env",
        quarantine_dir=tmp_path / "quarantine",
        reconciliation_hook=_force_mismatch,
    )
    assert fail_code == 4

    with engine.connect() as conn:
        count_web = conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one()
        failed_batch = conn.execute(
            text("SELECT status FROM ingestion_batches WHERE status = 'FAILED_RECONCILIATION'")
        ).fetchone()
        assert count_web == 2
        assert failed_batch is not None
    engine.dispose()


def test_cli_validation_error_branches(repo_root: Path, tmp_path: Path) -> None:
    runner = CliRunner()

    res_chunk = runner.invoke(
        app,
        [
            "--chunk-size",
            "0",
            "--dry-run",
            "--config",
            str(repo_root / "config" / "thresholds.yaml"),
        ],
    )
    assert res_chunk.exit_code == 2

    sample_web = tmp_path / "web.log"
    sample_web.write_text(
        '198.51.100.1 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 10 "-" "UA"\n',
        encoding="utf-8",
    )
    res_anon = runner.invoke(
        app,
        [
            "--input",
            str(sample_web),
            "--anonymize-ip",
            "--anonymize-mode",
            "unknown_mode",
            "--dry-run",
            "--config",
            str(repo_root / "config" / "thresholds.yaml"),
        ],
    )
    assert res_anon.exit_code == 2

    res_dry_eval = runner.invoke(
        app,
        [
            "--input",
            str(sample_web),
            "--dry-run",
            "--evaluate",
            str(sample_web),
            "--config",
            str(repo_root / "config" / "thresholds.yaml"),
        ],
    )
    assert res_dry_eval.exit_code == 2

    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("bad_key: true\n", encoding="utf-8")
    res_report_cfg = runner.invoke(app, ["report", "--config", str(bad_cfg)])
    assert res_report_cfg.exit_code == 6


@pytest.mark.db
def test_quarantine_rate_breach_db_rollback_exit_7(repo_root: Path, tmp_path: Path) -> None:
    from src.config import load_settings

    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    engine = build_engine(settings)
    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(schema_sql)
            before_rows = int(conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one())

        bad_file = tmp_path / "quarantine_breach.log"
        bad_file.write_text(
            '198.51.100.90 - - [01/Oct/2026:12:00:00 +0000] "GET /ok HTTP/1.1" 200 10 "-" "UA"\n'
            "CORRUPT_LINE_1\n"
            "CORRUPT_LINE_2\n",
            encoding="utf-8",
        )
        _, exit_code = run_pipeline(
            inputs=[bad_file],
            fmt="web",
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
            quarantine_dir=tmp_path / "q",
        )
        assert exit_code == 7

        with engine.connect() as conn:
            after_rows = int(conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one())
            failed_row = conn.execute(
                text(
                    "SELECT status FROM ingestion_batches "
                    "WHERE source_file LIKE :pat ORDER BY started_at DESC LIMIT 1"
                ),
                {"pat": f"%{bad_file.name}%"},
            ).fetchone()
        assert after_rows == before_rows
        assert failed_row is not None
        assert failed_row[0] == "FAILED"
    finally:
        engine.dispose()


@pytest.mark.db
def test_mid_load_db_failure_rolls_back_with_failed_audit_row(
    repo_root: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import src.etl.loader as loader_mod
    from src.config import load_settings

    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    engine = build_engine(settings)

    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(schema_sql)
            before_rows = int(conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one())

        four_lines = tmp_path / "mid_fail.log"
        four_lines.write_text(
            "".join(
                f"198.51.100.{100 + i} - - [01/Oct/2026:12:0{i}:00 +0000] "
                f'"GET /item-{i} HTTP/1.1" 200 100 "-" "Mozilla/5.0"\n'
                for i in range(4)
            ),
            encoding="utf-8",
        )

        real_copy = loader_mod._copy_chunk_to_table
        call_count = 0

        def _fail_second_chunk(*args: Any, **kwargs: Any) -> tuple[int, int]:
            nonlocal call_count
            call_count += 1
            if call_count == 2:
                raise psycopg.OperationalError("Simulated mid-load DB failure")
            return real_copy(*args, **kwargs)

        monkeypatch.setattr(loader_mod, "_copy_chunk_to_table", _fail_second_chunk)

        _, exit_code = run_pipeline(
            inputs=[four_lines],
            fmt="web",
            chunk_size=2,
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
            quarantine_dir=tmp_path / "q",
        )
        assert exit_code == 5
        assert call_count == 2

        with engine.connect() as conn:
            after_rows = int(conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one())
            failed_row = conn.execute(
                text(
                    "SELECT status, error_message FROM ingestion_batches "
                    "WHERE source_file LIKE :pat ORDER BY started_at DESC LIMIT 1"
                ),
                {"pat": f"%{four_lines.name}%"},
            ).fetchone()
        assert after_rows == before_rows
        assert failed_row is not None
        assert failed_row[0] == "FAILED"
        assert "Simulated mid-load DB failure" in str(failed_row[1])
    finally:
        engine.dispose()


def test_500k_line_throughput_and_memory_ceiling() -> None:
    proc = psutil.Process(os.getpid())
    chunk_template = [
        (
            i + 1,
            f"198.51.100.{i % 200 + 1} - - [01/Oct/2026:12:{i % 60:02d}:{i % 59:02d} +0000] "
            f'"GET /api/v1/products?p={i % 5} HTTP/1.1" 200 1024 '
            '"https://example.com/" "Mozilla/5.0"\n',
        )
        for i in range(50_000)
    ]

    occurrence_counts: Counter[bytes] = Counter()
    total_rows = 0
    peak_rss_mb = proc.memory_info().rss / (1024.0 * 1024.0)
    started = time.perf_counter()
    for _ in range(10):
        parsed_df, _, _ = parse_web_lines(chunk_template)
        transformed_df = transform_web_chunk(parsed_df, occurrence_counts=occurrence_counts)
        total_rows += len(transformed_df)
        peak_rss_mb = max(peak_rss_mb, proc.memory_info().rss / (1024.0 * 1024.0))
    elapsed = time.perf_counter() - started
    throughput = total_rows / max(elapsed, 1e-6)

    assert total_rows == 500_000
    assert peak_rss_mb <= 512.0, f"Peak RSS {peak_rss_mb:.1f} MB exceeded 512 MB"
    assert throughput >= 25_000.0 and (throughput >= 50_000.0 or elapsed <= 20.0), (
        f"Throughput={throughput:.0f} lines/s, elapsed={elapsed:.2f}s"
    )
