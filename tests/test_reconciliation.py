"""Tests for chunked ETL CLI pipeline, reconciliation laws, exit codes, and exports."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from sqlalchemy import text
from src.etl.loader import build_engine
from src.etl.run_pipeline import (
    ReconciliationError,
    app,
    assert_reconciliation,
    run_pipeline,
)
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
