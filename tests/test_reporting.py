"""Unit and integration tests for evaluation scoring and CIDR mitigation exports."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
from sqlalchemy import text
from src.config import load_settings
from src.etl.loader import build_engine
from src.etl.reporting import (
    aggregate_mitigation_entries,
    evaluate_ground_truth,
    generate_reports,
    windows_overlap,
)
from src.etl.run_pipeline import app, run_pipeline
from src.generator.generate_logs import generate_logs
from typer.testing import CliRunner


def test_windows_overlap_handles_mixed_and_utc_timestamps() -> None:
    t0 = pd.Timestamp("2026-10-05T10:00:00Z")
    t1 = pd.Timestamp("2026-10-05T11:00:00Z")
    t2 = pd.Timestamp("2026-10-05T10:30:00Z")
    t3 = pd.Timestamp("2026-10-05T12:00:00Z")
    t4 = pd.Timestamp("2026-10-05T12:00:01Z")

    assert windows_overlap(t0, t1, t2, t3) is True
    assert windows_overlap(t0, t1, t1, t3) is True
    assert windows_overlap(t0, t1, t4, pd.Timestamp("2026-10-05T13:00:00Z")) is False


def test_aggregate_mitigation_entries_collapses_shared_slash24_clusters() -> None:
    df = pd.DataFrame(
        [
            {
                "ip_address": "198.51.100.10",
                "threat_score": 88.0,
                "recommended_action": "Block IP Immediately",
                "brute_force_peak_burst": 0,
                "max_window_404_paths": 45,
                "distinct_dropped_ports": 0,
                "risk_drivers": "Directory Scan",
            },
            {
                "ip_address": "198.51.100.11",
                "threat_score": 71.0,
                "recommended_action": "Apply Rate Limit",
                "brute_force_peak_burst": 36,
                "max_window_404_paths": 0,
                "distinct_dropped_ports": 0,
                "risk_drivers": "Brute Force",
            },
            {
                "ip_address": "198.51.100.12",
                "threat_score": 92.0,
                "recommended_action": "Block IP Immediately",
                "brute_force_peak_burst": 0,
                "max_window_404_paths": 28,
                "distinct_dropped_ports": 15,
                "risk_drivers": "Directory Scan, Firewall Port Scan",
            },
            {
                "ip_address": "203.0.113.5",
                "threat_score": 68.0,
                "recommended_action": "Apply Rate Limit",
                "brute_force_peak_burst": 20,
                "max_window_404_paths": 0,
                "distinct_dropped_ports": 0,
                "risk_drivers": "Brute Force",
            },
            {
                "ip_address": "203.0.113.6",
                "threat_score": 64.0,
                "recommended_action": "Apply Rate Limit",
                "brute_force_peak_burst": 18,
                "max_window_404_paths": 0,
                "distinct_dropped_ports": 0,
                "risk_drivers": "Brute Force",
            },
            {
                "ip_address": "hmac_deadbeef1234",
                "threat_score": 82.0,
                "recommended_action": "Block IP Immediately",
                "brute_force_peak_burst": 50,
                "max_window_404_paths": 0,
                "distinct_dropped_ports": 0,
                "risk_drivers": "Brute Force",
            },
            {
                "ip_address": "192.0.2.50",
                "threat_score": 25.0,
                "recommended_action": "Normal",
                "brute_force_peak_burst": 0,
                "max_window_404_paths": 1,
                "distinct_dropped_ports": 0,
                "risk_drivers": "Baseline Traffic",
            },
        ]
    )

    aggregated = aggregate_mitigation_entries(df, min_ips_per_cidr=3, aggregate_cidr=True)
    # 198.51.100.{10,11,12} -> /24; 203.0.113.{5,6} stay separate; Normal excluded
    assert list(aggregated["target"]) == [
        "198.51.100.0/24",
        "hmac_deadbeef1234",
        "203.0.113.5",
        "203.0.113.6",
    ]
    cidr_row = aggregated.iloc[0]
    assert cidr_row["entry_type"] == "cidr"
    assert cidr_row["recommended_action"] == "Block IP Immediately"
    assert cidr_row["member_ip_count"] == 3
    assert cidr_row["max_threat_score"] == 92.0

    unaggregated = aggregate_mitigation_entries(df, min_ips_per_cidr=3, aggregate_cidr=False)
    assert len(unaggregated) == 6
    assert (unaggregated["entry_type"] == "ip").all()


def test_run_pipeline_evaluate_missing_file_returns_exit_2(tmp_path: Path) -> None:
    _, code = run_pipeline(
        inputs=[],
        evaluate=tmp_path / "does_not_exist.json",
        config_path=Path("config/thresholds.yaml"),
        env_path=None,
    )
    assert code == 2


@pytest.mark.db
def test_evaluate_and_report_on_seed42_corpus(repo_root: Path, tmp_path: Path) -> None:
    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    engine = build_engine(settings)
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    views_sql = (repo_root / "sql" / "02_analytics_views.sql").read_text(encoding="utf-8")

    summary = generate_logs(
        seed=42,
        days=10,
        target_lines=300_000,
        malformed_rate=0.002,
        out_dir=tmp_path / "raw",
        strict_bounds=True,
    )

    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(schema_sql)
            conn.execute(
                text(
                    "TRUNCATE TABLE server_logs, firewall_logs, ingestion_batches, "
                    "dim_endpoints, dim_ip_profiles RESTART IDENTITY CASCADE"
                )
            )
            conn.exec_driver_sql(views_sql)

        reports_dir = tmp_path / "reports"
        _, exit_code = run_pipeline(
            inputs=[summary.web_log_path, summary.firewall_csv_path],
            fmt="auto",
            chunk_size=50_000,
            evaluate=summary.manifest_path,
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
            quarantine_dir=tmp_path / "quarantine",
            reports_dir=reports_dir,
        )
        assert exit_code == 0

        json_files = list(reports_dir.glob("evaluation_*.json"))
        md_files = list(reports_dir.glob("evaluation_*.md"))
        assert len(json_files) == 1
        assert len(md_files) == 1

        eval_payload = json.loads(json_files[0].read_text(encoding="utf-8"))
        assert eval_payload["overall"]["total_incidents"] == 5
        assert eval_payload["overall"]["recall"] >= 0.95
        assert eval_payload["overall"]["precision"] >= 0.90

        direct_eval = evaluate_ground_truth(
            engine=engine,
            settings=settings,
            ground_truth_path=summary.manifest_path,
            reports_dir=reports_dir,
            run_id="direct_check",
        )
        assert direct_eval.matched_incidents == 5
        assert direct_eval.overall_recall == 1.0
        assert direct_eval.overall_precision >= 0.90

        runner = CliRunner()
        res_agg = runner.invoke(
            app,
            [
                "report",
                "--out-dir",
                str(reports_dir),
                "--config",
                str(repo_root / "config" / "thresholds.yaml"),
            ],
        )
        assert res_agg.exit_code == 0, res_agg.stdout

        weekly_csv = pd.read_csv(reports_dir / "weekly_anomaly_summary.csv")
        mitigation_agg = pd.read_csv(reports_dir / "mitigation_actions.csv")
        assert (reports_dir / "weekly_anomaly_summary.md").is_file()

        with engine.connect() as conn:
            kpi = conn.execute(text("SELECT * FROM vw_kpi_executive_summary")).mappings().one()
        assert int(weekly_csv["total_requests"].sum()) == int(kpi["total_requests"])
        assert "198.51.100.0/24" in set(mitigation_agg["target"])
        assert "cidr" in set(mitigation_agg["entry_type"])

        # Re-run with --no-aggregate-cidr to verify individual IPs are preserved
        res_no_agg = runner.invoke(
            app,
            [
                "report",
                "--out-dir",
                str(reports_dir),
                "--config",
                str(repo_root / "config" / "thresholds.yaml"),
                "--no-aggregate-cidr",
            ],
        )
        assert res_no_agg.exit_code == 0, res_no_agg.stdout
        mitigation_flat = pd.read_csv(reports_dir / "mitigation_actions.csv")
        assert (mitigation_flat["entry_type"] == "ip").all()
        assert len(mitigation_flat) >= 3

        bundle = generate_reports(
            engine=engine,
            settings=settings,
            out_dir=reports_dir,
            aggregate_cidr=True,
        )
        assert bundle.total_requests == int(kpi["total_requests"])
    finally:
        engine.dispose()
