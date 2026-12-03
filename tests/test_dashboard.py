"""Unit, Parquet-fallback, bi_reader DB, and Streamlit smoke tests for the dashboard."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import pytest
from sqlalchemy import text
from src.app.data_access import (
    OKABE_ITO,
    action_badge,
    apply_dashboard_filters,
    load_dashboard_data,
    load_ip_drilldown,
    map_action_to_severity,
    severity_badge,
)
from src.config import load_settings
from src.etl.loader import build_engine
from src.etl.run_pipeline import run_pipeline
from src.generator.generate_logs import generate_logs
from streamlit.testing.v1 import AppTest


def test_wcag_palette_and_non_color_badges() -> None:
    assert OKABE_ITO["blue"] == "#0072B2"
    assert OKABE_ITO["vermilion"] == "#D55E00"
    assert "Critical" in severity_badge("Critical") and "▲" in severity_badge("Critical")
    assert "High" in severity_badge("High") and "◆" in severity_badge("High")
    assert "Medium" in severity_badge("Medium") and "●" in severity_badge("Medium")
    assert "Low" in severity_badge("Low") and "○" in severity_badge("Low")
    assert "⛔" in action_badge("Block IP Immediately")
    assert "⚠️" in action_badge("Apply Rate Limit")
    assert map_action_to_severity("Block IP Immediately") == "Critical"
    assert map_action_to_severity("Apply Rate Limit") == "High"


def _write_sample_parquet_dir(target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    hrs = pd.date_range("2026-10-01T00:00:00Z", periods=30, freq="1h", tz="UTC")
    rows = []
    for idx, hr in enumerate(hrs):
        rows.append(
            {
                "id": idx + 1,
                "batch_id": "b1",
                "dedup_key": f"k{idx}",
                "event_time": hr,
                "hour_bucket": hr,
                "day_of_week": hr.day_of_week,
                "ip_address": "198.51.100.250" if idx == 28 else f"192.0.2.{(idx % 5) + 1}",
                "method": "POST" if idx == 28 else "GET",
                "raw_endpoint": "/api/login" if idx == 28 else "/api/v1/products",
                "endpoint_path": "/api/login" if idx == 28 else "/api/v1/products",
                "protocol": "HTTP/1.1",
                "status_code": 401 if idx == 28 else 200,
                "status_category": "4xx Client Error" if idx == 28 else "2xx Success",
                "bytes_sent": 512,
                "client_type": "Script/CLI" if idx == 28 else "Browser",
            }
        )
    fact_req = pd.DataFrame(rows)
    fact_fw = pd.DataFrame(
        [
            {
                "id": 1,
                "batch_id": "b2",
                "dedup_key": "fw1",
                "event_time": hrs[28],
                "hour_bucket": hrs[28],
                "src_ip": "198.51.100.250",
                "dst_ip": "10.0.0.1",
                "dst_port": 22,
                "protocol": "TCP",
                "action": "DROP",
                "rule_id": "FW-DROP-PORT-SCAN",
                "bytes_transferred": 64,
            }
        ]
    )
    scorecard = pd.DataFrame(
        [
            {
                "ip_address": "198.51.100.250",
                "first_seen": hrs[28],
                "last_seen": hrs[28],
                "total_requests": 1,
                "total_bytes": 512,
                "dominant_client_type": "Script/CLI",
                "brute_force_peak_burst": 1,
                "total_auth_failures": 1,
                "max_window_404_paths": 0,
                "sensitive_path_hits": 0,
                "volume_share_pct": 3.33,
                "firewall_drop_count": 1,
                "distinct_dropped_ports": 1,
                "threat_score": 72.0,
                "recommended_action": "Apply Rate Limit",
                "risk_drivers": "Brute Force",
            },
            {
                "ip_address": "192.0.2.1",
                "first_seen": hrs[0],
                "last_seen": hrs[29],
                "total_requests": 6,
                "total_bytes": 3072,
                "dominant_client_type": "Browser",
                "brute_force_peak_burst": 0,
                "total_auth_failures": 0,
                "max_window_404_paths": 0,
                "sensitive_path_hits": 0,
                "volume_share_pct": 20.0,
                "firewall_drop_count": 0,
                "distinct_dropped_ports": 0,
                "threat_score": 4.0,
                "recommended_action": "Normal",
                "risk_drivers": "Baseline Traffic",
            },
        ]
    )
    fact_req.to_parquet(target_dir / "fact_requests.parquet", index=False)
    fact_fw.to_parquet(target_dir / "fact_firewall_events.parquet", index=False)
    scorecard.to_parquet(target_dir / "ip_threat_scorecard.parquet", index=False)


def test_parquet_fallback_when_postgres_unreachable_and_filters(
    repo_root: Path, tmp_path: Path
) -> None:
    parquet_dir = tmp_path / "processed"
    _write_sample_parquet_dir(parquet_dir)

    unreachable_env = tmp_path / ".env"
    unreachable_env.write_text("POSTGRES_PORT=59999\n", encoding="utf-8")

    dataset = load_dashboard_data(
        config_path=repo_root / "config" / "thresholds.yaml",
        env_path=unreachable_env,
        parquet_dir=parquet_dir,
        prefer_source="auto",
    )
    assert dataset.source_mode == "parquet"
    assert dataset.kpi_summary["total_requests"] == 30
    assert dataset.kpi_summary["flagged_high_risk_ips"] == 1
    assert dataset.kpi_summary["firewall_drop_rate_pct"] == 100.0
    assert len(dataset.heatmap_matrix) == 168

    unfiltered = apply_dashboard_filters(dataset)
    assert unfiltered.is_filtered is False
    assert unfiltered.kpi_metrics == dataset.kpi_summary

    only_rate_limit = apply_dashboard_filters(
        dataset,
        client_types=["Script/CLI"],
        risk_bands=["Apply Rate Limit"],
    )
    assert only_rate_limit.is_filtered is True
    assert only_rate_limit.kpi_metrics["total_requests"] == 1
    assert list(only_rate_limit.ip_scorecard["ip_address"]) == ["198.51.100.250"]

    web_dd, fw_dd = load_ip_drilldown(
        dataset,
        ip_address="198.51.100.250",
        config_path=repo_root / "config" / "thresholds.yaml",
        env_path=unreachable_env,
    )
    assert len(web_dd) == 1
    assert len(fw_dd) == 1


@pytest.mark.db
def test_postgres_bi_reader_connector_and_streamlit_app_smoke(
    repo_root: Path, tmp_path: Path
) -> None:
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
        target_lines=25_000,
        malformed_rate=0.002,
        out_dir=tmp_path / "raw",
        strict_bounds=False,
    )
    export_dir = tmp_path / "processed"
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

        _, code = run_pipeline(
            inputs=[summary.web_log_path, summary.firewall_csv_path],
            export=True,
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
            quarantine_dir=tmp_path / "q",
            export_dir=export_dir,
        )
        assert code == 0

        pg_ds = load_dashboard_data(
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
            parquet_dir=export_dir,
            prefer_source="postgresql",
        )
        pq_ds = load_dashboard_data(
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
            parquet_dir=export_dir,
            prefer_source="parquet",
        )
        assert pg_ds.source_mode == "postgresql"
        assert pq_ds.source_mode == "parquet"
        assert pg_ds.kpi_summary["total_requests"] == pq_ds.kpi_summary["total_requests"]
        assert abs(pg_ds.kpi_summary["pct_5xx"] - pq_ds.kpi_summary["pct_5xx"]) < 1e-9

        web_dd, fw_dd = load_ip_drilldown(
            pg_ds,
            ip_address="198.51.100.252",
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
        )
        assert not web_dd.empty
        assert not fw_dd.empty

        # Streamlit AppTest headless UI smoke test
        at = AppTest.from_file(str(repo_root / "src" / "app" / "dashboard.py"))
        at.run(timeout=30)
        assert not at.exception
        assert len(at.metric) == 6
    finally:
        engine.dispose()
