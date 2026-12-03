"""Integration tests for PostgreSQL analytical views and validation queries."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest
from sqlalchemy import text
from src.config import Settings, load_settings
from src.etl.loader import build_engine
from src.etl.run_pipeline import run_pipeline
from src.generator.generate_logs import generate_logs

pytestmark = pytest.mark.db


@pytest.fixture(scope="module")
def seeded_warehouse(
    repo_root: Path, tmp_path_factory: pytest.TempPathFactory
) -> tuple[Settings, Path]:
    """Load a full 10-day generated corpus into Postgres 17 and apply analytical views."""
    tmp_dir = tmp_path_factory.mktemp("sql_views_corpus")
    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    engine = build_engine(settings)
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    views_sql = (repo_root / "sql" / "02_analytics_views.sql").read_text(encoding="utf-8")

    try:
        with engine.begin() as conn:
            conn.exec_driver_sql(schema_sql)
            conn.execute(
                text(
                    "TRUNCATE TABLE server_logs, firewall_logs, ingestion_batches, "
                    "dim_endpoints, dim_ip_profiles RESTART IDENTITY CASCADE"
                )
            )

        summary = generate_logs(
            seed=42,
            days=10,
            target_lines=25_000,
            malformed_rate=0.002,
            out_dir=tmp_dir / "raw",
            strict_bounds=False,
        )

        _, exit_code = run_pipeline(
            inputs=[summary.web_log_path, summary.firewall_csv_path],
            fmt="auto",
            chunk_size=10_000,
            config_path=repo_root / "config" / "thresholds.yaml",
            env_path=repo_root / ".env",
            quarantine_dir=tmp_dir / "quarantine",
        )
        assert exit_code == 0

        with engine.begin() as conn:
            conn.exec_driver_sql(views_sql)
    finally:
        engine.dispose()
    return settings, summary.manifest_path


def test_kpi_summary_matches_pandas_within_tolerance(
    seeded_warehouse: tuple[Settings, Path],
) -> None:
    settings, _ = seeded_warehouse
    engine = build_engine(settings, read_only=True)
    loader_engine = build_engine(settings, read_only=False)

    with engine.connect() as ro_conn:
        kpi = ro_conn.execute(text("SELECT * FROM vw_kpi_executive_summary")).mappings().one()

    with loader_engine.connect() as rw_conn:
        web_df = pd.read_sql_query(
            text("SELECT ip_address, status_code, bytes_sent FROM server_logs"), rw_conn
        )
        fw_df = pd.read_sql_query(text("SELECT action FROM firewall_logs"), rw_conn)

    total_req = len(web_df)
    expected_4xx = (
        100.0 * ((web_df["status_code"] >= 400) & (web_df["status_code"] <= 499)).sum() / total_req
    )
    expected_5xx = (
        100.0 * ((web_df["status_code"] >= 500) & (web_df["status_code"] <= 599)).sum() / total_req
    )
    expected_err = 100.0 * (web_df["status_code"] >= 400).sum() / total_req
    expected_gb = float(web_df["bytes_sent"].sum()) / (1024.0**3)
    expected_drop = 100.0 * (fw_df["action"] == "DROP").sum() / len(fw_df)

    assert kpi["total_requests"] == total_req
    assert kpi["unique_ips"] == web_df["ip_address"].nunique()
    assert abs(kpi["pct_4xx"] - expected_4xx) < 1e-9
    assert abs(kpi["pct_5xx"] - expected_5xx) < 1e-9
    assert abs(kpi["overall_error_rate_pct"] - expected_err) < 1e-9
    assert abs(kpi["total_bandwidth_gb"] - expected_gb) < 1e-9
    assert abs(kpi["firewall_drop_rate_pct"] - expected_drop) < 1e-9

    engine.dispose()
    loader_engine.dispose()


def test_hourly_anomalies_detects_inc3_and_handles_utc_timezone(
    seeded_warehouse: tuple[Settings, Path],
) -> None:
    settings, manifest_path = seeded_warehouse
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    inc3 = next(item for item in manifest["incidents"] if item["incident_id"] == "INC-3")
    inc3_hour = pd.Timestamp(inc3["start_utc"]).tz_convert("UTC").floor("h")

    engine = build_engine(settings, read_only=True)
    with engine.connect() as conn:
        conn.execute(text("SET TIME ZONE 'America/Los_Angeles'"))
        anomalies = pd.read_sql_query(
            text("SELECT * FROM vw_hourly_traffic_anomalies WHERE is_anomaly = TRUE"),
            conn,
        )
        heatmap = pd.read_sql_query(text("SELECT * FROM vw_traffic_heatmap_matrix"), conn)

    assert len(heatmap) == 168
    flagged_hours = pd.to_datetime(anomalies["hour_bucket"], utc=True).tolist()
    assert inc3_hour in flagged_hours

    # Verify heatmap UTC consistency under non-UTC session matches UTC session
    with engine.connect() as utc_conn:
        utc_conn.execute(text("SET TIME ZONE 'UTC'"))
        heatmap_utc = pd.read_sql_query(text("SELECT * FROM vw_traffic_heatmap_matrix"), utc_conn)
    pd.testing.assert_frame_equal(heatmap, heatmap_utc)
    engine.dispose()


def test_endpoint_reliability_ranks_checkout_top_for_5xx(
    seeded_warehouse: tuple[Settings, Path],
) -> None:
    settings, manifest_path = seeded_warehouse
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    inc4 = next(item for item in manifest["incidents"] if item["incident_id"] == "INC-4")
    inc4_start = pd.Timestamp(inc4["start_utc"]).tz_convert("UTC").floor("h")

    engine = build_engine(settings, read_only=True)
    with engine.connect() as conn:
        df = pd.read_sql_query(text("SELECT * FROM vw_endpoint_reliability_health"), conn)
    engine.dispose()

    assert not df.empty
    assert df.iloc[0]["endpoint_path"] == "/api/v1/checkout"
    assert df.iloc[0]["peak_2h_5xx_pct"] >= 15.0
    assert df.iloc[0]["pct_5xx"] > df.iloc[1]["pct_5xx"]
    assert pd.Timestamp(df.iloc[0]["peak_2h_start_utc"]).tz_convert("UTC") == inc4_start
    assert df.iloc[0]["health_status"] == "Critical"
    assert (df["total_requests"] >= settings.thresholds.endpoint_reliability.min_requests).all()
