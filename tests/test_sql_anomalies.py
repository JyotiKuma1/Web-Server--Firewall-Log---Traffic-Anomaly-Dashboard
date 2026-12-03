"""Integration tests for PostgreSQL analytical views and validation queries."""

from __future__ import annotations

import json
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
import yaml
from sqlalchemy import text
from src.config import Settings, load_settings
from src.etl.loader import build_engine, load_chunks_transactionally, upsert_config_thresholds
from src.etl.parsers import parse_web_lines
from src.etl.run_pipeline import run_pipeline
from src.etl.transformers import transform_web_chunk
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


def test_security_views_detect_inc1_inc2_inc5_and_scorecard(
    seeded_warehouse: tuple[Settings, Path],
) -> None:
    settings, manifest_path = seeded_warehouse
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_id = {item["incident_id"]: item for item in manifest["incidents"]}
    inc1_ip = by_id["INC-1"]["src_ips"][0]
    inc2_ip = by_id["INC-2"]["src_ips"][0]
    inc5_ip = by_id["INC-5"]["src_ips"][0]

    engine = build_engine(settings, read_only=True)
    try:
        with engine.connect() as conn:
            bf = pd.read_sql_query(text("SELECT * FROM vw_brute_force_suspects"), conn)
            ds = pd.read_sql_query(text("SELECT * FROM vw_directory_scanners"), conn)
            sc = pd.read_sql_query(text("SELECT * FROM vw_ip_threat_scorecard"), conn)
            kpi = conn.execute(text("SELECT * FROM vw_kpi_executive_summary")).mappings().one()
    finally:
        engine.dispose()

    bf_row = bf.loc[bf["ip_address"] == inc1_ip].iloc[0]
    assert bf_row["peak_burst_count"] >= 15
    assert bf_row["total_failures"] >= 36
    assert "/api/login" in list(bf_row["target_endpoints"])

    ds_row = ds.loc[ds["ip_address"] == inc2_ip].iloc[0]
    assert ds_row["distinct_404_paths"] >= 20
    assert ds_row["sensitive_path_hits"] >= 20
    assert ds_row["scan_rate_per_min"] > 0.0
    assert bool(ds_row["is_known_bot"]) is False
    assert ds_row["ua_fingerprint"]

    assert ((sc["threat_score"] >= 0.0) & (sc["threat_score"] <= 100.0)).all()
    assert set(sc["recommended_action"]).issubset(
        {"Block IP Immediately", "Apply Rate Limit", "Monitor", "Normal"}
    )

    sc_by_ip = sc.set_index("ip_address")
    assert sc_by_ip.loc[inc1_ip, "threat_score"] >= 60.0
    assert sc_by_ip.loc[inc2_ip, "threat_score"] >= 80.0
    assert sc_by_ip.loc[inc2_ip, "recommended_action"] == "Block IP Immediately"
    assert sc_by_ip.loc[inc5_ip, "threat_score"] >= 80.0
    assert sc_by_ip.loc[inc5_ip, "distinct_dropped_ports"] >= 10
    assert sc_by_ip.loc[inc5_ip, "recommended_action"] == "Block IP Immediately"

    expected_flagged = int(
        (sc["threat_score"] >= settings.thresholds.threat_score.action_bands.rate_limit_min).sum()
    )
    assert kpi["flagged_high_risk_ips"] == expected_flagged


def test_known_bot_and_heavy_benign_negative_controls(
    seeded_warehouse: tuple[Settings, Path], tmp_path: Path
) -> None:
    settings, manifest_path = seeded_warehouse
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    incident_ips = {ip for inc in manifest["incidents"] for ip in inc["src_ips"]}

    engine_ro = build_engine(settings, read_only=True)
    engine_rw = build_engine(settings, read_only=False)
    synthetic_bot_ip = "66.249.66.199"
    bot_log_path = tmp_path / "bot_negative_control.log"
    lines = [
        f"{synthetic_bot_ip} - - [02/Oct/2026:03:{idx:02d}:00 +0000] "
        f'"GET /robots-crawl-missing-{idx}.html HTTP/1.1" 404 210 "-" '
        f'"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"\n'
        for idx in range(25)
    ]
    bot_log_path.write_text("".join(lines), encoding="utf-8")

    try:
        _, exit_code = run_pipeline(
            inputs=[bot_log_path],
            fmt="web",
            chunk_size=100,
            force=True,
            config_path=Path("config/thresholds.yaml"),
            env_path=Path(".env") if Path(".env").is_file() else None,
            quarantine_dir=tmp_path / "q",
        )
        assert exit_code == 0

        with engine_ro.connect() as conn:
            sc = pd.read_sql_query(text("SELECT * FROM vw_ip_threat_scorecard"), conn)
            ds = pd.read_sql_query(text("SELECT * FROM vw_directory_scanners"), conn)

        bot_ds = ds.loc[ds["ip_address"] == synthetic_bot_ip]
        assert len(bot_ds) == 1
        assert bool(bot_ds.iloc[0]["is_known_bot"]) is True
        assert bot_ds.iloc[0]["scanner_classification"] == "Known Bot"

        known_bots = sc.loc[sc["dominant_client_type"] == "Known Bot"]
        assert not known_bots.empty
        assert (known_bots["threat_score"] < 30.0).all()
        assert (known_bots["recommended_action"] == "Normal").all()

        # Benign heavy Browser IPs (non-incident IPs) must remain below Monitor/Rate-Limit bands
        benign_browsers = sc.loc[
            (sc["dominant_client_type"] == "Browser") & (~sc["ip_address"].isin(incident_ips))
        ]
        assert not benign_browsers.empty
        assert (benign_browsers["threat_score"] < 60.0).all()
    finally:
        with engine_rw.begin() as conn:
            conn.execute(
                text("DELETE FROM ingestion_batches WHERE source_file LIKE :pat"),
                {"pat": f"%{bot_log_path.name}%"},
            )
            conn.execute(
                text("DELETE FROM dim_ip_profiles WHERE ip_address = :ip"),
                {"ip": synthetic_bot_ip},
            )
        engine_ro.dispose()
        engine_rw.dispose()


def test_threshold_yaml_update_changes_view_output_without_sql_edits(
    seeded_warehouse: tuple[Settings, Path], tmp_path: Path
) -> None:
    settings, manifest_path = seeded_warehouse
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_id = {item["incident_id"]: item for item in manifest["incidents"]}
    inc1_ip = by_id["INC-1"]["src_ips"][0]
    inc2_ip = by_id["INC-2"]["src_ips"][0]
    inc5_ip = by_id["INC-5"]["src_ips"][0]

    strict_cfg = yaml.safe_load(Path("config/thresholds.yaml").read_text(encoding="utf-8"))
    strict_cfg["brute_force"]["min_failures"] = 100
    strict_cfg["directory_scan"]["min_distinct_404_paths"] = 100
    strict_cfg["volumetric_anomaly"]["z_score_threshold"] = 100.0
    strict_cfg["port_scan"]["min_distinct_dropped_ports"] = 100
    modified_yaml = tmp_path / "strict_thresholds.yaml"
    modified_yaml.write_text(yaml.safe_dump(strict_cfg), encoding="utf-8")

    modified_settings = load_settings(
        thresholds_path=modified_yaml,
        env_path=Path(".env") if Path(".env").is_file() else None,
    )

    engine_rw = build_engine(settings, read_only=False)
    engine_ro = build_engine(settings, read_only=True)
    try:
        with engine_rw.begin() as conn:
            upsert_config_thresholds(conn, modified_settings)

        with engine_ro.connect() as conn:
            bf = pd.read_sql_query(text("SELECT * FROM vw_brute_force_suspects"), conn)
            ds = pd.read_sql_query(text("SELECT * FROM vw_directory_scanners"), conn)
            anom = pd.read_sql_query(
                text("SELECT * FROM vw_hourly_traffic_anomalies WHERE is_anomaly = TRUE"), conn
            )
            sc = pd.read_sql_query(text("SELECT * FROM vw_ip_threat_scorecard"), conn).set_index(
                "ip_address"
            )

        assert bf.loc[bf["ip_address"] == inc1_ip].empty
        assert ds.loc[ds["ip_address"] == inc2_ip].empty
        assert anom.empty
        assert sc.loc[inc1_ip, "threat_score"] < 60.0
        assert sc.loc[inc2_ip, "threat_score"] < 60.0
        assert sc.loc[inc5_ip, "threat_score"] < 60.0
    finally:
        with engine_rw.begin() as conn:
            upsert_config_thresholds(conn, settings)
        engine_ro.dispose()
        engine_rw.dispose()


def test_validation_queries_zero_violations(
    seeded_warehouse: tuple[Settings, Path], repo_root: Path
) -> None:
    settings, _ = seeded_warehouse
    val_sql = (repo_root / "sql" / "03_validation_queries.sql").read_text(encoding="utf-8")

    engine = build_engine(settings, read_only=False)
    try:
        with engine.connect() as conn:
            df = pd.read_sql_query(text(val_sql), conn)
    finally:
        engine.dispose()

    assert len(df) == 10
    assert (df["violation_count"] == 0).all(), df.loc[df["violation_count"] > 0].to_dict("records")


def test_all_views_meet_5s_latency_budget_on_500k_rows(
    seeded_warehouse: tuple[Settings, Path], tmp_path: Path
) -> None:
    settings, _ = seeded_warehouse
    engine_rw = build_engine(settings, read_only=False)
    engine_ro = build_engine(settings, read_only=True)

    # Top up server_logs to >= 500,000 rows via fast 50k COPY chunks and remove batch in finally
    with engine_rw.connect() as conn:
        existing_rows = int(conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one())
    rows_needed = max(0, 500_000 - existing_rows)

    base_lines = [
        (
            i + 1,
            f"198.51.100.{i % 200 + 1} - - [03/Oct/2026:{i % 24:02d}:{i % 60:02d}:{i % 59:02d} "
            f'+0000] "GET /api/v1/products HTTP/1.1" 200 1024 '
            '"https://example.com/" "Mozilla/5.0"\n',
        )
        for i in range(50_000)
    ]
    parsed_base, _, _ = parse_web_lines(base_lines)

    synth_batch_id = f"bench500k-{uuid.uuid4()}"

    def _chunk_iter() -> Any:
        remaining = rows_needed
        chunk_idx = 0
        while remaining > 0:
            take = min(50_000, remaining)
            sub_df = parsed_base.iloc[:take].copy()
            # Shift timestamp per chunk so dedup_keys stay unique across chunks
            sub_df["event_time"] = sub_df["event_time"] + pd.to_timedelta(chunk_idx + 10, unit="D")
            occ: Counter[bytes] = Counter()
            transformed = transform_web_chunk(sub_df, occurrence_counts=occ)
            yield transformed, take, 0
            remaining -= take
            chunk_idx += 1

    try:
        if rows_needed > 0:
            dummy_src = tmp_path / "bench_500k.log"
            dummy_src.write_text("", encoding="utf-8")
            load_chunks_transactionally(
                engine=engine_rw,
                settings=settings,
                source_type="web",
                source_file=dummy_src,
                file_sha256="b" * 64,
                chunks=_chunk_iter(),
                batch_id=synth_batch_id,
                force=True,
            )
            with engine_rw.connect().execution_options(isolation_level="AUTOCOMMIT") as aconn:
                aconn.execute(text("ANALYZE server_logs"))

        views = (
            "vw_kpi_executive_summary",
            "vw_hourly_traffic_anomalies",
            "vw_endpoint_reliability_health",
            "vw_traffic_heatmap_matrix",
            "vw_brute_force_suspects",
            "vw_directory_scanners",
            "vw_ip_threat_scorecard",
        )
        with engine_ro.connect() as conn:
            for view_name in views:
                t0 = time.perf_counter()
                rows = conn.execute(text(f"SELECT * FROM {view_name}")).fetchall()
                elapsed = time.perf_counter() - t0
                assert rows is not None
                assert elapsed <= 5.0, f"{view_name} took {elapsed:.2f}s (> 5.0s)"
    finally:
        with engine_rw.begin() as conn:
            conn.execute(
                text("DELETE FROM ingestion_batches WHERE batch_id = :bid"),
                {"bid": synth_batch_id},
            )
        engine_ro.dispose()
        engine_rw.dispose()
