"""Read-only PostgreSQL (bi_reader) and offline Parquet data connector, filter, and WCAG helpers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pandas as pd
import psycopg
from sqlalchemy import text
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError

from src.config import ConfigurationError, Settings, load_settings
from src.etl.loader import build_engine

ALL_CLIENT_TYPES: tuple[str, ...] = (
    "Browser",
    "Known Bot",
    "Script/CLI",
    "Suspicious Scanner",
)

ALL_RISK_BANDS: tuple[str, ...] = (
    "Block IP Immediately",
    "Apply Rate Limit",
    "Monitor",
    "Normal",
)

# Okabe-Ito color-blind-safe palette (WCAG-AA friendly)
OKABE_ITO: dict[str, str] = {
    "blue": "#0072B2",
    "vermilion": "#D55E00",
    "orange": "#E69F00",
    "sky_blue": "#56B4E9",
    "bluish_green": "#009E73",
    "reddish_purple": "#CC79A7",
    "yellow": "#F0E442",
    "slate": "#4D4D4D",
}

SEVERITY_ORDER: dict[str, int] = {
    "Critical": 0,
    "High": 1,
    "Medium": 2,
    "Low": 3,
}

SEVERITY_BADGE_MAP: dict[str, str] = {
    "Critical": "[CRITICAL] ▲ Critical",
    "High": "[HIGH] ◆ High",
    "Medium": "[MEDIUM] ● Medium",
    "Low": "[LOW] ○ Low",
}

ACTION_BADGE_MAP: dict[str, str] = {
    "Block IP Immediately": "⛔ Block IP Immediately",
    "Apply Rate Limit": "⚠️ Apply Rate Limit",
    "Monitor": "🔎 Monitor",
    "Normal": "✅ Normal",
}


def severity_badge(severity: str) -> str:
    """Return a non-color text+icon severity badge safe for color-vision deficiency."""
    return SEVERITY_BADGE_MAP.get(severity, f"[{severity.upper()}] {severity}")


def action_badge(action: str) -> str:
    """Return a non-color text+icon badge for recommended security action."""
    return ACTION_BADGE_MAP.get(action, action)


def map_action_to_severity(action: str) -> str:
    """Map threat scorecard action band to incident severity level."""
    mapping = {
        "Block IP Immediately": "Critical",
        "Apply Rate Limit": "High",
        "Monitor": "Medium",
        "Normal": "Low",
    }
    return mapping.get(action, "Low")


@dataclass(frozen=True)
class DashboardDataset:
    """Unified analytics payload loaded either from PostgreSQL or Parquet exports."""

    source_mode: str  # "postgresql" | "parquet"
    source_detail: str
    kpi_summary: dict[str, float | int]
    hourly_anomalies: pd.DataFrame
    status_summary: pd.DataFrame
    endpoint_health: pd.DataFrame
    endpoint_hourly: pd.DataFrame
    heatmap_matrix: pd.DataFrame
    brute_force_suspects: pd.DataFrame
    directory_scanners: pd.DataFrame
    ip_scorecard: pd.DataFrame
    parquet_dir: Path
    config_thresholds: dict[str, float | int]


@dataclass(frozen=True)
class FilteredDashboardView:
    """Sidebar-filtered dashboard frames and live reconciled KPI metrics."""

    dataset: DashboardDataset
    kpi_metrics: dict[str, float | int]
    hourly_series: pd.DataFrame
    status_breakdown: pd.DataFrame
    endpoint_health: pd.DataFrame
    endpoint_hourly: pd.DataFrame
    heatmap_matrix: pd.DataFrame
    ip_scorecard: pd.DataFrame
    is_filtered: bool


def _to_utc_series(series: pd.Series) -> pd.Series:
    return pd.to_datetime(series, utc=True)


def load_dashboard_data(
    *,
    config_path: Path = Path("config/thresholds.yaml"),
    env_path: Path | None = Path(".env"),
    parquet_dir: Path = Path("data/processed"),
    prefer_source: str = "auto",  # "auto" | "postgresql" | "parquet"
) -> DashboardDataset:
    """Load dashboard views from PostgreSQL (bi_reader) with automatic Parquet fallback."""
    settings = load_settings(
        thresholds_path=config_path,
        env_path=env_path if (env_path is not None and env_path.is_file()) else None,
    )

    if prefer_source in ("auto", "postgresql"):
        pg_dataset, pg_error = _try_load_from_postgres(settings, parquet_dir=parquet_dir)
        if pg_dataset is not None:
            return pg_dataset
        if prefer_source == "postgresql":
            raise RuntimeError(f"PostgreSQL bi_reader load failed: {pg_error}")
    else:
        pg_error = "Forced offline Parquet mode"

    return _load_from_parquet(settings, parquet_dir=parquet_dir, fallback_reason=pg_error)


def _try_load_from_postgres(
    settings: Settings,
    *,
    parquet_dir: Path,
) -> tuple[DashboardDataset | None, str]:
    engine: Engine | None = None
    try:
        engine = build_engine(settings, read_only=True)
        with engine.connect() as conn:
            kpi_row = conn.execute(text("SELECT * FROM vw_kpi_executive_summary")).mappings().one()
            hourly = pd.read_sql_query(text("SELECT * FROM vw_hourly_traffic_anomalies"), conn)
            status_sum = pd.read_sql_query(text("SELECT * FROM vw_status_category_summary"), conn)
            ep_health = pd.read_sql_query(
                text("SELECT * FROM vw_endpoint_reliability_health"), conn
            )
            ep_hourly = pd.read_sql_query(text("SELECT * FROM vw_endpoint_hourly_health"), conn)
            heatmap = pd.read_sql_query(text("SELECT * FROM vw_traffic_heatmap_matrix"), conn)
            brute = pd.read_sql_query(text("SELECT * FROM vw_brute_force_suspects"), conn)
            scanners = pd.read_sql_query(text("SELECT * FROM vw_directory_scanners"), conn)
            scorecard = pd.read_sql_query(text("SELECT * FROM vw_ip_threat_scorecard"), conn)
            cfg_row = (
                conn.execute(text("SELECT * FROM config_thresholds WHERE id = 1")).mappings().one()
            )
    except (SQLAlchemyError, psycopg.Error, OSError, ConfigurationError) as exc:
        return None, str(exc)
    finally:
        if engine is not None:
            engine.dispose()

    for df, cols in (
        (hourly, ("hour_bucket",)),
        (status_sum, ("hour_bucket",)),
        (ep_health, ("peak_2h_start_utc",)),
        (ep_hourly, ("hour_bucket",)),
        (brute, ("first_seen", "last_seen")),
        (scanners, ("window_start_utc", "first_seen", "last_seen")),
        (scorecard, ("first_seen", "last_seen")),
    ):
        for col in cols:
            if col in df.columns and not df.empty:
                df[col] = _to_utc_series(df[col])

    kpi_summary: dict[str, float | int] = {
        "total_requests": int(kpi_row["total_requests"]),
        "unique_ips": int(kpi_row["unique_ips"]),
        "pct_4xx": float(kpi_row["pct_4xx"]),
        "pct_5xx": float(kpi_row["pct_5xx"]),
        "overall_error_rate_pct": float(kpi_row["overall_error_rate_pct"]),
        "total_bandwidth_gb": float(kpi_row["total_bandwidth_gb"]),
        "flagged_high_risk_ips": int(kpi_row["flagged_high_risk_ips"]),
        "firewall_drop_rate_pct": float(kpi_row["firewall_drop_rate_pct"]),
    }
    return (
        DashboardDataset(
            source_mode="postgresql",
            source_detail=f"PostgreSQL read-only ({settings.database.bi_reader_user}@"
            f"{settings.database.host}:{settings.database.port}/{settings.database.database})",
            kpi_summary=kpi_summary,
            hourly_anomalies=hourly,
            status_summary=status_sum,
            endpoint_health=ep_health,
            endpoint_hourly=ep_hourly,
            heatmap_matrix=heatmap,
            brute_force_suspects=brute,
            directory_scanners=scanners,
            ip_scorecard=scorecard,
            parquet_dir=parquet_dir,
            config_thresholds=dict(cfg_row),
        ),
        "",
    )


def _load_from_parquet(
    settings: Settings,
    *,
    parquet_dir: Path,
    fallback_reason: str,
) -> DashboardDataset:
    req_path = parquet_dir / "fact_requests.parquet"
    fw_path = parquet_dir / "fact_firewall_events.parquet"
    sc_path = parquet_dir / "ip_threat_scorecard.parquet"

    if not req_path.is_file():
        raise FileNotFoundError(
            f"Neither PostgreSQL nor Parquet exports at {parquet_dir} are available "
            f"(DB error: {fallback_reason})"
        )

    fact_req = pd.read_parquet(req_path)
    fact_fw = pd.read_parquet(fw_path) if fw_path.is_file() else pd.DataFrame()
    scorecard = pd.read_parquet(sc_path) if sc_path.is_file() else pd.DataFrame()

    t = settings.thresholds
    cfg_dict: dict[str, float | int] = {
        "brute_force_window_minutes": t.brute_force.window_minutes,
        "brute_force_min_failures": t.brute_force.min_failures,
        "directory_scan_window_minutes": t.directory_scan.window_minutes,
        "directory_scan_min_distinct_404": t.directory_scan.min_distinct_404_paths,
        "volumetric_rolling_window_hours": t.volumetric_anomaly.rolling_window_hours,
        "volumetric_z_score_threshold": t.volumetric_anomaly.z_score_threshold,
        "endpoint_min_requests": t.endpoint_reliability.min_requests,
        "endpoint_warning_5xx_pct": t.endpoint_reliability.warning_5xx_pct,
        "endpoint_high_5xx_pct": t.endpoint_reliability.high_5xx_pct,
        "port_scan_window_minutes": t.port_scan.window_minutes,
        "port_scan_min_distinct_ports": t.port_scan.min_distinct_dropped_ports,
        "band_block_min": t.threat_score.action_bands.block_min,
        "band_rate_limit_min": t.threat_score.action_bands.rate_limit_min,
        "band_monitor_min": t.threat_score.action_bands.monitor_min,
    }

    if not fact_req.empty:
        fact_req["event_time"] = _to_utc_series(fact_req["event_time"])
        fact_req["hour_bucket"] = _to_utc_series(fact_req["hour_bucket"])
        fact_req["client_type"] = fact_req["client_type"].astype(str)
        fact_req["status_category"] = fact_req["status_category"].astype(str)
        fact_req["endpoint_path"] = fact_req["endpoint_path"].astype(str)
        fact_req["ip_address"] = fact_req["ip_address"].astype(str)

    if not fact_fw.empty:
        fact_fw["event_time"] = _to_utc_series(fact_fw["event_time"])
        fact_fw["hour_bucket"] = _to_utc_series(fact_fw["hour_bucket"])
        fact_fw["action"] = fact_fw["action"].astype(str)
        fact_fw["src_ip"] = fact_fw["src_ip"].astype(str)

    for col in ("first_seen", "last_seen"):
        if col in scorecard.columns and not scorecard.empty:
            scorecard[col] = _to_utc_series(scorecard[col])

    # Derive KPI summary
    total_req = len(fact_req)
    unique_ips = int(fact_req["ip_address"].nunique()) if total_req else 0
    cnt_4xx = int(((fact_req["status_code"] >= 400) & (fact_req["status_code"] <= 499)).sum())
    cnt_5xx = int(((fact_req["status_code"] >= 500) & (fact_req["status_code"] <= 599)).sum())
    cnt_err = int((fact_req["status_code"] >= 400).sum())
    total_gb = float(fact_req["bytes_sent"].sum()) / (1024.0**3) if total_req else 0.0
    fw_drop_pct = (
        100.0 * float((fact_fw["action"] == "DROP").sum()) / len(fact_fw)
        if not fact_fw.empty
        else 0.0
    )
    flagged_ips = (
        int((scorecard["threat_score"] >= t.threat_score.action_bands.rate_limit_min).sum())
        if not scorecard.empty
        else 0
    )

    kpi_summary: dict[str, float | int] = {
        "total_requests": total_req,
        "unique_ips": unique_ips,
        "pct_4xx": (100.0 * cnt_4xx / total_req) if total_req else 0.0,
        "pct_5xx": (100.0 * cnt_5xx / total_req) if total_req else 0.0,
        "overall_error_rate_pct": (100.0 * cnt_err / total_req) if total_req else 0.0,
        "total_bandwidth_gb": total_gb,
        "flagged_high_risk_ips": flagged_ips,
        "firewall_drop_rate_pct": fw_drop_pct,
    }

    # Derive status_category summary
    if fact_req.empty:
        status_sum = pd.DataFrame(
            columns=[
                "hour_bucket",
                "client_type",
                "status_category",
                "request_count",
                "error_count",
                "total_bytes_sent",
            ]
        )
    else:
        fact_req["is_err"] = (fact_req["status_code"] >= 400).astype("int64")
        status_sum = (
            fact_req.groupby(["hour_bucket", "client_type", "status_category"], as_index=False)
            .agg(
                request_count=("status_code", "size"),
                error_count=("is_err", "sum"),
                total_bytes_sent=("bytes_sent", "sum"),
            )
            .sort_values(["hour_bucket", "client_type", "status_category"])
            .reset_index(drop=True)
        )

    # Derive hourly traffic anomalies matching SQL vw_hourly_traffic_anomalies
    hourly = _derive_hourly_anomalies_pandas(
        fact_req,
        rolling_window_hours=t.volumetric_anomaly.rolling_window_hours,
        z_threshold=t.volumetric_anomaly.z_score_threshold,
    )

    # Derive endpoint hourly & endpoint overall reliability
    ep_hourly, ep_health = _derive_endpoint_health_pandas(
        fact_req,
        min_requests=t.endpoint_reliability.min_requests,
        warning_5xx_pct=t.endpoint_reliability.warning_5xx_pct,
        high_5xx_pct=t.endpoint_reliability.high_5xx_pct,
    )

    # Derive 7x24 heatmap
    heatmap = _derive_heatmap_pandas(fact_req)

    # Derive brute force & directory scanners summaries from scorecard/fact_requests
    brute_suspects = _derive_brute_force_pandas(fact_req, t.brute_force.min_failures)
    dir_scanners = _derive_directory_scanners_pandas(
        fact_req,
        window_minutes=t.directory_scan.window_minutes,
        min_distinct_404=t.directory_scan.min_distinct_404_paths,
    )

    return DashboardDataset(
        source_mode="parquet",
        source_detail=f"Parquet fallback ({parquet_dir}): {fallback_reason}",
        kpi_summary=kpi_summary,
        hourly_anomalies=hourly,
        status_summary=status_sum,
        endpoint_health=ep_health,
        endpoint_hourly=ep_hourly,
        heatmap_matrix=heatmap,
        brute_force_suspects=brute_suspects,
        directory_scanners=dir_scanners,
        ip_scorecard=scorecard,
        parquet_dir=parquet_dir,
        config_thresholds=cfg_dict,
    )


def _derive_hourly_anomalies_pandas(
    fact_req: pd.DataFrame, *, rolling_window_hours: int, z_threshold: float
) -> pd.DataFrame:
    cols = [
        "hour_bucket",
        "request_count",
        "error_count",
        "rolling_mean",
        "rolling_std",
        "z_score",
        "is_anomaly",
    ]
    if fact_req.empty:
        return pd.DataFrame(columns=cols)

    agg = (
        fact_req.assign(is_err=(fact_req["status_code"] >= 400).astype("int64"))
        .groupby("hour_bucket", as_index=False)
        .agg(request_count=("status_code", "size"), error_count=("is_err", "sum"))
    )
    full_idx = pd.date_range(
        agg["hour_bucket"].min(), agg["hour_bucket"].max(), freq="1h", tz="UTC"
    )
    series_df = (
        agg.set_index("hour_bucket")
        .reindex(full_idx, fill_value=0)
        .rename_axis("hour_bucket")
        .reset_index()
    )

    shifted = series_df["request_count"].shift(1)
    roll = shifted.rolling(window=rolling_window_hours, min_periods=1)
    mean_s = roll.mean().fillna(0.0)
    std_s = roll.std(ddof=1).fillna(0.0)
    prev_cnt = roll.count().fillna(0)

    z_scores = ((series_df["request_count"] - mean_s) / std_s.where(std_s > 0.0)).fillna(0.0)
    warmed_up = (len(series_df) < rolling_window_hours) | (prev_cnt >= rolling_window_hours)
    is_anom = warmed_up & (std_s > 0.0) & (z_scores > z_threshold)

    series_df["rolling_mean"] = mean_s.astype("float64")
    series_df["rolling_std"] = std_s.astype("float64")
    series_df["z_score"] = z_scores.astype("float64")
    series_df["is_anomaly"] = is_anom.astype(bool)
    return series_df[cols]


def _derive_endpoint_health_pandas(
    fact_req: pd.DataFrame,
    *,
    min_requests: int,
    warning_5xx_pct: float,
    high_5xx_pct: float,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    hourly_cols = [
        "endpoint_path",
        "hour_bucket",
        "total_requests",
        "error_5xx_count",
        "pct_5xx",
        "total_bytes_served",
    ]
    health_cols = [
        "endpoint_path",
        "total_requests",
        "error_4xx_count",
        "error_5xx_count",
        "pct_4xx",
        "pct_5xx",
        "total_bytes_served",
        "health_status",
        "peak_2h_start_utc",
        "peak_2h_requests",
        "peak_2h_5xx_count",
        "peak_2h_5xx_pct",
    ]
    if fact_req.empty:
        return pd.DataFrame(columns=hourly_cols), pd.DataFrame(columns=health_cols)

    df = fact_req.assign(
        is_4xx=((fact_req["status_code"] >= 400) & (fact_req["status_code"] <= 499)).astype(
            "int64"
        ),
        is_5xx=((fact_req["status_code"] >= 500) & (fact_req["status_code"] <= 599)).astype(
            "int64"
        ),
    )
    ep_hourly = (
        df.groupby(["endpoint_path", "hour_bucket"], as_index=False)
        .agg(
            total_requests=("status_code", "size"),
            error_5xx_count=("is_5xx", "sum"),
            total_bytes_served=("bytes_sent", "sum"),
        )
        .sort_values(["hour_bucket", "endpoint_path"])
        .reset_index(drop=True)
    )
    ep_hourly["pct_5xx"] = 100.0 * ep_hourly["error_5xx_count"] / ep_hourly["total_requests"]

    overall = (
        df.groupby("endpoint_path", as_index=False)
        .agg(
            total_requests=("status_code", "size"),
            error_4xx_count=("is_4xx", "sum"),
            error_5xx_count=("is_5xx", "sum"),
            total_bytes_served=("bytes_sent", "sum"),
        )
        .copy()
    )
    overall = overall.loc[overall["total_requests"] >= min_requests].copy()
    if overall.empty:
        return ep_hourly[hourly_cols], pd.DataFrame(columns=health_cols)

    overall["pct_4xx"] = 100.0 * overall["error_4xx_count"] / overall["total_requests"]
    overall["pct_5xx"] = 100.0 * overall["error_5xx_count"] / overall["total_requests"]

    # Peak 2-hour sliding window over hourly buckets per endpoint
    peak_rows: list[dict[str, Any]] = []
    for ep_path, grp in ep_hourly.groupby("endpoint_path"):
        g = grp.sort_values("hour_bucket").reset_index(drop=True)
        best_pct = 0.0
        best_start: pd.Timestamp | None = None
        best_reqs = 0
        best_5xx = 0
        for idx in range(len(g)):
            cur_hr = g.loc[idx, "hour_bucket"]
            win = g.loc[
                (g["hour_bucket"] >= cur_hr - pd.Timedelta(hours=1)) & (g["hour_bucket"] <= cur_hr)
            ]
            w_req = int(win["total_requests"].sum())
            if w_req < min_requests:
                continue
            w_5xx = int(win["error_5xx_count"].sum())
            w_pct = 100.0 * w_5xx / w_req
            if w_pct > best_pct:
                best_pct = w_pct
                best_start = win["hour_bucket"].min()
                best_reqs = w_req
                best_5xx = w_5xx
        peak_rows.append(
            {
                "endpoint_path": ep_path,
                "peak_2h_start_utc": best_start,
                "peak_2h_requests": best_reqs,
                "peak_2h_5xx_count": best_5xx,
                "peak_2h_5xx_pct": best_pct,
            }
        )
    peaks_df = pd.DataFrame(peak_rows)
    merged = overall.merge(peaks_df, on="endpoint_path", how="left")
    effective_5xx = merged[["pct_5xx", "peak_2h_5xx_pct"]].max(axis=1)
    merged["health_status"] = "Healthy"
    merged.loc[effective_5xx >= warning_5xx_pct, "health_status"] = "Warning"
    merged.loc[effective_5xx >= high_5xx_pct, "health_status"] = "Critical"
    merged["_sort_key"] = effective_5xx
    merged = (
        merged.sort_values(
            by=["_sort_key", "pct_5xx", "error_5xx_count", "total_requests"],
            ascending=[False, False, False, False],
        )
        .drop(columns=["_sort_key"])
        .reset_index(drop=True)
    )
    return ep_hourly[hourly_cols], merged[health_cols]


def _derive_heatmap_pandas(fact_req: pd.DataFrame) -> pd.DataFrame:
    day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
    grid = pd.DataFrame(
        [(d, day_names[d], h) for d in range(7) for h in range(24)],
        columns=["day_of_week", "day_name", "hour_of_day"],
    )
    if fact_req.empty:
        grid["request_count"] = 0
        grid["error_count"] = 0
        grid["error_rate_pct"] = 0.0
        return grid

    req = fact_req.assign(
        day_of_week=fact_req["event_time"].dt.day_of_week,
        hour_of_day=fact_req["event_time"].dt.hour,
        is_err=(fact_req["status_code"] >= 400).astype("int64"),
    )
    agg = req.groupby(["day_of_week", "hour_of_day"], as_index=False).agg(
        request_count=("status_code", "size"), error_count=("is_err", "sum")
    )
    merged = grid.merge(agg, on=["day_of_week", "hour_of_day"], how="left")
    merged["request_count"] = merged["request_count"].fillna(0).astype("int64")
    merged["error_count"] = merged["error_count"].fillna(0).astype("int64")
    merged["error_rate_pct"] = (
        100.0
        * merged["error_count"].astype("float64")
        / merged["request_count"].clip(lower=1).astype("float64")
    ).where(merged["request_count"] > 0, 0.0)
    return merged


def _derive_brute_force_pandas(fact_req: pd.DataFrame, min_failures: int) -> pd.DataFrame:
    cols = [
        "ip_address",
        "first_seen",
        "last_seen",
        "peak_burst_count",
        "target_endpoints",
        "total_failures",
        "dominant_client_type",
    ]
    if fact_req.empty:
        return pd.DataFrame(columns=cols)
    auth = fact_req.loc[fact_req["status_code"].isin([401, 403])].sort_values(
        ["ip_address", "event_time"]
    )
    rows: list[dict[str, Any]] = []
    for ip_addr, grp in auth.groupby("ip_address"):
        times = grp["event_time"].tolist()
        left = 0
        peak = 0
        for right, t_val in enumerate(times):
            while (t_val - times[left]).total_seconds() > 300:
                left += 1
            peak = max(peak, right - left + 1)
        if peak >= min_failures:
            rows.append(
                {
                    "ip_address": str(ip_addr),
                    "first_seen": times[0],
                    "last_seen": times[-1],
                    "peak_burst_count": peak,
                    "target_endpoints": sorted(grp["endpoint_path"].astype(str).unique().tolist()),
                    "total_failures": len(grp),
                    "dominant_client_type": str(grp["client_type"].mode().iloc[0]),
                }
            )
    if not rows:
        return pd.DataFrame(columns=cols)
    return (
        pd.DataFrame(rows).sort_values("peak_burst_count", ascending=False).reset_index(drop=True)
    )


def _derive_directory_scanners_pandas(
    fact_req: pd.DataFrame, *, window_minutes: int, min_distinct_404: int
) -> pd.DataFrame:
    cols = [
        "ip_address",
        "window_start_utc",
        "first_seen",
        "last_seen",
        "distinct_404_paths",
        "total_404_requests",
        "scan_rate_per_min",
        "ua_fingerprint",
        "client_type",
        "is_known_bot",
        "sensitive_path_hits",
        "scanner_classification",
    ]
    if fact_req.empty:
        return pd.DataFrame(columns=cols)
    nf = fact_req.loc[fact_req["status_code"] == 404].copy()
    if nf.empty:
        return pd.DataFrame(columns=cols)
    nf["window_start_utc"] = nf["event_time"].dt.floor(f"{window_minutes}min")
    rows: list[dict[str, Any]] = []
    for (ip_addr, win_start), grp in nf.groupby(["ip_address", "window_start_utc"]):
        d404 = int(grp["endpoint_path"].nunique())
        if d404 < min_distinct_404:
            continue
        t0 = grp["event_time"].min()
        t1 = grp["event_time"].max()
        dur_mins = max((t1 - t0).total_seconds() / 60.0, 1.0)
        ctype = str(grp["client_type"].mode().iloc[0])
        is_bot = ctype == "Known Bot"
        ua_val = str(grp["user_agent"].mode().iloc[0]) if "user_agent" in grp.columns else ctype
        sens = int(
            grp["endpoint_path"]
            .astype(str)
            .str.contains(
                r"\.env|\.git|wp-admin|wp-login|phpmyadmin|\.bak|\.sql|passwd|admin|secret|ssh|aws",
                regex=True,
                case=False,
            )
            .sum()
        )
        rows.append(
            {
                "ip_address": str(ip_addr),
                "window_start_utc": win_start,
                "first_seen": t0,
                "last_seen": t1,
                "distinct_404_paths": d404,
                "total_404_requests": len(grp),
                "scan_rate_per_min": len(grp) / dur_mins,
                "ua_fingerprint": ua_val,
                "client_type": ctype,
                "is_known_bot": is_bot,
                "sensitive_path_hits": sens,
                "scanner_classification": "Known Bot" if is_bot else "Malicious Scanner",
            }
        )
    if not rows:
        return pd.DataFrame(columns=cols)
    return (
        pd.DataFrame(rows).sort_values("distinct_404_paths", ascending=False).reset_index(drop=True)
    )


def apply_dashboard_filters(
    dataset: DashboardDataset,
    *,
    start_date: pd.Timestamp | None = None,
    end_date: pd.Timestamp | None = None,
    client_types: tuple[str, ...] | list[str] = ALL_CLIENT_TYPES,
    risk_bands: tuple[str, ...] | list[str] = ALL_RISK_BANDS,
) -> FilteredDashboardView:
    """Filter loaded views by UTC date range, client_type, and scorecard risk bands."""
    selected_clients = set(client_types) if client_types else set(ALL_CLIENT_TYPES)
    selected_bands = set(risk_bands) if risk_bands else set(ALL_RISK_BANDS)

    ss = dataset.status_summary
    if not ss.empty:
        full_min = ss["hour_bucket"].min()
        full_max = ss["hour_bucket"].max()
    elif not dataset.hourly_anomalies.empty:
        full_min = dataset.hourly_anomalies["hour_bucket"].min()
        full_max = dataset.hourly_anomalies["hour_bucket"].max()
    else:
        full_min = pd.Timestamp("2026-01-01T00:00:00Z")
        full_max = pd.Timestamp("2026-01-01T00:00:00Z")

    s_utc = (
        start_date.tz_convert("UTC")
        if (start_date is not None and start_date.tzinfo)
        else (start_date.tz_localize("UTC") if start_date is not None else full_min.floor("D"))
    )
    e_utc = (
        end_date.tz_convert("UTC")
        if (end_date is not None and end_date.tzinfo)
        else (
            end_date.tz_localize("UTC")
            if end_date is not None
            else (full_max.floor("D") + pd.Timedelta(days=1) - pd.Timedelta(seconds=1))
        )
    )

    date_narrowed = (s_utc > full_min.floor("D")) or (
        e_utc < full_max.floor("D") + pd.Timedelta(days=1) - pd.Timedelta(seconds=1)
    )
    clients_narrowed = selected_clients != set(ALL_CLIENT_TYPES)
    bands_narrowed = selected_bands != set(ALL_RISK_BANDS)
    is_filtered = bool(date_narrowed or clients_narrowed or bands_narrowed)

    # Filter IP scorecard by risk_band, client_type, and activity overlapping window
    sc = dataset.ip_scorecard.copy()
    if not sc.empty:
        sc = sc.loc[
            sc["dominant_client_type"].isin(selected_clients)
            & sc["recommended_action"].isin(selected_bands)
            & (sc["last_seen"] >= s_utc)
            & (sc["first_seen"] <= e_utc)
        ].copy()

    # Filter status summary by date range & client_type
    ss_f = ss.copy()
    if not ss_f.empty:
        ss_f = ss_f.loc[
            (ss_f["hour_bucket"] >= s_utc)
            & (ss_f["hour_bucket"] <= e_utc)
            & (ss_f["client_type"].isin(selected_clients))
        ].copy()

    # Hourly series retains baseline Z-score markers while adjusting request counts if filtered
    ha = dataset.hourly_anomalies.copy()
    if not ha.empty:
        ha = ha.loc[(ha["hour_bucket"] >= s_utc) & (ha["hour_bucket"] <= e_utc)].copy()
        if clients_narrowed and not ss_f.empty:
            per_hr = ss_f.groupby("hour_bucket", as_index=False).agg(
                filtered_requests=("request_count", "sum"),
                filtered_errors=("error_count", "sum"),
            )
            ha = ha.merge(per_hr, on="hour_bucket", how="left")
            ha["request_count"] = ha["filtered_requests"].fillna(0).astype("int64")
            ha["error_count"] = ha["filtered_errors"].fillna(0).astype("int64")
            ha = ha.drop(columns=["filtered_requests", "filtered_errors"])
        elif clients_narrowed and ss_f.empty:
            ha["request_count"] = 0
            ha["error_count"] = 0

    ep_hourly = dataset.endpoint_hourly.copy()
    if not ep_hourly.empty:
        ep_hourly = ep_hourly.loc[
            (ep_hourly["hour_bucket"] >= s_utc) & (ep_hourly["hour_bucket"] <= e_utc)
        ].copy()

    # Recompute status breakdown summary
    if ss_f.empty:
        status_breakdown = pd.DataFrame(
            columns=["status_category", "request_count", "error_count", "total_bytes_sent"]
        )
    else:
        status_breakdown = (
            ss_f.groupby("status_category", as_index=False)
            .agg(
                request_count=("request_count", "sum"),
                error_count=("error_count", "sum"),
                total_bytes_sent=("total_bytes_sent", "sum"),
            )
            .sort_values("status_category")
            .reset_index(drop=True)
        )

    # Recompute heatmap when narrowed; use exact SQL heatmap when unfiltered
    if not is_filtered or not ss_f.empty and not date_narrowed and not clients_narrowed:
        heatmap = dataset.heatmap_matrix.copy()
    else:
        day_names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]
        grid = pd.DataFrame(
            [(d, day_names[d], h) for d in range(7) for h in range(24)],
            columns=["day_of_week", "day_name", "hour_of_day"],
        )
        if ss_f.empty:
            heatmap = grid.assign(request_count=0, error_count=0, error_rate_pct=0.0)
        else:
            agg_hm = (
                ss_f.assign(
                    day_of_week=ss_f["hour_bucket"].dt.day_of_week,
                    hour_of_day=ss_f["hour_bucket"].dt.hour,
                )
                .groupby(["day_of_week", "hour_of_day"], as_index=False)
                .agg(request_count=("request_count", "sum"), error_count=("error_count", "sum"))
            )
            heatmap = grid.merge(agg_hm, on=["day_of_week", "hour_of_day"], how="left")
            heatmap["request_count"] = heatmap["request_count"].fillna(0).astype("int64")
            heatmap["error_count"] = heatmap["error_count"].fillna(0).astype("int64")
            heatmap["error_rate_pct"] = (
                100.0
                * heatmap["error_count"].astype("float64")
                / heatmap["request_count"].clip(lower=1).astype("float64")
            ).where(heatmap["request_count"] > 0, 0.0)

    # Exact parity with vw_kpi_executive_summary when unfiltered
    if not is_filtered:
        kpi_metrics = dict(dataset.kpi_summary)
    else:
        tot_req = int(ss_f["request_count"].sum()) if not ss_f.empty else 0
        tot_err = int(ss_f["error_count"].sum()) if not ss_f.empty else 0
        c_4xx = (
            int(ss_f.loc[ss_f["status_category"] == "4xx Client Error", "request_count"].sum())
            if not ss_f.empty
            else 0
        )
        c_5xx = (
            int(ss_f.loc[ss_f["status_category"] == "5xx Server Error", "request_count"].sum())
            if not ss_f.empty
            else 0
        )
        tot_gb = float(ss_f["total_bytes_sent"].sum()) / (1024.0**3) if not ss_f.empty else 0.0
        rate_min = float(dataset.config_thresholds.get("band_rate_limit_min", 60.0))
        flagged = int((sc["threat_score"] >= rate_min).sum()) if not sc.empty else 0
        kpi_metrics = {
            "total_requests": tot_req,
            "unique_ips": len(sc) if not sc.empty else 0,
            "pct_4xx": (100.0 * c_4xx / tot_req) if tot_req > 0 else 0.0,
            "pct_5xx": (100.0 * c_5xx / tot_req) if tot_req > 0 else 0.0,
            "overall_error_rate_pct": (100.0 * tot_err / tot_req) if tot_req > 0 else 0.0,
            "total_bandwidth_gb": tot_gb,
            "flagged_high_risk_ips": flagged,
            "firewall_drop_rate_pct": float(dataset.kpi_summary["firewall_drop_rate_pct"]),
        }

    return FilteredDashboardView(
        dataset=dataset,
        kpi_metrics=kpi_metrics,
        hourly_series=ha,
        status_breakdown=status_breakdown,
        endpoint_health=dataset.endpoint_health.copy(),
        endpoint_hourly=ep_hourly,
        heatmap_matrix=heatmap,
        ip_scorecard=sc,
        is_filtered=is_filtered,
    )


def load_ip_drilldown(
    dataset: DashboardDataset,
    *,
    ip_address: str,
    config_path: Path = Path("config/thresholds.yaml"),
    env_path: Path | None = Path(".env"),
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Load per-IP web activity timeline and firewall DROP/DENY events safely."""
    if not ip_address:
        return pd.DataFrame(), pd.DataFrame()

    if dataset.source_mode == "postgresql":
        settings = load_settings(
            thresholds_path=config_path,
            env_path=env_path if (env_path is not None and env_path.is_file()) else None,
        )
        engine = build_engine(settings, read_only=True)
        try:
            with engine.connect() as conn:
                web_df = pd.read_sql_query(
                    text("SELECT * FROM vw_ip_activity_timeline WHERE ip_address = :ip"),
                    conn,
                    params={"ip": ip_address},
                )
                fw_df = pd.read_sql_query(
                    text(
                        "SELECT * FROM vw_firewall_drop_events "
                        "WHERE src_ip = :ip ORDER BY event_time"
                    ),
                    conn,
                    params={"ip": ip_address},
                )
            return web_df, fw_df
        finally:
            engine.dispose()

    req_path = dataset.parquet_dir / "fact_requests.parquet"
    fw_path = dataset.parquet_dir / "fact_firewall_events.parquet"
    web_df = pd.DataFrame()
    fw_df = pd.DataFrame()
    if req_path.is_file():
        reqs = pd.read_parquet(req_path)
        sub = reqs.loc[reqs["ip_address"].astype(str) == ip_address].copy()
        if not sub.empty:
            sub["hour_bucket"] = _to_utc_series(sub["hour_bucket"])
            sub["user_agent"] = (
                sub["user_agent"].astype(str)
                if "user_agent" in sub.columns
                else sub["client_type"].astype(str)
            )
            sub["is_err"] = (sub["status_code"] >= 400).astype("int64")
            web_df = (
                sub.groupby(
                    [
                        "ip_address",
                        "hour_bucket",
                        "endpoint_path",
                        "client_type",
                        "user_agent",
                        "status_code",
                    ],
                    as_index=False,
                )
                .agg(
                    request_count=("status_code", "size"),
                    error_count=("is_err", "sum"),
                    total_bytes_sent=("bytes_sent", "sum"),
                )
                .sort_values("hour_bucket")
                .reset_index(drop=True)
            )
    if fw_path.is_file():
        fw = pd.read_parquet(fw_path)
        fw_df = fw.loc[
            (fw["src_ip"].astype(str) == ip_address) & (fw["action"].isin(["DROP", "DENY"]))
        ].copy()
    return web_df, fw_df
