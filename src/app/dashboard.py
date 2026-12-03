"""Streamlit companion analytics dashboard for web & firewall anomaly investigation."""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from src.app.data_access import (
    ALL_CLIENT_TYPES,
    ALL_RISK_BANDS,
    OKABE_ITO,
    DashboardDataset,
    FilteredDashboardView,
    action_badge,
    apply_dashboard_filters,
    load_dashboard_data,
    severity_badge,
)


def configure_page() -> None:
    """Apply accessible Streamlit page configuration and WCAG-AA theme accents."""
    st.set_page_config(
        page_title="Web & Firewall Log Anomaly Analytics",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )


@st.cache_data(ttl=60, show_spinner="Loading warehouse analytics...")
def cached_load_dataset(prefer_source: str) -> DashboardDataset:
    """Cache read-only PostgreSQL or Parquet dataset across UI interactions."""
    return load_dashboard_data(
        config_path=Path("config/thresholds.yaml"),
        env_path=Path(".env"),
        parquet_dir=Path("data/processed"),
        prefer_source=prefer_source,
    )


def render_sidebar_controls(dataset: DashboardDataset) -> FilteredDashboardView:
    """Render sidebar data-source indicator and global filters returning filtered data."""
    st.sidebar.title("🛡️ Analytics Controls")
    source_choice = st.sidebar.selectbox(
        "Data Connector",
        options=["auto", "postgresql", "parquet"],
        index=0,
        help="Uses read-only bi_reader PostgreSQL views with automatic Parquet fallback.",
    )
    if source_choice != dataset.source_mode and not (
        source_choice == "auto" and dataset.source_mode == "postgresql"
    ):
        dataset = cached_load_dataset(source_choice)

    if dataset.source_mode == "postgresql":
        st.sidebar.success(f"Connected: {dataset.source_detail}")
    else:
        st.sidebar.warning(f"Offline Fallback: {dataset.source_detail}")

    if not dataset.hourly_anomalies.empty:
        min_d = dataset.hourly_anomalies["hour_bucket"].min().tz_convert("UTC").date()
        max_d = dataset.hourly_anomalies["hour_bucket"].max().tz_convert("UTC").date()
    else:
        min_d = pd.Timestamp("2026-10-01").date()
        max_d = pd.Timestamp("2026-10-10").date()

    date_sel = st.sidebar.date_input(
        "UTC Date Range",
        value=(min_d, max_d),
        min_value=min_d,
        max_value=max_d,
    )
    if isinstance(date_sel, tuple) and len(date_sel) == 2:
        start_d, end_d = date_sel
    else:
        start_d = end_d = min_d

    start_ts = pd.Timestamp(start_d).tz_localize("UTC")
    end_ts = pd.Timestamp(end_d).tz_localize("UTC") + pd.Timedelta(days=1) - pd.Timedelta(seconds=1)

    selected_clients = st.sidebar.multiselect(
        "Client Type",
        options=list(ALL_CLIENT_TYPES),
        default=list(ALL_CLIENT_TYPES),
    )
    selected_bands = st.sidebar.multiselect(
        "Risk Action Band",
        options=list(ALL_RISK_BANDS),
        default=list(ALL_RISK_BANDS),
    )

    st.sidebar.markdown("---")
    st.sidebar.caption(
        f"Okabe-Ito color-safe palette active ({OKABE_ITO['blue']} / {OKABE_ITO['vermilion']})"
    )

    return apply_dashboard_filters(
        dataset,
        start_date=start_ts,
        end_date=end_ts,
        client_types=selected_clients,
        risk_bands=selected_bands,
    )


def main() -> None:
    """Entrypoint for `streamlit run src/app/dashboard.py`."""
    configure_page()
    st.title("Web Server & Firewall Log Anomaly Analytics")

    try:
        dataset = cached_load_dataset("auto")
    except Exception as exc:
        st.error(f"Unable to load analytics data from PostgreSQL or Parquet: {exc}")
        return

    view = render_sidebar_controls(dataset)
    kpi = view.kpi_metrics

    cols = st.columns(6)
    cols[0].metric("Total Requests", f"{int(kpi['total_requests']):,}")
    cols[1].metric("Unique IPs", f"{int(kpi['unique_ips']):,}")
    cols[2].metric("Overall Error Rate", f"{float(kpi['overall_error_rate_pct']):.2f}%")
    cols[3].metric("Flagged High-Risk IPs", f"{int(kpi['flagged_high_risk_ips']):,}")
    cols[4].metric("Total Bandwidth (GB)", f"{float(kpi['total_bandwidth_gb']):.4f}")
    cols[5].metric("Firewall Drop Rate", f"{float(kpi['firewall_drop_rate_pct']):.2f}%")

    st.subheader("Filtered IP Threat Scorecard Preview")
    if view.ip_scorecard.empty:
        st.info("No IPs match the current sidebar filters.")
    else:
        preview = view.ip_scorecard.head(15).copy()
        preview["action_badge"] = preview["recommended_action"].map(action_badge)
        preview["severity"] = preview["recommended_action"].map(
            lambda act: severity_badge(
                "Critical"
                if act == "Block IP Immediately"
                else "High"
                if act == "Apply Rate Limit"
                else "Medium"
                if act == "Monitor"
                else "Low"
            )
        )
        st.dataframe(
            preview[
                [
                    "ip_address",
                    "severity",
                    "action_badge",
                    "threat_score",
                    "total_requests",
                    "dominant_client_type",
                    "risk_drivers",
                ]
            ],
            use_container_width=True,
            hide_index=True,
        )


if __name__ == "__main__":
    main()
