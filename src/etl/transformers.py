"""Pandas 3.x Copy-on-Write-safe chunk transformers, deduplication keys, and IP anonymization."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
from collections import Counter
from collections.abc import Callable
from functools import lru_cache
from urllib.parse import unquote

import numpy as np
import pandas as pd

from src.etl.parsers import classify_user_agent

STATUS_CATEGORIES: tuple[str, ...] = (
    "2xx Success",
    "3xx Redirect",
    "4xx Client Error",
    "5xx Server Error",
    "Other",
)


@lru_cache(maxsize=65536)
def normalize_endpoint(raw_endpoint: str) -> str:
    """Strip query/fragment, percent-decode, and normalize empty paths to '/'."""
    base = raw_endpoint.split("?", 1)[0].split("#", 1)[0].strip()
    if not base:
        return "/"
    if base == "*":
        return "*"
    decoded = unquote(base).strip()
    if not decoded:
        return "/"
    while "//" in decoded:
        decoded = decoded.replace("//", "/")
    if not decoded.startswith("/"):
        decoded = "/" + decoded
    return decoded


def make_ip_anonymizer(mode: str, hmac_key: str) -> Callable[[str], str]:
    """Create a cached IP anonymizer supporting 'hmac' and 'truncate' modes."""
    normalized_mode = mode.strip().lower()
    if normalized_mode == "hmac":
        if not hmac_key:
            raise ValueError("ANON_HMAC_KEY must be non-empty for 'hmac' anonymization mode.")
        key_bytes = hmac_key.encode("utf-8")

        @lru_cache(maxsize=65536)
        def _hmac_ip(raw_ip: str) -> str:
            canonical = str(ipaddress.ip_address(raw_ip.strip()))
            digest = hmac.new(key_bytes, canonical.encode("utf-8"), hashlib.sha256).hexdigest()
            return f"anon_{digest[:24]}"

        return _hmac_ip

    if normalized_mode == "truncate":

        @lru_cache(maxsize=65536)
        def _truncate_ip(raw_ip: str) -> str:
            addr = ipaddress.ip_address(raw_ip.strip())
            if isinstance(addr, ipaddress.IPv4Address):
                return str(ipaddress.ip_network(f"{addr}/24", strict=False))
            return str(ipaddress.ip_network(f"{addr}/48", strict=False))

        return _truncate_ip

    raise ValueError(f"Unsupported anonymize_mode {mode!r}; expected 'hmac' or 'truncate'.")


def compute_ordinal_dedup_keys(
    raw_lines: list[str],
    occurrence_counts: Counter[bytes] | None = None,
) -> list[str]:
    """Compute SHA-256(normalized_raw_line || ordinal) per occurrence index in a file."""
    counts = occurrence_counts if occurrence_counts is not None else Counter()
    keys: list[str] = []
    for raw in raw_lines:
        normalized = raw.strip()
        line_digest = hashlib.blake2b(normalized.encode("utf-8"), digest_size=16).digest()
        ordinal = counts[line_digest]
        counts[line_digest] = ordinal + 1
        dedup_payload = f"{normalized}||{ordinal}".encode()
        keys.append(hashlib.sha256(dedup_payload).hexdigest())
    return keys


def _derive_status_categories(status_series: pd.Series) -> pd.Series:
    codes = status_series.to_numpy(dtype=np.int16)
    conditions = [
        (codes >= 200) & (codes <= 299),
        (codes >= 300) & (codes <= 399),
        (codes >= 400) & (codes <= 499),
        (codes >= 500) & (codes <= 599),
    ]
    choices = [
        "2xx Success",
        "3xx Redirect",
        "4xx Client Error",
        "5xx Server Error",
    ]
    labels = np.select(conditions, choices, default="Other")
    return pd.Series(labels, index=status_series.index, dtype="string")


def transform_web_chunk(
    df: pd.DataFrame,
    *,
    occurrence_counts: Counter[bytes] | None = None,
    anonymize_ip: bool = False,
    anonymize_mode: str = "hmac",
    hmac_key: str = "",
) -> pd.DataFrame:
    """Transform a validated web log chunk using Pandas 3.x CoW-safe operations."""
    expected_cols = [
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
    ]
    if df.empty:
        return pd.DataFrame(
            {
                col: pd.Series(
                    dtype=(
                        "datetime64[ns, UTC]"
                        if col in ("event_time", "hour_bucket")
                        else "int16"
                        if col in ("day_of_week", "status_code")
                        else "int64"
                        if col == "bytes_sent"
                        else "string"
                    )
                )
                for col in expected_cols
            }
        )

    event_time = pd.to_datetime(df["event_time"], utc=True)
    hour_bucket = event_time.dt.floor("h")
    day_of_week = event_time.dt.day_of_week.astype("int16")

    raw_endpoints = df["raw_endpoint"].astype(str).tolist()
    endpoint_paths = [normalize_endpoint(val) for val in raw_endpoints]

    user_agents = df["user_agent"].astype(str).tolist()
    client_types = [classify_user_agent(ua) for ua in user_agents]

    raw_lines = df["raw_line"].astype(str).tolist()
    dedup_keys = compute_ordinal_dedup_keys(raw_lines, occurrence_counts)

    ip_series = df["ip_address"].astype("string")
    if anonymize_ip:
        anon = make_ip_anonymizer(anonymize_mode, hmac_key)
        ip_values = [anon(ip) for ip in ip_series.tolist()]
        ip_series = pd.Series(ip_values, index=df.index, dtype="string")

    status_codes = df["status_code"].astype("int16")
    status_categories = _derive_status_categories(status_codes)

    transformed = df.assign(
        dedup_key=pd.Series(dedup_keys, index=df.index, dtype="string"),
        event_time=event_time,
        hour_bucket=hour_bucket,
        day_of_week=day_of_week,
        ip_address=ip_series,
        ident=df["ident"].astype("string"),
        remote_user=df["remote_user"].astype("string"),
        method=df["method"].astype("string"),
        raw_endpoint=df["raw_endpoint"].astype("string"),
        endpoint_path=pd.Series(endpoint_paths, index=df.index, dtype="string"),
        protocol=df["protocol"].astype("string"),
        status_code=status_codes,
        status_category=status_categories,
        bytes_sent=df["bytes_sent"].fillna(0).astype("int64"),
        referer=df["referer"].astype("string"),
        user_agent=df["user_agent"].astype("string"),
        client_type=pd.Series(client_types, index=df.index, dtype="string"),
    )
    return transformed.loc[:, expected_cols]


def transform_firewall_chunk(
    df: pd.DataFrame,
    *,
    occurrence_counts: Counter[bytes] | None = None,
    anonymize_ip: bool = False,
    anonymize_mode: str = "hmac",
    hmac_key: str = "",
) -> pd.DataFrame:
    """Transform a validated firewall log chunk using Pandas 3.x CoW-safe operations."""
    expected_cols = [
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
    ]
    if df.empty:
        return pd.DataFrame(
            {
                col: pd.Series(
                    dtype=(
                        "datetime64[ns, UTC]"
                        if col in ("event_time", "hour_bucket")
                        else "int32"
                        if col == "dst_port"
                        else "int64"
                        if col == "bytes_transferred"
                        else "string"
                    )
                )
                for col in expected_cols
            }
        )

    event_time = pd.to_datetime(df["event_time"], utc=True)
    hour_bucket = event_time.dt.floor("h")

    raw_lines = df["raw_line"].astype(str).tolist()
    dedup_keys = compute_ordinal_dedup_keys(raw_lines, occurrence_counts)

    src_ip_series = df["src_ip"].astype("string")
    dst_ip_series = df["dst_ip"].astype("string")
    if anonymize_ip:
        anon = make_ip_anonymizer(anonymize_mode, hmac_key)
        src_ip_series = pd.Series(
            [anon(ip) for ip in src_ip_series.tolist()], index=df.index, dtype="string"
        )
        dst_ip_series = pd.Series(
            [anon(ip) for ip in dst_ip_series.tolist()], index=df.index, dtype="string"
        )

    transformed = df.assign(
        dedup_key=pd.Series(dedup_keys, index=df.index, dtype="string"),
        event_time=event_time,
        hour_bucket=hour_bucket,
        src_ip=src_ip_series,
        dst_ip=dst_ip_series,
        dst_port=df["dst_port"].astype("int32"),
        protocol=df["protocol"].astype("string"),
        action=df["action"].astype("string"),
        rule_id=df["rule_id"].astype("string"),
        bytes_transferred=df["bytes_transferred"].astype("int64"),
    )
    return transformed.loc[:, expected_cols]
