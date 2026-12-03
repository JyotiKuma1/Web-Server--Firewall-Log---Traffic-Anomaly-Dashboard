"""Unit tests for Pandas 3.x CoW-safe transformers, dedup keys, and IP anonymization."""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pandas as pd
import pytest
from src.etl.parsers import QuarantineWriter, parse_firewall_lines, parse_web_lines
from src.etl.transformers import (
    make_ip_anonymizer,
    normalize_endpoint,
    transform_firewall_chunk,
    transform_web_chunk,
)


def test_normalize_endpoint_cases() -> None:
    assert normalize_endpoint("/api/v1/products?page=2&sort=asc") == "/api/v1/products"
    assert normalize_endpoint("/docs/hello%20world#sec") == "/docs/hello world"
    assert normalize_endpoint("") == "/"
    assert normalize_endpoint("?only_query=1") == "/"
    assert normalize_endpoint("//api//v1/login") == "/api/v1/login"
    assert normalize_endpoint("*") == "*"


def test_golden_55_row_web_transformation() -> None:
    lines: list[tuple[int, str]] = []
    status_cycle = [101, 200, 301, 404, 503]
    expected_categories = [
        "Other",
        "2xx Success",
        "3xx Redirect",
        "4xx Client Error",
        "5xx Server Error",
    ]
    for idx in range(55):
        status = status_cycle[idx % len(status_cycle)]
        bytes_token = "-" if idx % 7 == 0 else str(100 + idx)
        lines.append(
            (
                idx + 1,
                f"198.51.100.{(idx % 10) + 1} - - [01/Oct/2026:14:{idx % 60:02d}:00 +0000] "
                f'"GET /api/v1/item%20{idx % 5}?p={idx} HTTP/1.1" {status} {bytes_token} '
                '"-" "curl/8.7.1"',
            )
        )

    parsed_df, lines_read, quarantined = parse_web_lines(lines)
    assert lines_read == 55
    assert quarantined == 0

    transformed = transform_web_chunk(parsed_df)
    assert len(transformed) == 55
    assert isinstance(transformed["event_time"].dtype, pd.DatetimeTZDtype)
    assert str(transformed["event_time"].dtype.tz) == "UTC"
    assert str(transformed["hour_bucket"].dtype.tz) == "UTC"
    assert transformed["day_of_week"].iloc[0] == 3  # 2026-10-01 is Thursday (3)

    for idx in range(55):
        assert transformed["endpoint_path"].iloc[idx] == f"/api/v1/item {idx % 5}"
        assert transformed["status_category"].iloc[idx] == expected_categories[idx % 5]
        expected_bytes = 0 if idx % 7 == 0 else 100 + idx
        assert transformed["bytes_sent"].iloc[idx] == expected_bytes
        assert transformed["client_type"].iloc[idx] == "Script/CLI"


def test_ordinal_dedup_key_preserves_identical_requests_across_chunks() -> None:
    identical_line = (
        '192.0.2.10 - - [01/Oct/2026:12:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "curl/8"'
    )
    chunk1_df, _, _ = parse_web_lines([(1, identical_line), (2, identical_line)])
    chunk2_df, _, _ = parse_web_lines([(3, identical_line)])

    counts: Counter[bytes] = Counter()
    t1 = transform_web_chunk(chunk1_df, occurrence_counts=counts)
    t2 = transform_web_chunk(chunk2_df, occurrence_counts=counts)

    # Identical requests in same file get distinct ordinal dedup keys (0, 1, 2)
    all_keys = t1["dedup_key"].tolist() + t2["dedup_key"].tolist()
    assert len(set(all_keys)) == 3

    # Re-reading an overlapping file starting from fresh counter reproduces key #0
    overlap_df, _, _ = parse_web_lines([(1, identical_line)])
    t_overlap = transform_web_chunk(overlap_df, occurrence_counts=Counter())
    assert t_overlap["dedup_key"].iloc[0] == all_keys[0]


def test_ip_anonymization_hmac_and_truncate_and_quarantine_redaction(tmp_path: Path) -> None:
    raw_ips = ["198.51.100.11", "198.51.100.12", "203.0.113.5", "2001:db8:1234:5678::1"]
    web_lines = [
        (
            idx + 1,
            f'{ip} - - [01/Oct/2026:12:00:0{idx} +0000] "GET / HTTP/1.1" 200 50 "-" "Mozilla/5.0"',
        )
        for idx, ip in enumerate(raw_ips)
    ]
    bad_line = (5, '198.51.100.11 - - [99/Bad/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "UA"')

    hmac_key = "test-secret-hmac-key"
    anon = make_ip_anonymizer("hmac", hmac_key)
    with QuarantineWriter(tmp_path, "batch-anon", "web", ip_redactor=anon) as writer:
        parsed_df, lines_read, quarantined = parse_web_lines(
            web_lines + [bad_line], quarantine_writer=writer
        )

    assert lines_read == 5
    assert quarantined == 1

    plain_df = transform_web_chunk(parsed_df, anonymize_ip=False)
    anon_df = transform_web_chunk(
        parsed_df, anonymize_ip=True, anonymize_mode="hmac", hmac_key=hmac_key
    )

    assert anon_df["ip_address"].nunique() == plain_df["ip_address"].nunique() == 4
    for raw_ip in raw_ips:
        assert not anon_df["ip_address"].str.contains(raw_ip, regex=False).any()
    q_text = (tmp_path / "batch-anon_web.jsonl").read_text(encoding="utf-8")
    assert "198.51.100.11" not in q_text
    assert json.loads(q_text.splitlines()[0])["reason_code"] == "BAD_TIMESTAMP"

    # Truncate mode (/24 IPv4, /48 IPv6)
    trunc_df = transform_web_chunk(parsed_df, anonymize_ip=True, anonymize_mode="truncate")
    assert trunc_df["ip_address"].tolist() == [
        "198.51.100.0/24",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "2001:db8:1234::/48",
    ]


def test_firewall_transformation_and_anonymization() -> None:
    fw_lines = [
        (1, "event_time,src_ip,dst_ip,dst_port,protocol,action,rule_id,bytes_transferred"),
        (2, "2026-10-01T12:15:00Z,198.51.100.99,10.10.1.10,22,TCP,DROP,R1,64"),
    ]
    fw_df, _, quarantined = parse_firewall_lines(fw_lines, expect_header=True)
    assert quarantined == 0

    transformed = transform_firewall_chunk(
        fw_df, anonymize_ip=True, anonymize_mode="hmac", hmac_key="fw-key"
    )
    assert len(transformed) == 1
    assert str(transformed["hour_bucket"].dtype.tz) == "UTC"
    assert transformed["src_ip"].iloc[0].startswith("anon_")
    assert transformed["dst_ip"].iloc[0].startswith("anon_")
    assert "198.51.100.99" not in transformed["src_ip"].iloc[0]


def test_invalid_anonymize_mode_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported anonymize_mode"):
        make_ip_anonymizer("rot13", "key")
