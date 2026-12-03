"""Unit tests for synthetic web and firewall log generation."""

from __future__ import annotations

import csv
from pathlib import Path

import pytest
from src.generator.generate_logs import app, generate_baseline_logs
from typer.testing import CliRunner


def test_generator_is_byte_deterministic(tmp_path: Path) -> None:
    out_a = tmp_path / "run_a"
    out_b = tmp_path / "run_b"

    sum_a = generate_baseline_logs(
        seed=42,
        days=7,
        target_lines=5000,
        malformed_rate=0.01,
        out_dir=out_a,
        strict_bounds=False,
    )
    sum_b = generate_baseline_logs(
        seed=42,
        days=7,
        target_lines=5000,
        malformed_rate=0.01,
        out_dir=out_b,
        strict_bounds=False,
    )

    assert sum_a.web_sha256 == sum_b.web_sha256
    assert sum_a.firewall_sha256 == sum_b.firewall_sha256
    assert sum_a.malformed_injected == sum_b.malformed_injected == 50


def test_generator_line_tolerance_diurnal_ratio_and_firewall_domain(tmp_path: Path) -> None:
    summary = generate_baseline_logs(
        seed=7,
        days=10,
        target_lines=10_000,
        malformed_rate=0.002,
        out_dir=tmp_path,
        strict_bounds=False,
    )

    assert abs(summary.web_lines_written - 10_000) <= 100
    assert summary.malformed_injected == 20
    assert summary.daytime_to_night_ratio >= 3.0

    with summary.firewall_csv_path.open("r", encoding="utf-8") as handle:
        reader = csv.DictReader(handle)
        assert reader.fieldnames == [
            "event_time",
            "src_ip",
            "dst_ip",
            "dst_port",
            "protocol",
            "action",
            "rule_id",
            "bytes_transferred",
        ]
        actions = {row["action"] for row in reader}
    assert actions == {"ALLOW", "DENY", "DROP"}


def test_generator_cli_enforces_bounds(tmp_path: Path) -> None:
    runner = CliRunner()
    res_bad_days = runner.invoke(
        app, ["--days", "3", "--target-lines", "200000", "--out-dir", str(tmp_path)]
    )
    assert res_bad_days.exit_code == 2

    res_bad_lines = runner.invoke(
        app, ["--days", "10", "--target-lines", "1000", "--out-dir", str(tmp_path)]
    )
    assert res_bad_lines.exit_code == 2


def test_generator_rejects_bad_date(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="YYYY-MM-DD"):
        generate_baseline_logs(
            seed=42,
            days=7,
            target_lines=1000,
            start_date="10-01-2026",
            out_dir=tmp_path,
            strict_bounds=False,
        )
