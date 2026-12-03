"""Deterministic synthetic Apache/Nginx CLF and firewall CSV log generator."""

from __future__ import annotations

import csv
import hashlib
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated

import numpy as np
import typer
from faker import Faker

logger = logging.getLogger(__name__)

app = typer.Typer(
    name="generate-logs",
    help="Generate deterministic synthetic web server (CLF) and firewall (CSV) logs.",
    no_args_is_help=False,
)

DEFAULT_START_DATE = "2026-10-01"

BROWSER_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Version/17.6 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 "
    "(KHTML, like Gecko) Mobile/15E148",
)

CLI_USER_AGENTS: tuple[str, ...] = (
    "curl/8.7.1",
    "python-requests/2.32.3",
    "Go-http-client/2.0",
)

KNOWN_BOT_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
    "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
)

PUBLIC_ENDPOINTS: tuple[str, ...] = (
    "/",
    "/index.html",
    "/pricing",
    "/docs/getting-started",
    "/api/v1/products",
    "/api/v1/products?page=2&sort=asc",
    "/api/v1/search?q=analytics",
    "/api/v1/checkout",
    "/api/v1/health",
    "/static/app.js",
    "/static/styles.css",
)

REFERERS: tuple[str, ...] = (
    "-",
    "https://www.google.com/",
    "https://example.com/",
    "https://example.com/pricing",
    "https://github.com/",
)

MALFORMED_TEMPLATES: tuple[str, ...] = (
    "CORRUPT_RAW_LINE_NO_CLF_FIELDS",
    '999.999.999.999 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.0"',
    '198.51.100.10 - - [99/Bad/2026:99:99:99 +0000] "GET / HTTP/1.1" 200 512 "-" "curl/8.0"',
    '198.51.100.11 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 999 512 "-" "curl/8.0"',
    '198.51.100.12 - - [01/Oct/2026:12:00:00 +0000] "GET / HTTP/1.1" 200 -99 "-" "curl/8.0"',
    '198.51.100.13 - - [01/Oct/2026:12:00:00 +0000] "INVALID_METHOD / HTTP/1.1" 200 10 "-" "curl"',
)


@dataclass(frozen=True)
class GenerationSummary:
    """Metadata and file digests produced by a generator run."""

    web_log_path: Path
    firewall_csv_path: Path
    web_lines_written: int
    firewall_rows_written: int
    malformed_injected: int
    daytime_to_night_ratio: float
    heavy_benign_ips: tuple[str, ...]
    good_bot_ips: tuple[str, ...]
    web_sha256: str
    firewall_sha256: str


def _hourly_weight(dt_utc: datetime) -> float:
    """Return diurnal and weekday traffic weight ensuring >= 3x daytime/night ratio."""
    hour = dt_utc.hour
    if 9 <= hour <= 17:
        base = 6.0
    elif 6 <= hour <= 8 or 18 <= hour <= 22:
        base = 2.6
    else:
        base = 1.0
    if dt_utc.weekday() >= 5:
        base *= 0.65
    return base


def _allocate_hourly_counts(
    rng: np.random.Generator,
    start_utc: datetime,
    days: int,
    target_lines: int,
) -> list[tuple[datetime, int]]:
    """Sample Poisson hourly volumes scaled to hit target_lines within +/-1%."""
    total_hours = days * 24
    hours = [start_utc + timedelta(hours=h) for h in range(total_hours)]
    weights = np.array([_hourly_weight(dt) for dt in hours], dtype=np.float64)
    expected = (weights / weights.sum()) * float(target_lines)
    counts = rng.poisson(lam=expected).astype(np.int64)

    # Scale gently if random draw drifted beyond +/-0.5% of target_lines.
    current_sum = int(counts.sum())
    if current_sum > 0 and abs(current_sum - target_lines) > max(1, int(target_lines * 0.005)):
        factor = target_lines / float(current_sum)
        counts = np.maximum(1, np.round(counts * factor).astype(np.int64))

    return [(hours[i], int(counts[i])) for i in range(total_hours)]


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _format_clf_line(
    ip: str,
    dt_utc: datetime,
    method: str,
    target: str,
    status: int,
    byte_count: str,
    referer: str,
    user_agent: str,
) -> str:
    ts = dt_utc.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return (
        f'{ip} - - [{ts}] "{method} {target} HTTP/1.1" '
        f'{status} {byte_count} "{referer}" "{user_agent}"\n'
    )


def generate_baseline_logs(
    *,
    seed: int = 42,
    days: int = 10,
    target_lines: int = 300_000,
    start_date: str = DEFAULT_START_DATE,
    malformed_rate: float = 0.002,
    out_dir: Path = Path("data/raw"),
    strict_bounds: bool = True,
) -> GenerationSummary:
    """Generate deterministic baseline Apache/Nginx CLF and firewall CSV logs."""
    if strict_bounds:
        if not (7 <= days <= 14):
            raise ValueError(f"--days must be between 7 and 14, got {days}")
        if not (200_000 <= target_lines <= 500_000):
            raise ValueError(
                f"--target-lines must be between 200000 and 500000, got {target_lines}"
            )
    if days < 1 or target_lines < 100:
        raise ValueError("days must be >= 1 and target_lines must be >= 100")
    if not (0.0 <= malformed_rate <= 0.25):
        raise ValueError(f"--malformed-rate must be between 0.0 and 0.25, got {malformed_rate}")

    try:
        start_dt = datetime.strptime(start_date, "%Y-%m-%d").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ValueError(f"Invalid --start-date '{start_date}', expected YYYY-MM-DD") from exc

    out_dir.mkdir(parents=True, exist_ok=True)
    web_log_path = out_dir / "access.log"
    firewall_csv_path = out_dir / "firewall.csv"

    rng = np.random.default_rng(seed)
    fake = Faker()
    fake.seed_instance(seed)

    # Build deterministic pools using seeded Faker once up front for high throughput.
    benign_ips = tuple(
        f"198.51.100.{(i % 200) + 10}" if i < 200 else fake.ipv4_public() for i in range(2400)
    )
    heavy_benign_ips = ("203.0.113.201", "203.0.113.202")
    good_bot_ips = ("66.249.66.1", "40.77.167.20")
    internal_dst_ips = ("10.10.1.10", "10.10.1.11", "10.10.2.20")

    malformed_target = int(round(target_lines * malformed_rate))
    clean_target = max(1, target_lines - malformed_target)
    hourly_schedule = _allocate_hourly_counts(rng, start_dt, days, clean_target)

    # Compute clean daytime (09-17) vs overnight (01-05) mean hourly counts.
    day_vols = [c for dt, c in hourly_schedule if 9 <= dt.hour <= 17]
    night_vols = [c for dt, c in hourly_schedule if 1 <= dt.hour <= 5]
    mean_day = float(np.mean(day_vols)) if day_vols else 0.0
    mean_night = float(np.mean(night_vols)) if night_vols else 1.0
    daytime_to_night_ratio = mean_day / max(mean_night, 1e-9)

    total_clean = sum(c for _, c in hourly_schedule)
    malformed_slots = (
        set(
            rng.choice(
                total_clean + malformed_target, size=malformed_target, replace=False
            ).tolist()
        )
        if malformed_target > 0
        else set()
    )

    statuses = np.array([200, 200, 200, 200, 200, 200, 200, 201, 204, 301, 304, 400, 404, 500])
    status_probs = np.array(
        [0.42, 0.15, 0.10, 0.08, 0.05, 0.04, 0.03, 0.03, 0.02, 0.02, 0.02, 0.015, 0.02, 0.005]
    )
    status_probs /= status_probs.sum()

    methods = ("GET", "GET", "GET", "GET", "POST", "HEAD")

    web_lines_written = 0
    malformed_written = 0
    line_cursor = 0

    with web_log_path.open("w", encoding="utf-8", newline="\n") as web_handle:
        for hour_dt, count in hourly_schedule:
            if count <= 0:
                continue
            offsets_sec = np.sort(rng.integers(0, 3600, size=count))
            ip_picks = rng.integers(0, len(benign_ips), size=count)
            ep_picks = rng.integers(0, len(PUBLIC_ENDPOINTS), size=count)
            ref_picks = rng.integers(0, len(REFERERS), size=count)
            ua_rolls = rng.random(size=count)
            st_picks = rng.choice(statuses, size=count, p=status_probs)
            method_picks = rng.integers(0, len(methods), size=count)
            byte_sizes = rng.integers(250, 32768, size=count)

            lines_chunk: list[str] = []
            for idx in range(count):
                while line_cursor in malformed_slots:
                    bad_line = MALFORMED_TEMPLATES[malformed_written % len(MALFORMED_TEMPLATES)]
                    lines_chunk.append(bad_line + "\n")
                    malformed_written += 1
                    web_lines_written += 1
                    line_cursor += 1

                ev_dt = hour_dt + timedelta(seconds=int(offsets_sec[idx]))
                roll = float(ua_rolls[idx])
                if roll < 0.015:
                    # Benign heavy user traffic (normal status mix)
                    ip = heavy_benign_ips[idx % len(heavy_benign_ips)]
                    ua = BROWSER_USER_AGENTS[0]
                    target = PUBLIC_ENDPOINTS[int(ep_picks[idx])]
                    status = int(st_picks[idx])
                elif roll < 0.035:
                    # Known good crawler (occasional benign 404s)
                    ip = good_bot_ips[idx % len(good_bot_ips)]
                    ua = KNOWN_BOT_USER_AGENTS[idx % len(KNOWN_BOT_USER_AGENTS)]
                    target = (
                        f"/robots-check-{idx % 8}.html"
                        if idx % 5 == 0
                        else PUBLIC_ENDPOINTS[int(ep_picks[idx])]
                    )
                    status = 404 if idx % 5 == 0 else 200
                elif roll < 0.08:
                    ip = benign_ips[int(ip_picks[idx])]
                    ua = CLI_USER_AGENTS[idx % len(CLI_USER_AGENTS)]
                    target = PUBLIC_ENDPOINTS[int(ep_picks[idx])]
                    status = int(st_picks[idx])
                else:
                    ip = benign_ips[int(ip_picks[idx])]
                    ua = BROWSER_USER_AGENTS[idx % len(BROWSER_USER_AGENTS)]
                    target = PUBLIC_ENDPOINTS[int(ep_picks[idx])]
                    status = int(st_picks[idx])

                method = "GET" if status == 404 else methods[int(method_picks[idx])]
                byte_str = "-" if status in (204, 304) else str(int(byte_sizes[idx]))
                lines_chunk.append(
                    _format_clf_line(
                        ip=ip,
                        dt_utc=ev_dt,
                        method=method,
                        target=target,
                        status=status,
                        byte_count=byte_str,
                        referer=REFERERS[int(ref_picks[idx])],
                        user_agent=ua,
                    )
                )
                web_lines_written += 1
                line_cursor += 1

            web_handle.writelines(lines_chunk)

        while malformed_written < malformed_target:
            bad_line = MALFORMED_TEMPLATES[malformed_written % len(MALFORMED_TEMPLATES)]
            web_handle.write(bad_line + "\n")
            malformed_written += 1
            web_lines_written += 1

    # Generate firewall CSV stream (~20% of target_lines, covering ALLOW, DENY, DROP).
    fw_target = max(20, int(round(target_lines * 0.20)))
    fw_schedule = _allocate_hourly_counts(rng, start_dt, days, fw_target)
    fw_actions = ("ALLOW", "DENY", "DROP")
    fw_action_probs = np.array([0.78, 0.12, 0.10])
    fw_ports = (80, 443, 22, 8080, 5432, 3306, 25, 53)
    fw_protocols = ("TCP", "UDP", "ICMP")
    fw_rules = ("FW-ALLOW-WEB", "FW-DENY-EDGE", "FW-DROP-UNSOLICITED")

    firewall_rows_written = 0
    with firewall_csv_path.open("w", encoding="utf-8", newline="") as fw_handle:
        writer = csv.writer(fw_handle, lineterminator="\n")
        writer.writerow(
            [
                "event_time",
                "src_ip",
                "dst_ip",
                "dst_port",
                "protocol",
                "action",
                "rule_id",
                "bytes_transferred",
            ]
        )
        for hour_dt, count in fw_schedule:
            if count <= 0:
                continue
            offsets_sec = np.sort(rng.integers(0, 3600, size=count))
            src_picks = rng.integers(0, len(benign_ips), size=count)
            dst_picks = rng.integers(0, len(internal_dst_ips), size=count)
            act_picks = rng.choice(len(fw_actions), size=count, p=fw_action_probs)
            port_picks = rng.integers(0, len(fw_ports), size=count)
            proto_picks = rng.integers(0, len(fw_protocols), size=count)
            bytes_vals = rng.integers(64, 16384, size=count)

            rows_chunk: list[list[str | int]] = []
            for idx in range(count):
                ev_dt = hour_dt + timedelta(seconds=int(offsets_sec[idx]))
                act_idx = int(act_picks[idx])
                rows_chunk.append(
                    [
                        ev_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
                        benign_ips[int(src_picks[idx])],
                        internal_dst_ips[int(dst_picks[idx])],
                        fw_ports[int(port_picks[idx])],
                        fw_protocols[int(proto_picks[idx])],
                        fw_actions[act_idx],
                        fw_rules[act_idx],
                        int(bytes_vals[idx]),
                    ]
                )
            writer.writerows(rows_chunk)
            firewall_rows_written += len(rows_chunk)

    return GenerationSummary(
        web_log_path=web_log_path,
        firewall_csv_path=firewall_csv_path,
        web_lines_written=web_lines_written,
        firewall_rows_written=firewall_rows_written,
        malformed_injected=malformed_written,
        daytime_to_night_ratio=daytime_to_night_ratio,
        heavy_benign_ips=heavy_benign_ips,
        good_bot_ips=good_bot_ips,
        web_sha256=_sha256_file(web_log_path),
        firewall_sha256=_sha256_file(firewall_csv_path),
    )


@app.command()
def main(
    seed: Annotated[
        int, typer.Option("--seed", help="RNG seed for deterministic generation.")
    ] = 42,
    days: Annotated[int, typer.Option("--days", help="Time span in days (7-14).")] = 10,
    target_lines: Annotated[
        int, typer.Option("--target-lines", help="Web log lines to emit (200000-500000).")
    ] = 300_000,
    start_date: Annotated[
        str, typer.Option("--start-date", help="UTC start date (YYYY-MM-DD).")
    ] = DEFAULT_START_DATE,
    malformed_rate: Annotated[
        float, typer.Option("--malformed-rate", help="Fraction of malformed web lines.")
    ] = 0.002,
    out_dir: Annotated[
        Path, typer.Option("--out-dir", help="Output directory for generated logs.")
    ] = Path("data/raw"),
) -> None:
    """CLI entry point for synthetic web and firewall log generation."""
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        summary = generate_baseline_logs(
            seed=seed,
            days=days,
            target_lines=target_lines,
            start_date=start_date,
            malformed_rate=malformed_rate,
            out_dir=out_dir,
            strict_bounds=True,
        )
    except ValueError as exc:
        logger.error("Invalid generator arguments: %s", exc)
        raise typer.Exit(code=2) from exc

    logger.info(
        "Generated %d web lines (%d malformed) and %d firewall rows in %s",
        summary.web_lines_written,
        summary.malformed_injected,
        summary.firewall_rows_written,
        out_dir,
    )


if __name__ == "__main__":
    app()
