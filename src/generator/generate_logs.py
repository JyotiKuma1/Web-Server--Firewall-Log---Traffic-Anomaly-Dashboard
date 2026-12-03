"""Deterministic synthetic Apache/Nginx CLF and firewall CSV log generator."""

from __future__ import annotations

import csv
import hashlib
import json
import logging
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import jsonschema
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
DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "config" / "ground_truth_schema.json"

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

SCANNER_USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:000001)",
    "sqlmap/1.8.10#stable (https://sqlmap.org)",
    "masscan/1.3 (https://github.com/robertdavidgraham/masscan)",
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

SENSITIVE_PROBE_PATHS: tuple[str, ...] = (
    "/wp-admin",
    "/.env",
    "/phpmyadmin",
    "/admin.bak",
    "/.git/config",
    "/config.php.bak",
    "/backup.sql",
    "/actuator/env",
    "/server-status",
    "/wp-login.php",
    "/administrator/index.php",
    "/api/internal/debug",
    "/etc/passwd",
    "/db_backup.tar.gz",
    "/phpinfo.php",
    "/.htaccess",
    "/console/login",
    "/manager/html",
    "/xmlrpc.php",
    "/cgi-bin/test-cgi",
    "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
    "/solr/admin/info/system",
    "/jenkins/login",
    "/graphql/console",
    "/swagger-ui.html",
    "/v2/_catalog",
    "/.aws/credentials",
    "/.ssh/id_rsa",
    "/debug/vars",
    "/metrics",
    "/admin/config.yml",
    "/laravel/.env",
    "/wp-content/debug.log",
    "/oldsitedb.sql",
    "/api/v1/admin/users",
    "/portal/secret",
    "/telescope/requests",
    "/elmah.axd",
    "/trace.axd",
    "/autodiscover/autodiscover.xml",
    "/owa/auth/logon.aspx",
    "/boaform/admin/formLogin",
    "/HNAP1/",
    "/sdk/index.html",
    "/druid/index.html",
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

_SELFCHECK_CLF_RE = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "
    r'"(?P<method>[A-Z]+) (?P<target>\S+) \S+" (?P<status>\d{3}) \S+'
)


@dataclass(frozen=True)
class GenerationSummary:
    """Metadata and file digests produced by a generator run."""

    web_log_path: Path
    firewall_csv_path: Path
    manifest_path: Path
    web_lines_written: int
    firewall_rows_written: int
    malformed_injected: int
    daytime_to_night_ratio: float
    heavy_benign_ips: tuple[str, ...]
    good_bot_ips: tuple[str, ...]
    web_sha256: str
    firewall_sha256: str
    manifest_sha256: str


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


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _build_incident_events(
    start_dt: datetime,
    days: int,
    target_lines: int,
    benign_ips: tuple[str, ...],
) -> tuple[
    dict[datetime, list[tuple[datetime, str]]],
    dict[datetime, list[tuple[datetime, list[str | int]]]],
    list[dict[str, Any]],
]:
    """Construct chronological web and firewall events for INC-1 through INC-5."""
    web_by_hour: dict[datetime, list[tuple[datetime, str]]] = defaultdict(list)
    fw_by_hour: dict[datetime, list[tuple[datetime, list[str | int]]]] = defaultdict(list)

    def add_web(ev_dt: datetime, line: str) -> None:
        hour_key = ev_dt.replace(minute=0, second=0, microsecond=0)
        web_by_hour[hour_key].append((ev_dt, line))

    def add_fw(ev_dt: datetime, row: list[str | int]) -> None:
        hour_key = ev_dt.replace(minute=0, second=0, microsecond=0)
        fw_by_hour[hour_key].append((ev_dt, row))

    # INC-1: Brute-force credential stuffing (> 15 401/403 in 5 min on POST /api/login)
    inc1_ip = "198.51.100.250"
    inc1_start = start_dt + timedelta(days=min(2, days - 1), hours=14, minutes=10)
    inc1_end = inc1_start + timedelta(minutes=8)
    for idx in range(36):
        ev_dt = inc1_start + timedelta(seconds=idx * 8)
        status = 401 if idx % 3 != 0 else 403
        add_web(
            ev_dt,
            _format_clf_line(
                ip=inc1_ip,
                dt_utc=ev_dt,
                method="POST",
                target="/api/login",
                status=status,
                byte_count="184",
                referer="-",
                user_agent=CLI_USER_AGENTS[1],
            ),
        )

    # INC-2: Directory & vulnerability scan (> 30 distinct 404 paths in 1 h)
    inc2_ip = "198.51.100.251"
    inc2_start = start_dt + timedelta(days=min(4, days - 1), hours=11, minutes=5)
    inc2_end = inc2_start + timedelta(minutes=35)
    for idx, probe_path in enumerate(SENSITIVE_PROBE_PATHS):
        ev_dt = inc2_start + timedelta(seconds=idx * 40)
        add_web(
            ev_dt,
            _format_clf_line(
                ip=inc2_ip,
                dt_utc=ev_dt,
                method="GET",
                target=probe_path,
                status=404,
                byte_count="212",
                referer="-",
                user_agent=SCANNER_USER_AGENTS[0],
            ),
        )

    # INC-3: Volumetric DDoS spike (hourly Z > 3.0 vs trailing 24h baseline)
    inc3_ips = ["203.0.113.250", "203.0.113.251", "203.0.113.252"]
    inc3_start = start_dt + timedelta(days=min(5, days - 1), hours=15, minutes=0)
    inc3_end = inc3_start + timedelta(minutes=15)
    spike_count = max(600, int(round(target_lines * 0.05)))
    for idx in range(spike_count):
        ev_dt = inc3_start + timedelta(seconds=(idx * 900) // spike_count)
        add_web(
            ev_dt,
            _format_clf_line(
                ip=inc3_ips[idx % len(inc3_ips)],
                dt_utc=ev_dt,
                method="GET",
                target="/api/v1/products" if idx % 2 == 0 else "/",
                status=200,
                byte_count="1420",
                referer="-",
                user_agent=CLI_USER_AGENTS[0],
            ),
        )

    # INC-4: Post-deploy outage on /api/v1/checkout (> 15% 5xx over 2h, >= 50 requests)
    inc4_start = start_dt + timedelta(days=min(6, days - 1), hours=10, minutes=0)
    inc4_end = inc4_start + timedelta(hours=2)
    outage_statuses = (500, 502, 503)
    for idx in range(160):
        ev_dt = inc4_start + timedelta(seconds=idx * 42)
        status = outage_statuses[idx % 3] if idx % 3 != 2 else 200
        add_web(
            ev_dt,
            _format_clf_line(
                ip=benign_ips[idx % 40],
                dt_utc=ev_dt,
                method="POST",
                target="/api/v1/checkout",
                status=status,
                byte_count="512",
                referer="https://example.com/pricing",
                user_agent=BROWSER_USER_AGENTS[idx % len(BROWSER_USER_AGENTS)],
            ),
        )

    # INC-5: Firewall port scan (>= 10 distinct dst_port DROPs) + web probing within 30 min
    inc5_ip = "198.51.100.252"
    inc5_start = start_dt + timedelta(days=min(days - 1, 8), hours=16, minutes=0)
    inc5_end = inc5_start + timedelta(minutes=25)
    scan_ports = (21, 22, 23, 25, 53, 110, 143, 445, 1433, 3306, 3389, 5432, 6379, 8080, 9200)
    for idx, port in enumerate(scan_ports):
        ev_dt = inc5_start + timedelta(seconds=idx * 25)
        add_fw(
            ev_dt,
            [
                _iso_utc(ev_dt),
                inc5_ip,
                "10.10.1.10",
                port,
                "TCP",
                "DROP",
                "FW-DROP-PORT-SCAN",
                64,
            ],
        )
    probe_start = inc5_start + timedelta(minutes=10)
    for idx, probe_path in enumerate(SENSITIVE_PROBE_PATHS[:28]):
        ev_dt = probe_start + timedelta(seconds=idx * 25)
        add_web(
            ev_dt,
            _format_clf_line(
                ip=inc5_ip,
                dt_utc=ev_dt,
                method="GET",
                target=probe_path,
                status=404,
                byte_count="198",
                referer="-",
                user_agent=SCANNER_USER_AGENTS[2],
            ),
        )

    incidents_meta: list[dict[str, Any]] = [
        {
            "incident_id": "INC-1",
            "type": "brute_force",
            "src_ips": [inc1_ip],
            "start_utc": _iso_utc(inc1_start),
            "end_utc": _iso_utc(inc1_end),
            "target_endpoints": ["/api/login"],
            "expected_signal": "brute_force_5min_failures >= 15",
            "expected_recommended_action": "Apply Rate Limit",
            "observed_metric_value": 0.0,
        },
        {
            "incident_id": "INC-2",
            "type": "directory_scan",
            "src_ips": [inc2_ip],
            "start_utc": _iso_utc(inc2_start),
            "end_utc": _iso_utc(inc2_end),
            "target_endpoints": list(SENSITIVE_PROBE_PATHS[:5]),
            "expected_signal": "distinct_404_paths_1h > 30",
            "expected_recommended_action": "Block IP Immediately",
            "observed_metric_value": 0.0,
        },
        {
            "incident_id": "INC-3",
            "type": "volumetric_spike",
            "src_ips": inc3_ips,
            "start_utc": _iso_utc(inc3_start),
            "end_utc": _iso_utc(inc3_end),
            "target_endpoints": ["/api/v1/products", "/"],
            "expected_signal": "hourly_z_score > 3.0",
            "expected_recommended_action": "Apply Rate Limit",
            "observed_metric_value": 0.0,
        },
        {
            "incident_id": "INC-4",
            "type": "endpoint_outage",
            "src_ips": [],
            "start_utc": _iso_utc(inc4_start),
            "end_utc": _iso_utc(inc4_end),
            "target_endpoints": ["/api/v1/checkout"],
            "expected_signal": "endpoint_5xx_pct > 15.0",
            "expected_recommended_action": "Engineering investigation",
            "observed_metric_value": 0.0,
        },
        {
            "incident_id": "INC-5",
            "type": "port_scan_web_probe",
            "src_ips": [inc5_ip],
            "start_utc": _iso_utc(inc5_start),
            "end_utc": _iso_utc(inc5_end),
            "target_endpoints": list(SENSITIVE_PROBE_PATHS[:5]),
            "expected_signal": "firewall_distinct_dropped_ports >= 10",
            "expected_recommended_action": "Block IP Immediately",
            "observed_metric_value": 0.0,
        },
    ]

    return web_by_hour, fw_by_hour, incidents_meta


def _verify_injected_incidents(
    web_log_path: Path,
    firewall_csv_path: Path,
    incidents: list[dict[str, Any]],
) -> None:
    """Recompute defining metrics from emitted logs and assert all 5 incidents exceed limits."""
    inc_by_id = {inc["incident_id"]: inc for inc in incidents}
    inc1_ip = inc_by_id["INC-1"]["src_ips"][0]
    inc2_ip = inc_by_id["INC-2"]["src_ips"][0]
    inc5_ip = inc_by_id["INC-5"]["src_ips"][0]
    inc4_start = datetime.fromisoformat(inc_by_id["INC-4"]["start_utc"].replace("Z", "+00:00"))
    inc4_end = datetime.fromisoformat(inc_by_id["INC-4"]["end_utc"].replace("Z", "+00:00"))

    inc1_fail_times: list[datetime] = []
    inc2_404_events: list[tuple[datetime, str]] = []
    inc5_web_probes: list[datetime] = []
    hourly_counts: dict[datetime, int] = defaultdict(int)
    checkout_total = 0
    checkout_5xx = 0

    with web_log_path.open("r", encoding="utf-8") as handle:
        for line in handle:
            match = _SELFCHECK_CLF_RE.match(line)
            if not match:
                continue
            try:
                dt_utc = datetime.strptime(match.group("ts"), "%d/%b/%Y:%H:%M:%S %z").astimezone(
                    UTC
                )
            except ValueError:
                continue
            ip = match.group("ip")
            target = match.group("target").split("?", 1)[0]
            status = int(match.group("status"))

            hour_key = dt_utc.replace(minute=0, second=0, microsecond=0)
            hourly_counts[hour_key] += 1

            if ip == inc1_ip and target == "/api/login" and status in (401, 403):
                inc1_fail_times.append(dt_utc)
            if ip == inc2_ip and status == 404:
                inc2_404_events.append((dt_utc, target))
            if ip == inc5_ip and status == 404:
                inc5_web_probes.append(dt_utc)
            if target == "/api/v1/checkout" and inc4_start <= dt_utc <= inc4_end:
                checkout_total += 1
                if status in (500, 502, 503):
                    checkout_5xx += 1

    # INC-1 max 5-minute failure burst
    inc1_fail_times.sort()
    inc1_max_burst = 0
    left = 0
    for right, ts in enumerate(inc1_fail_times):
        while (ts - inc1_fail_times[left]).total_seconds() > 300:
            left += 1
        inc1_max_burst = max(inc1_max_burst, right - left + 1)
    if inc1_max_burst <= 15:
        raise RuntimeError(f"INC-1 self-check failed: burst={inc1_max_burst} <= 15")
    inc_by_id["INC-1"]["observed_metric_value"] = float(inc1_max_burst)

    # INC-2 max distinct 404 paths in 1 hour
    inc2_404_events.sort(key=lambda item: item[0])
    inc2_distinct_paths = 0
    if inc2_404_events:
        first_ts = inc2_404_events[0][0]
        inc2_distinct_paths = len(
            {path for ts, path in inc2_404_events if (ts - first_ts).total_seconds() <= 3600}
        )
    if inc2_distinct_paths <= 30:
        raise RuntimeError(f"INC-2 self-check failed: distinct_404={inc2_distinct_paths} <= 30")
    inc_by_id["INC-2"]["observed_metric_value"] = float(inc2_distinct_paths)

    # INC-3 trailing 24-hour Z-score
    sorted_hours = sorted(hourly_counts)
    inc3_hour = datetime.fromisoformat(
        inc_by_id["INC-3"]["start_utc"].replace("Z", "+00:00")
    ).replace(minute=0, second=0, microsecond=0)
    trailing = [
        hourly_counts[h] for h in sorted_hours if inc3_hour - timedelta(hours=24) <= h < inc3_hour
    ]
    if not trailing:
        raise RuntimeError("INC-3 self-check failed: no trailing 24h baseline hours")
    mean_tr = float(np.mean(trailing))
    std_tr = float(np.std(trailing, ddof=1)) if len(trailing) > 1 else float(np.std(trailing))
    z_score = (hourly_counts[inc3_hour] - mean_tr) / max(std_tr, 1e-9)
    if z_score <= 3.0:
        raise RuntimeError(f"INC-3 self-check failed: z_score={z_score:.2f} <= 3.0")
    inc_by_id["INC-3"]["observed_metric_value"] = round(z_score, 4)

    # INC-4 checkout 5xx outage percentage
    outage_pct = (100.0 * checkout_5xx / checkout_total) if checkout_total > 0 else 0.0
    if checkout_total < 50 or outage_pct <= 15.0:
        raise RuntimeError(
            f"INC-4 self-check failed: total={checkout_total}, 5xx_pct={outage_pct:.2f}%"
        )
    inc_by_id["INC-4"]["observed_metric_value"] = round(outage_pct, 4)

    # INC-5 firewall port scan DROP count + subsequent web probe
    dropped_ports: set[int] = set()
    fw_drop_times: list[datetime] = []
    with firewall_csv_path.open("r", encoding="utf-8") as fw_handle:
        for row in csv.DictReader(fw_handle):
            if row["src_ip"] == inc5_ip and row["action"] == "DROP":
                dropped_ports.add(int(row["dst_port"]))
                fw_drop_times.append(
                    datetime.fromisoformat(row["event_time"].replace("Z", "+00:00"))
                )
    if len(dropped_ports) < 10 or not fw_drop_times or not inc5_web_probes:
        raise RuntimeError(
            f"INC-5 self-check failed: dropped_ports={len(dropped_ports)}, "
            f"web_probes={len(inc5_web_probes)}"
        )
    if max(inc5_web_probes) < min(fw_drop_times):
        raise RuntimeError("INC-5 self-check failed: web probe did not follow port scan")
    inc_by_id["INC-5"]["observed_metric_value"] = float(len(dropped_ports))


def generate_logs(
    *,
    seed: int = 42,
    days: int = 10,
    target_lines: int = 300_000,
    start_date: str = DEFAULT_START_DATE,
    malformed_rate: float = 0.002,
    out_dir: Path = Path("data/raw"),
    strict_bounds: bool = True,
    schema_path: Path = DEFAULT_SCHEMA_PATH,
) -> GenerationSummary:
    """Generate deterministic CLF web logs, firewall CSV, and schema-validated manifest."""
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
    manifest_path = out_dir / "ground_truth_incidents.json"

    rng = np.random.default_rng(seed)
    fake = Faker()
    fake.seed_instance(seed)

    benign_ips = tuple(
        f"198.51.100.{(i % 200) + 10}" if i < 200 else fake.ipv4_public() for i in range(2400)
    )
    heavy_benign_ips = ("203.0.113.201", "203.0.113.202")
    good_bot_ips = ("66.249.66.1", "40.77.167.20")
    internal_dst_ips = ("10.10.1.10", "10.10.1.11", "10.10.2.20")

    inc_web_by_hour, inc_fw_by_hour, incidents_meta = _build_incident_events(
        start_dt=start_dt,
        days=days,
        target_lines=target_lines,
        benign_ips=benign_ips,
    )
    incident_web_total = sum(len(v) for v in inc_web_by_hour.values())

    malformed_target = int(round(target_lines * malformed_rate))
    clean_target = max(1, target_lines - malformed_target - incident_web_total)
    hourly_schedule = _allocate_hourly_counts(rng, start_dt, days, clean_target)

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
            hour_events: list[tuple[datetime, str]] = list(inc_web_by_hour.get(hour_dt, ()))
            if count > 0:
                offsets_sec = rng.integers(0, 3600, size=count)
                ip_picks = rng.integers(0, len(benign_ips), size=count)
                ep_picks = rng.integers(0, len(PUBLIC_ENDPOINTS), size=count)
                ref_picks = rng.integers(0, len(REFERERS), size=count)
                ua_rolls = rng.random(size=count)
                st_picks = rng.choice(statuses, size=count, p=status_probs)
                method_picks = rng.integers(0, len(methods), size=count)
                byte_sizes = rng.integers(250, 32768, size=count)

                for idx in range(count):
                    ev_dt = hour_dt + timedelta(seconds=int(offsets_sec[idx]))
                    roll = float(ua_rolls[idx])
                    if roll < 0.015:
                        ip = heavy_benign_ips[idx % len(heavy_benign_ips)]
                        ua = BROWSER_USER_AGENTS[0]
                        target = PUBLIC_ENDPOINTS[int(ep_picks[idx])]
                        status = int(st_picks[idx])
                    elif roll < 0.035:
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
                    hour_events.append(
                        (
                            ev_dt,
                            _format_clf_line(
                                ip=ip,
                                dt_utc=ev_dt,
                                method=method,
                                target=target,
                                status=status,
                                byte_count=byte_str,
                                referer=REFERERS[int(ref_picks[idx])],
                                user_agent=ua,
                            ),
                        )
                    )

            hour_events.sort(key=lambda item: item[0])
            lines_chunk: list[str] = []
            for _, line_str in hour_events:
                while line_cursor in malformed_slots:
                    bad_line = MALFORMED_TEMPLATES[malformed_written % len(MALFORMED_TEMPLATES)]
                    lines_chunk.append(bad_line + "\n")
                    malformed_written += 1
                    web_lines_written += 1
                    line_cursor += 1
                lines_chunk.append(line_str)
                web_lines_written += 1
                line_cursor += 1

            if lines_chunk:
                web_handle.writelines(lines_chunk)

        while malformed_written < malformed_target:
            bad_line = MALFORMED_TEMPLATES[malformed_written % len(MALFORMED_TEMPLATES)]
            web_handle.write(bad_line + "\n")
            malformed_written += 1
            web_lines_written += 1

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
            fw_events: list[tuple[datetime, list[str | int]]] = list(
                inc_fw_by_hour.get(hour_dt, ())
            )
            if count > 0:
                offsets_sec = rng.integers(0, 3600, size=count)
                src_picks = rng.integers(0, len(benign_ips), size=count)
                dst_picks = rng.integers(0, len(internal_dst_ips), size=count)
                act_picks = rng.choice(len(fw_actions), size=count, p=fw_action_probs)
                port_picks = rng.integers(0, len(fw_ports), size=count)
                proto_picks = rng.integers(0, len(fw_protocols), size=count)
                bytes_vals = rng.integers(64, 16384, size=count)

                for idx in range(count):
                    ev_dt = hour_dt + timedelta(seconds=int(offsets_sec[idx]))
                    act_idx = int(act_picks[idx])
                    fw_events.append(
                        (
                            ev_dt,
                            [
                                _iso_utc(ev_dt),
                                benign_ips[int(src_picks[idx])],
                                internal_dst_ips[int(dst_picks[idx])],
                                fw_ports[int(port_picks[idx])],
                                fw_protocols[int(proto_picks[idx])],
                                fw_actions[act_idx],
                                fw_rules[act_idx],
                                int(bytes_vals[idx]),
                            ],
                        )
                    )

            fw_events.sort(key=lambda item: item[0])
            if fw_events:
                rows_only = [row for _, row in fw_events]
                writer.writerows(rows_only)
                firewall_rows_written += len(rows_only)

    _verify_injected_incidents(web_log_path, firewall_csv_path, incidents_meta)

    negative_controls = [
        {"ip": ip, "role": "heavy_benign_user", "expected_flagged": False}
        for ip in heavy_benign_ips
    ] + [{"ip": ip, "role": "known_good_bot", "expected_flagged": False} for ip in good_bot_ips]

    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "seed": seed,
        "days": days,
        "start_utc": _iso_utc(start_dt),
        "end_utc": _iso_utc(start_dt + timedelta(days=days)),
        "target_lines": target_lines,
        "web_lines_written": web_lines_written,
        "firewall_rows_written": firewall_rows_written,
        "malformed_injected": malformed_written,
        "daytime_to_night_ratio": round(daytime_to_night_ratio, 4),
        "incidents": incidents_meta,
        "negative_controls": negative_controls,
    }

    schema_obj = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=manifest, schema=schema_obj)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    return GenerationSummary(
        web_log_path=web_log_path,
        firewall_csv_path=firewall_csv_path,
        manifest_path=manifest_path,
        web_lines_written=web_lines_written,
        firewall_rows_written=firewall_rows_written,
        malformed_injected=malformed_written,
        daytime_to_night_ratio=daytime_to_night_ratio,
        heavy_benign_ips=heavy_benign_ips,
        good_bot_ips=good_bot_ips,
        web_sha256=_sha256_file(web_log_path),
        firewall_sha256=_sha256_file(firewall_csv_path),
        manifest_sha256=_sha256_file(manifest_path),
    )


generate_baseline_logs = generate_logs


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
        summary = generate_logs(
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
        "Generated %d web lines (%d malformed), %d firewall rows, and manifest in %s",
        summary.web_lines_written,
        summary.malformed_injected,
        summary.firewall_rows_written,
        out_dir,
    )


if __name__ == "__main__":
    app()
