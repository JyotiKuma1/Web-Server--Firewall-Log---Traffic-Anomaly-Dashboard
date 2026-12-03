"""CLF web log and firewall CSV parsers, Pandera validation, and quarantine writer."""

from __future__ import annotations

import csv
import ipaddress
import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from enum import StrEnum
from functools import lru_cache
from pathlib import Path
from typing import Any

import pandas as pd
import pandera.pandas as pa

MAX_LINE_LENGTH = 8192
MAX_FIELD_LENGTH = 4096

ALLOWED_HTTP_METHODS: frozenset[str] = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE", "CONNECT"}
)

ALLOWED_FIREWALL_ACTIONS: tuple[str, ...] = ("ALLOW", "DENY", "DROP")

FIREWALL_COLUMNS: tuple[str, ...] = (
    "event_time",
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
    "action",
    "rule_id",
    "bytes_transferred",
)

_MONTH_MAP: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Apache/Nginx Combined Log Format with escaped-quote support inside referer and user_agent.
CLF_LINE_REGEX: re.Pattern[str] = re.compile(
    r"^(?P<ip>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<timestamp>[^\]]+)\] "
    r'"(?P<method>\S+) (?P<raw_target>\S+)(?: (?P<protocol>[^"]+))?" '
    r'(?P<status>\S+) (?P<bytes>\S+) "(?P<referer>(?:[^"\\]|\\.)*)" '
    r'"(?P<user_agent>(?:[^"\\]|\\.)*)"\s*$'
)

_CLF_TS_REGEX: re.Pattern[str] = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<sign>[+-])(?P<tz_hour>\d{2})(?P<tz_min>\d{2})$"
)

_IP_TOKEN_RE: re.Pattern[str] = re.compile(r'[^\s,"\'\[\]]+')


class QuarantineReason(StrEnum):
    """Documented quarantine reason codes (01_SRS Appendix B)."""

    REGEX_NO_MATCH = "REGEX_NO_MATCH"
    BAD_TIMESTAMP = "BAD_TIMESTAMP"
    BAD_IP = "BAD_IP"
    BAD_STATUS = "BAD_STATUS"
    BAD_BYTES = "BAD_BYTES"
    BAD_METHOD = "BAD_METHOD"
    FIELD_TOO_LONG = "FIELD_TOO_LONG"
    ENCODING_ERROR = "ENCODING_ERROR"
    FW_BAD_ACTION = "FW_BAD_ACTION"
    FW_BAD_PORT = "FW_BAD_PORT"
    FW_BAD_COLUMNS = "FW_BAD_COLUMNS"


@dataclass(frozen=True)
class QuarantineEntry:
    """Single dead-letter record for an unparseable or invalid log line."""

    line_number: int
    raw_line: str
    reason_code: QuarantineReason
    reason_detail: str


class QuarantineWriter:
    """Append-only JSONL dead-letter writer for malformed/invalid lines."""

    def __init__(
        self,
        quarantine_dir: Path,
        batch_id: str,
        source: str,
        *,
        ip_redactor: Callable[[str], str] | None = None,
    ) -> None:
        self.quarantine_dir = quarantine_dir
        self.batch_id = batch_id
        self.source = source
        self.ip_redactor = ip_redactor
        self.output_path = quarantine_dir / f"{batch_id}_{source}.jsonl"
        self.count = 0
        self._handle: Any | None = None

    def _scrub_line(self, raw_line: str) -> str:
        if self.ip_redactor is None:
            return raw_line
        redactor = self.ip_redactor

        def _replace(match: re.Match[str]) -> str:
            token = match.group(0)
            if ("." in token or ":" in token) and is_valid_ip(token):
                return redactor(token)
            return token

        return _IP_TOKEN_RE.sub(_replace, raw_line)

    def write(self, entry: QuarantineEntry) -> None:
        """Write one quarantine entry to JSONL, creating the file lazily."""
        if self._handle is None:
            self.quarantine_dir.mkdir(parents=True, exist_ok=True)
            self._handle = self.output_path.open("a", encoding="utf-8", newline="\n")
        payload = {
            "line_number": entry.line_number,
            "raw_line": self._scrub_line(entry.raw_line.rstrip("\r\n")),
            "reason_code": entry.reason_code.value,
            "reason_detail": entry.reason_detail,
            "batch_id": self.batch_id,
        }
        self._handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
        self.count += 1

    def close(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None

    def __enter__(self) -> QuarantineWriter:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


WEB_LOG_SCHEMA = pa.DataFrameSchema(
    columns={
        "line_number": pa.Column("int64", pa.Check.ge(1)),
        "raw_line": pa.Column("string"),
        "ip_address": pa.Column("string", pa.Check.str_length(min_value=1)),
        "ident": pa.Column("string"),
        "remote_user": pa.Column("string"),
        "event_time": pa.Column(pd.DatetimeTZDtype(tz="UTC")),
        "method": pa.Column("string", pa.Check.isin(sorted(ALLOWED_HTTP_METHODS))),
        "raw_endpoint": pa.Column("string", pa.Check.str_length(min_value=1)),
        "protocol": pa.Column("string", pa.Check.str_length(min_value=1)),
        "status_code": pa.Column("int16", pa.Check.in_range(100, 599)),
        "bytes_sent": pa.Column("int64", pa.Check.ge(0)),
        "referer": pa.Column("string"),
        "user_agent": pa.Column("string"),
    },
    strict=True,
    coerce=True,
)

FIREWALL_LOG_SCHEMA = pa.DataFrameSchema(
    columns={
        "line_number": pa.Column("int64", pa.Check.ge(1)),
        "raw_line": pa.Column("string"),
        "event_time": pa.Column(pd.DatetimeTZDtype(tz="UTC")),
        "src_ip": pa.Column("string", pa.Check.str_length(min_value=1)),
        "dst_ip": pa.Column("string", pa.Check.str_length(min_value=1)),
        "dst_port": pa.Column("int32", pa.Check.in_range(0, 65535)),
        "protocol": pa.Column("string", pa.Check.str_length(min_value=1, max_value=16)),
        "action": pa.Column("string", pa.Check.isin(ALLOWED_FIREWALL_ACTIONS)),
        "rule_id": pa.Column("string", pa.Check.str_length(min_value=1)),
        "bytes_transferred": pa.Column("int64", pa.Check.ge(0)),
    },
    strict=True,
    coerce=True,
)


@lru_cache(maxsize=65536)
def is_valid_ip(value: str) -> bool:
    """Return True if value is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


@lru_cache(maxsize=8192)
def _cached_tz(sign: str, tz_hour: int, tz_min: int) -> timezone:
    if tz_hour > 23 or tz_min > 59:
        raise ValueError(f"Invalid timezone offset {sign}{tz_hour:02d}{tz_min:02d}")
    offset = timedelta(hours=tz_hour, minutes=tz_min)
    if sign == "-":
        offset = -offset
    return timezone(offset)


def parse_clf_timestamp(raw_ts: str) -> datetime:
    """Parse CLF timestamp with explicit offset and normalize to UTC."""
    match = _CLF_TS_REGEX.match(raw_ts.strip())
    if not match:
        raise ValueError(f"Malformed CLF timestamp: {raw_ts!r}")
    month = _MONTH_MAP.get(match.group("mon"))
    if month is None:
        raise ValueError(f"Unknown month in timestamp: {raw_ts!r}")
    tz = _cached_tz(
        match.group("sign"),
        int(match.group("tz_hour")),
        int(match.group("tz_min")),
    )
    dt = datetime(
        year=int(match.group("year")),
        month=month,
        day=int(match.group("day")),
        hour=int(match.group("hour")),
        minute=int(match.group("minute")),
        second=int(match.group("second")),
        tzinfo=tz,
    )
    return dt.astimezone(UTC)


def parse_iso_timestamp(raw_ts: str) -> datetime:
    """Parse ISO-8601 timestamp (Z or offset) and normalize to UTC."""
    cleaned = raw_ts.strip()
    if not cleaned:
        raise ValueError("Empty timestamp")
    normalized = cleaned[:-1] + "+00:00" if cleaned.endswith("Z") else cleaned
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _unescape_clf_quotes(value: str) -> str:
    return value.replace('\\"', '"')


def parse_clf_line(
    raw_line: str,
    line_number: int,
) -> tuple[dict[str, Any] | None, QuarantineEntry | None]:
    """Parse and validate a single CLF access log line."""
    stripped = raw_line.rstrip("\r\n")
    if "\ufffd" in stripped:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.ENCODING_ERROR,
            reason_detail="Line contains Unicode replacement character from decoding failure",
        )
    if len(stripped) > MAX_LINE_LENGTH:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped[:512],
            reason_code=QuarantineReason.FIELD_TOO_LONG,
            reason_detail=f"Line length {len(stripped)} exceeds {MAX_LINE_LENGTH}",
        )

    match = CLF_LINE_REGEX.match(stripped)
    if not match:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.REGEX_NO_MATCH,
            reason_detail="Line does not match Combined Log Format pattern",
        )

    ip_val = match.group("ip")
    if not is_valid_ip(ip_val):
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_IP,
            reason_detail=f"Invalid IP address: {ip_val!r}",
        )

    try:
        event_time = parse_clf_timestamp(match.group("timestamp"))
    except ValueError as exc:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_TIMESTAMP,
            reason_detail=str(exc),
        )

    method = match.group("method")
    if method not in ALLOWED_HTTP_METHODS:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_METHOD,
            reason_detail=f"Unsupported HTTP method: {method!r}",
        )

    raw_target = match.group("raw_target")
    referer = _unescape_clf_quotes(match.group("referer"))
    user_agent = _unescape_clf_quotes(match.group("user_agent"))
    if (
        len(raw_target) > MAX_FIELD_LENGTH
        or len(referer) > MAX_FIELD_LENGTH
        or len(user_agent) > MAX_FIELD_LENGTH
    ):
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped[:512],
            reason_code=QuarantineReason.FIELD_TOO_LONG,
            reason_detail=f"Field exceeds maximum length {MAX_FIELD_LENGTH}",
        )

    status_raw = match.group("status")
    try:
        status_code = int(status_raw)
    except ValueError:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_STATUS,
            reason_detail=f"Non-integer status code: {status_raw!r}",
        )
    if not (100 <= status_code <= 599):
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_STATUS,
            reason_detail=f"Status code out of range 100-599: {status_code}",
        )

    bytes_raw = match.group("bytes")
    if bytes_raw == "-":
        bytes_sent = 0
    else:
        try:
            bytes_sent = int(bytes_raw)
        except ValueError:
            return None, QuarantineEntry(
                line_number=line_number,
                raw_line=stripped,
                reason_code=QuarantineReason.BAD_BYTES,
                reason_detail=f"Non-integer bytes value: {bytes_raw!r}",
            )
        if bytes_sent < 0:
            return None, QuarantineEntry(
                line_number=line_number,
                raw_line=stripped,
                reason_code=QuarantineReason.BAD_BYTES,
                reason_detail=f"Negative bytes value: {bytes_sent}",
            )

    protocol = (match.group("protocol") or "HTTP/0.9").strip() or "HTTP/0.9"
    return (
        {
            "line_number": line_number,
            "raw_line": stripped,
            "ip_address": ip_val,
            "ident": match.group("ident"),
            "remote_user": match.group("user"),
            "event_time": event_time,
            "method": method,
            "raw_endpoint": raw_target,
            "protocol": protocol,
            "status_code": status_code,
            "bytes_sent": bytes_sent,
            "referer": referer,
            "user_agent": user_agent,
        },
        None,
    )


def _validate_with_pandera(
    rows: list[dict[str, Any]],
    schema: pa.DataFrameSchema,
    quarantine_writer: QuarantineWriter | None,
    fallback_reason: QuarantineReason,
) -> pd.DataFrame:
    """Validate chunk DataFrame via Pandera; quarantine any row-level schema failures."""
    if not rows:
        return pd.DataFrame(columns=list(schema.columns.keys()))

    df = pd.DataFrame(rows)
    try:
        return schema.validate(df, lazy=True)
    except pa.errors.SchemaErrors as exc:
        bad_indices: set[int] = set()
        failure_cases = exc.failure_cases
        if "index" in failure_cases.columns:
            for idx_val in failure_cases["index"].dropna().tolist():
                if isinstance(idx_val, int):
                    bad_indices.add(idx_val)
        if not bad_indices:
            bad_indices = set(range(len(df)))

        if quarantine_writer is not None:
            for idx_val in sorted(bad_indices):
                row_data = rows[idx_val]
                quarantine_writer.write(
                    QuarantineEntry(
                        line_number=int(row_data["line_number"]),
                        raw_line=str(row_data["raw_line"]),
                        reason_code=fallback_reason,
                        reason_detail="Pandera schema validation failure",
                    )
                )
        good_rows = [row for idx_val, row in enumerate(rows) if idx_val not in bad_indices]
        if not good_rows:
            return pd.DataFrame(columns=list(schema.columns.keys()))
        return schema.validate(pd.DataFrame(good_rows), lazy=True)


def parse_web_lines(
    lines: Iterable[tuple[int, str]],
    *,
    quarantine_writer: QuarantineWriter | None = None,
) -> tuple[pd.DataFrame, int, int]:
    """Parse CLF web log lines, quarantine failures, and return validated DataFrame."""
    parsed_rows: list[dict[str, Any]] = []
    lines_read = 0
    quarantined = 0

    for line_number, raw_line in lines:
        if not raw_line.strip():
            continue
        lines_read += 1
        record, err = parse_clf_line(raw_line, line_number)
        if err is not None:
            quarantined += 1
            if quarantine_writer is not None:
                quarantine_writer.write(err)
        elif record is not None:
            parsed_rows.append(record)

    validated = _validate_with_pandera(
        parsed_rows,
        WEB_LOG_SCHEMA,
        quarantine_writer,
        QuarantineReason.REGEX_NO_MATCH,
    )
    quarantined += len(parsed_rows) - len(validated)
    return validated, lines_read, quarantined


def parse_firewall_line(
    raw_line: str,
    line_number: int,
) -> tuple[dict[str, Any] | None, QuarantineEntry | None]:
    """Parse and validate a single firewall CSV data line."""
    stripped = raw_line.rstrip("\r\n")
    if "\ufffd" in stripped:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.ENCODING_ERROR,
            reason_detail="Line contains Unicode replacement character",
        )
    if len(stripped) > MAX_LINE_LENGTH:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped[:512],
            reason_code=QuarantineReason.FIELD_TOO_LONG,
            reason_detail=f"Line length {len(stripped)} exceeds {MAX_LINE_LENGTH}",
        )

    try:
        fields = next(csv.reader([stripped]))
    except csv.Error as exc:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.FW_BAD_COLUMNS,
            reason_detail=f"CSV parse error: {exc}",
        )

    if len(fields) != len(FIREWALL_COLUMNS):
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.FW_BAD_COLUMNS,
            reason_detail=f"Expected {len(FIREWALL_COLUMNS)} columns, got {len(fields)}",
        )

    raw_ts, src_ip, dst_ip, raw_port, protocol, action, rule_id, raw_bytes = [
        col.strip() for col in fields
    ]

    try:
        event_time = parse_iso_timestamp(raw_ts)
    except ValueError as exc:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_TIMESTAMP,
            reason_detail=f"Invalid firewall timestamp: {exc}",
        )

    if not is_valid_ip(src_ip) or not is_valid_ip(dst_ip):
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_IP,
            reason_detail=f"Invalid firewall IP src={src_ip!r}, dst={dst_ip!r}",
        )

    try:
        dst_port = int(raw_port)
    except ValueError:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.FW_BAD_PORT,
            reason_detail=f"Non-integer dst_port: {raw_port!r}",
        )
    if not (0 <= dst_port <= 65535):
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.FW_BAD_PORT,
            reason_detail=f"dst_port out of range 0-65535: {dst_port}",
        )

    if action not in ALLOWED_FIREWALL_ACTIONS:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.FW_BAD_ACTION,
            reason_detail=f"Invalid firewall action: {action!r}",
        )

    if not protocol or len(protocol) > 16 or not rule_id:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.FW_BAD_COLUMNS,
            reason_detail="Empty protocol/rule_id or protocol exceeds 16 chars",
        )

    try:
        bytes_transferred = int(raw_bytes)
    except ValueError:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_BYTES,
            reason_detail=f"Non-integer bytes_transferred: {raw_bytes!r}",
        )
    if bytes_transferred < 0:
        return None, QuarantineEntry(
            line_number=line_number,
            raw_line=stripped,
            reason_code=QuarantineReason.BAD_BYTES,
            reason_detail=f"Negative bytes_transferred: {bytes_transferred}",
        )

    return (
        {
            "line_number": line_number,
            "raw_line": stripped,
            "event_time": event_time,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "dst_port": dst_port,
            "protocol": protocol,
            "action": action,
            "rule_id": rule_id,
            "bytes_transferred": bytes_transferred,
        },
        None,
    )


def parse_firewall_lines(
    lines: Iterable[tuple[int, str]],
    *,
    quarantine_writer: QuarantineWriter | None = None,
    expect_header: bool = False,
) -> tuple[pd.DataFrame, int, int]:
    """Parse firewall CSV data lines, quarantine failures, and return validated DataFrame."""
    parsed_rows: list[dict[str, Any]] = []
    lines_read = 0
    quarantined = 0
    header_checked = not expect_header

    for line_number, raw_line in lines:
        if not raw_line.strip():
            continue
        if not header_checked:
            header_checked = True
            header_cols = tuple(c.strip() for c in next(csv.reader([raw_line.strip()])))
            if header_cols == FIREWALL_COLUMNS:
                continue
        lines_read += 1
        record, err = parse_firewall_line(raw_line, line_number)
        if err is not None:
            quarantined += 1
            if quarantine_writer is not None:
                quarantine_writer.write(err)
        elif record is not None:
            parsed_rows.append(record)

    validated = _validate_with_pandera(
        parsed_rows,
        FIREWALL_LOG_SCHEMA,
        quarantine_writer,
        QuarantineReason.FW_BAD_COLUMNS,
    )
    quarantined += len(parsed_rows) - len(validated)
    return validated, lines_read, quarantined


class FormatDetectionError(Exception):
    """Raised when input format cannot be determined or is ambiguous/mixed."""


_SCANNER_PATTERNS: tuple[str, ...] = (
    "sqlmap",
    "nikto",
    "masscan",
    "nmap",
    "dirbuster",
    "gobuster",
    "ffuf",
    "wpscan",
    "nuclei",
    "nessus",
    "acunetix",
    "burp",
    "zgrab",
    "hydra",
    "medusa",
    "wfuzz",
    "feroxbuster",
    "arachni",
    "openvas",
    "havij",
    "metasploit",
    "whatweb",
    "skipfish",
    "w3af",
)

_KNOWN_BOT_PATTERNS: tuple[str, ...] = (
    "googlebot",
    "bingbot",
    "duckduckbot",
    "baiduspider",
    "yandexbot",
    "slurp",
    "applebot",
    "facebookexternalhit",
    "twitterbot",
    "linkedinbot",
    "uptimerobot",
    "pingdom",
    "statuscake",
    "datadog",
    "ahrefsbot",
    "semrushbot",
    "petalbot",
    "bytespider",
    "mj12bot",
    "dotbot",
    "gptbot",
    "claudebot",
    "amazonbot",
    "adsbot-google",
)

_SCRIPT_CLI_PATTERNS: tuple[str, ...] = (
    "curl",
    "wget",
    "python-requests",
    "python-urllib",
    "urllib",
    "aiohttp",
    "httpx",
    "go-http-client",
    "httpie",
    "axios",
    "node-fetch",
    "undici",
    "okhttp",
    "java/",
    "libwww-perl",
    "ruby",
    "powershell",
    "invoke-webrequest",
    "postmanruntime",
    "insomnia",
    "rest-client",
    "guzzlehttp",
    "faraday",
    "scrapy",
    "perl",
)


@lru_cache(maxsize=16384)
def classify_user_agent(user_agent: str) -> str:
    """Classify a user-agent string using deterministic ordered rules."""
    cleaned = user_agent.strip()
    if not cleaned or cleaned == "-":
        return "Script/CLI"
    lowered = cleaned.lower()
    if any(token in lowered for token in _SCANNER_PATTERNS):
        return "Suspicious Scanner"
    if any(token in lowered for token in _KNOWN_BOT_PATTERNS):
        return "Known Bot"
    if any(token in lowered for token in _SCRIPT_CLI_PATTERNS):
        return "Script/CLI"
    return "Browser"


def detect_format(
    source: Path | Iterable[str],
    requested: str = "auto",
    *,
    sample_size: int = 100,
) -> str:
    """Resolve input log format ('web' or 'firewall') from explicit flag or 100-line sample."""
    fmt = requested.strip().lower()
    if fmt in ("web", "firewall"):
        return fmt
    if fmt != "auto":
        raise FormatDetectionError(
            f"Invalid format {requested!r}; expected 'web', 'firewall', or 'auto'."
        )

    samples: list[str] = []
    if isinstance(source, Path):
        if not source.is_file():
            raise FormatDetectionError(f"Input file does not exist: {source}")
        with source.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.strip():
                    samples.append(line)
                    if len(samples) >= sample_size:
                        break
    else:
        for line in source:
            if line.strip():
                samples.append(line)
                if len(samples) >= sample_size:
                    break

    if not samples:
        raise FormatDetectionError("Input contains no non-empty lines to auto-detect format.")

    web_hits = 0
    fw_hits = 0
    for idx, line in enumerate(samples, start=1):
        if idx == 1:
            try:
                cols = tuple(c.strip() for c in next(csv.reader([line.strip()])))
                if cols == FIREWALL_COLUMNS:
                    fw_hits += 1
                    continue
            except csv.Error:
                pass
        web_rec, _ = parse_clf_line(line, idx)
        if web_rec is not None:
            web_hits += 1
            continue
        fw_rec, _ = parse_firewall_line(line, idx)
        if fw_rec is not None:
            fw_hits += 1

    if web_hits > 0 and fw_hits > 0:
        raise FormatDetectionError(
            f"Ambiguous mixed input detected ({web_hits} web lines, {fw_hits} firewall lines)."
        )
    if web_hits > 0:
        return "web"
    if fw_hits > 0:
        return "firewall"
    raise FormatDetectionError(
        "Unable to detect format: no sampled lines matched CLF web or firewall CSV format."
    )
