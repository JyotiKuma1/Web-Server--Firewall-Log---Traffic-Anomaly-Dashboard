"""Configuration and threshold schema loader for the analytics platform."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote_plus

import yaml
from dotenv import dotenv_values

DEFAULT_THRESHOLDS_PATH = Path("config/thresholds.yaml")
DEFAULT_ENV_PATH = Path(".env")


class ConfigurationError(Exception):
    """Raised when environment variables or thresholds configuration are invalid."""


@dataclass(frozen=True)
class DatabaseConfig:
    """PostgreSQL connection settings loaded from environment variables."""

    host: str
    port: int
    database: str
    user: str
    password: str
    schema: str
    image_tag: str
    bi_reader_user: str
    bi_reader_password: str

    def sqlalchemy_url(self, *, read_only: bool = False) -> str:
        """Build a SQLAlchemy psycopg v3 connection URL."""
        active_user = self.bi_reader_user if read_only else self.user
        active_pw = self.bi_reader_password if read_only else self.password
        encoded_user = quote_plus(active_user)
        encoded_pw = quote_plus(active_pw)
        encoded_db = quote_plus(self.database)
        return (
            f"postgresql+psycopg://{encoded_user}:{encoded_pw}@{self.host}:{self.port}/{encoded_db}"
        )

    def psycopg_dsn(self, *, read_only: bool = False) -> str:
        """Build a psycopg v3 libpq connection URI."""
        active_user = self.bi_reader_user if read_only else self.user
        active_pw = self.bi_reader_password if read_only else self.password
        encoded_user = quote_plus(active_user)
        encoded_pw = quote_plus(active_pw)
        encoded_db = quote_plus(self.database)
        return f"postgresql://{encoded_user}:{encoded_pw}@{self.host}:{self.port}/{encoded_db}"


@dataclass(frozen=True)
class ETLConfig:
    """Runtime ETL parameters loaded from environment variables."""

    chunk_size: int
    max_quarantine_rate: float
    anon_hmac_key: str
    log_level: str


@dataclass(frozen=True)
class BruteForceThresholds:
    """Thresholds for sliding-window brute-force detection."""

    window_minutes: int
    min_failures: int
    status_codes: tuple[int, ...]


@dataclass(frozen=True)
class DirectoryScanThresholds:
    """Thresholds for hourly distinct-404 directory scan detection."""

    window_minutes: int
    min_distinct_404_paths: int


@dataclass(frozen=True)
class VolumetricAnomalyThresholds:
    """Thresholds for rolling Z-score traffic anomaly detection."""

    rolling_window_hours: int
    z_score_threshold: float


@dataclass(frozen=True)
class EndpointReliabilityThresholds:
    """Thresholds for endpoint 5xx reliability ranking."""

    min_requests: int
    warning_5xx_pct: float
    high_5xx_pct: float


@dataclass(frozen=True)
class PortScanThresholds:
    """Thresholds for firewall port-scan detection."""

    window_minutes: int
    min_distinct_dropped_ports: int


@dataclass(frozen=True)
class ThreatScoreWeights:
    """Composite threat scorecard weights summing to 1.0."""

    brute_force: float
    directory_scan: float
    volumetric_share: float
    firewall_drops: float


@dataclass(frozen=True)
class ThreatScoreCaps:
    """Component saturation caps mapping raw counts/shares onto a 0-100 scale."""

    brute_force_failures: int
    directory_scan_paths: int
    volumetric_share_pct: float
    firewall_drops: int


@dataclass(frozen=True)
class ActionBands:
    """Score thresholds determining recommended mitigation tiers."""

    block_min: float
    rate_limit_min: float
    monitor_min: float


@dataclass(frozen=True)
class ThreatScoreConfig:
    """Complete composite threat-scoring specification."""

    weights: ThreatScoreWeights
    normalization_caps: ThreatScoreCaps
    action_bands: ActionBands


@dataclass(frozen=True)
class ReportingConfig:
    """Reporting and mitigation export configuration."""

    cidr_aggregation_min_ips: int


@dataclass(frozen=True)
class ThresholdConfig:
    """Validated detection thresholds parsed from thresholds.yaml."""

    brute_force: BruteForceThresholds
    directory_scan: DirectoryScanThresholds
    volumetric_anomaly: VolumetricAnomalyThresholds
    endpoint_reliability: EndpointReliabilityThresholds
    port_scan: PortScanThresholds
    threat_score: ThreatScoreConfig
    reporting: ReportingConfig


@dataclass(frozen=True)
class Settings:
    """Top-level immutable runtime settings."""

    database: DatabaseConfig
    etl: ETLConfig
    thresholds: ThresholdConfig
    config_hash: str


def _expect_mapping(raw: Any, section: str) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ConfigurationError(f"Section '{section}' must be a YAML mapping.")
    return raw


def _reject_unknown_and_missing(
    data: dict[str, Any], expected: set[str], section: str
) -> dict[str, Any]:
    unknown = sorted(set(data.keys()) - expected)
    if unknown:
        raise ConfigurationError(f"Unknown key(s) in '{section}': {', '.join(unknown)}")
    missing = sorted(expected - set(data.keys()))
    if missing:
        raise ConfigurationError(f"Missing required key(s) in '{section}': {', '.join(missing)}")
    return data


def _as_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ConfigurationError(f"'{name}' must be a positive integer, got {value!r}.")
    return value


def _as_positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or float(value) <= 0.0:
        raise ConfigurationError(f"'{name}' must be a positive number, got {value!r}.")
    return float(value)


def _as_non_negative_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or float(value) < 0.0:
        raise ConfigurationError(f"'{name}' must be a non-negative number, got {value!r}.")
    return float(value)


def _parse_thresholds(raw_yaml: Any) -> ThresholdConfig:
    root = _expect_mapping(raw_yaml, "root")
    _reject_unknown_and_missing(
        root,
        {
            "brute_force",
            "directory_scan",
            "volumetric_anomaly",
            "endpoint_reliability",
            "port_scan",
            "threat_score",
            "reporting",
        },
        "root",
    )

    bf_raw = _reject_unknown_and_missing(
        _expect_mapping(root["brute_force"], "brute_force"),
        {"window_minutes", "min_failures", "status_codes"},
        "brute_force",
    )
    codes_raw = bf_raw["status_codes"]
    if (
        not isinstance(codes_raw, list)
        or not codes_raw
        or any(
            isinstance(c, bool) or not isinstance(c, int) or not (100 <= c <= 599)
            for c in codes_raw
        )
    ):
        raise ConfigurationError(
            "'brute_force.status_codes' must be a non-empty list of HTTP codes."
        )
    brute_force = BruteForceThresholds(
        window_minutes=_as_positive_int(bf_raw["window_minutes"], "brute_force.window_minutes"),
        min_failures=_as_positive_int(bf_raw["min_failures"], "brute_force.min_failures"),
        status_codes=tuple(codes_raw),
    )

    ds_raw = _reject_unknown_and_missing(
        _expect_mapping(root["directory_scan"], "directory_scan"),
        {"window_minutes", "min_distinct_404_paths"},
        "directory_scan",
    )
    directory_scan = DirectoryScanThresholds(
        window_minutes=_as_positive_int(ds_raw["window_minutes"], "directory_scan.window_minutes"),
        min_distinct_404_paths=_as_positive_int(
            ds_raw["min_distinct_404_paths"], "directory_scan.min_distinct_404_paths"
        ),
    )

    va_raw = _reject_unknown_and_missing(
        _expect_mapping(root["volumetric_anomaly"], "volumetric_anomaly"),
        {"rolling_window_hours", "z_score_threshold"},
        "volumetric_anomaly",
    )
    volumetric_anomaly = VolumetricAnomalyThresholds(
        rolling_window_hours=_as_positive_int(
            va_raw["rolling_window_hours"], "volumetric_anomaly.rolling_window_hours"
        ),
        z_score_threshold=_as_positive_float(
            va_raw["z_score_threshold"], "volumetric_anomaly.z_score_threshold"
        ),
    )

    er_raw = _reject_unknown_and_missing(
        _expect_mapping(root["endpoint_reliability"], "endpoint_reliability"),
        {"min_requests", "warning_5xx_pct", "high_5xx_pct"},
        "endpoint_reliability",
    )
    warn_pct = _as_positive_float(er_raw["warning_5xx_pct"], "endpoint_reliability.warning_5xx_pct")
    high_pct = _as_positive_float(er_raw["high_5xx_pct"], "endpoint_reliability.high_5xx_pct")
    if warn_pct > high_pct or high_pct > 100.0:
        raise ConfigurationError(
            "endpoint_reliability percentages must satisfy "
            "0 < warning_5xx_pct <= high_5xx_pct <= 100."
        )
    endpoint_reliability = EndpointReliabilityThresholds(
        min_requests=_as_positive_int(er_raw["min_requests"], "endpoint_reliability.min_requests"),
        warning_5xx_pct=warn_pct,
        high_5xx_pct=high_pct,
    )

    ps_raw = _reject_unknown_and_missing(
        _expect_mapping(root["port_scan"], "port_scan"),
        {"window_minutes", "min_distinct_dropped_ports"},
        "port_scan",
    )
    port_scan = PortScanThresholds(
        window_minutes=_as_positive_int(ps_raw["window_minutes"], "port_scan.window_minutes"),
        min_distinct_dropped_ports=_as_positive_int(
            ps_raw["min_distinct_dropped_ports"], "port_scan.min_distinct_dropped_ports"
        ),
    )

    ts_raw = _reject_unknown_and_missing(
        _expect_mapping(root["threat_score"], "threat_score"),
        {"weights", "normalization_caps", "action_bands"},
        "threat_score",
    )
    w_raw = _reject_unknown_and_missing(
        _expect_mapping(ts_raw["weights"], "threat_score.weights"),
        {"brute_force", "directory_scan", "volumetric_share", "firewall_drops"},
        "threat_score.weights",
    )
    weights = ThreatScoreWeights(
        brute_force=_as_non_negative_float(
            w_raw["brute_force"], "threat_score.weights.brute_force"
        ),
        directory_scan=_as_non_negative_float(
            w_raw["directory_scan"], "threat_score.weights.directory_scan"
        ),
        volumetric_share=_as_non_negative_float(
            w_raw["volumetric_share"], "threat_score.weights.volumetric_share"
        ),
        firewall_drops=_as_non_negative_float(
            w_raw["firewall_drops"], "threat_score.weights.firewall_drops"
        ),
    )
    weight_sum = (
        weights.brute_force
        + weights.directory_scan
        + weights.volumetric_share
        + weights.firewall_drops
    )
    if abs(weight_sum - 1.0) > 1e-6:
        raise ConfigurationError(
            f"threat_score.weights must sum to 1.0 (+/- 1e-6), got {weight_sum:.8f}."
        )

    caps_raw = _reject_unknown_and_missing(
        _expect_mapping(ts_raw["normalization_caps"], "threat_score.normalization_caps"),
        {"brute_force_failures", "directory_scan_paths", "volumetric_share_pct", "firewall_drops"},
        "threat_score.normalization_caps",
    )
    caps = ThreatScoreCaps(
        brute_force_failures=_as_positive_int(
            caps_raw["brute_force_failures"], "threat_score.normalization_caps.brute_force_failures"
        ),
        directory_scan_paths=_as_positive_int(
            caps_raw["directory_scan_paths"], "threat_score.normalization_caps.directory_scan_paths"
        ),
        volumetric_share_pct=_as_positive_float(
            caps_raw["volumetric_share_pct"], "threat_score.normalization_caps.volumetric_share_pct"
        ),
        firewall_drops=_as_positive_int(
            caps_raw["firewall_drops"], "threat_score.normalization_caps.firewall_drops"
        ),
    )

    bands_raw = _reject_unknown_and_missing(
        _expect_mapping(ts_raw["action_bands"], "threat_score.action_bands"),
        {"block_min", "rate_limit_min", "monitor_min"},
        "threat_score.action_bands",
    )
    block_min = _as_positive_float(bands_raw["block_min"], "threat_score.action_bands.block_min")
    rate_limit_min = _as_positive_float(
        bands_raw["rate_limit_min"], "threat_score.action_bands.rate_limit_min"
    )
    monitor_min = _as_positive_float(
        bands_raw["monitor_min"], "threat_score.action_bands.monitor_min"
    )
    if not (0.0 < monitor_min < rate_limit_min < block_min <= 100.0):
        raise ConfigurationError(
            "threat_score.action_bands must satisfy "
            "0 < monitor_min < rate_limit_min < block_min <= 100."
        )
    action_bands = ActionBands(
        block_min=block_min,
        rate_limit_min=rate_limit_min,
        monitor_min=monitor_min,
    )

    rep_raw = _reject_unknown_and_missing(
        _expect_mapping(root["reporting"], "reporting"),
        {"cidr_aggregation_min_ips"},
        "reporting",
    )
    reporting = ReportingConfig(
        cidr_aggregation_min_ips=_as_positive_int(
            rep_raw["cidr_aggregation_min_ips"], "reporting.cidr_aggregation_min_ips"
        )
    )

    return ThresholdConfig(
        brute_force=brute_force,
        directory_scan=directory_scan,
        volumetric_anomaly=volumetric_anomaly,
        endpoint_reliability=endpoint_reliability,
        port_scan=port_scan,
        threat_score=ThreatScoreConfig(
            weights=weights,
            normalization_caps=caps,
            action_bands=action_bands,
        ),
        reporting=reporting,
    )


def compute_config_hash(thresholds: ThresholdConfig) -> str:
    """Return a deterministic SHA-256 hex digest of validated thresholds."""
    payload = json.dumps(asdict(thresholds), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def load_settings(
    *,
    thresholds_path: Path = DEFAULT_THRESHOLDS_PATH,
    env_path: Path | None = DEFAULT_ENV_PATH,
) -> Settings:
    """Load and validate environment settings and thresholds configuration."""
    if not thresholds_path.is_file():
        raise ConfigurationError(f"Thresholds configuration file not found: {thresholds_path}")

    try:
        raw_yaml = yaml.safe_load(thresholds_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigurationError(f"Failed to read thresholds YAML: {exc}") from exc

    thresholds = _parse_thresholds(raw_yaml)

    env_values: dict[str, str] = {}
    if env_path is not None and env_path.is_file():
        for key, value in dotenv_values(env_path).items():
            if value is not None:
                env_values[key] = value
    # Process environment takes precedence over .env file values.
    merged_env = {**env_values, **os.environ}

    def get_str(key: str, default: str) -> str:
        val = merged_env.get(key, default)
        return str(val).strip() if val is not None else default

    def get_int(key: str, default: int) -> int:
        raw = merged_env.get(key)
        if raw is None or not str(raw).strip():
            return default
        try:
            parsed = int(str(raw).strip())
        except ValueError as exc:
            raise ConfigurationError(f"Environment variable '{key}' must be an integer.") from exc
        if parsed <= 0:
            raise ConfigurationError(f"Environment variable '{key}' must be positive.")
        return parsed

    def get_rate(key: str, default: float) -> float:
        raw = merged_env.get(key)
        if raw is None or not str(raw).strip():
            return default
        try:
            parsed = float(str(raw).strip())
        except ValueError as exc:
            raise ConfigurationError(f"Environment variable '{key}' must be a float.") from exc
        if not (0.0 <= parsed <= 1.0):
            raise ConfigurationError(f"Environment variable '{key}' must be between 0.0 and 1.0.")
        return parsed

    port = get_int("POSTGRES_PORT", 5432)
    if port > 65535:
        raise ConfigurationError("Environment variable 'POSTGRES_PORT' must be <= 65535.")

    db_config = DatabaseConfig(
        host=get_str("POSTGRES_HOST", "localhost"),
        port=port,
        database=get_str("POSTGRES_DB", "weblogs"),
        user=get_str("POSTGRES_USER", "loader"),
        password=get_str("POSTGRES_PASSWORD", "changeme_loader_password"),
        schema=get_str("DB_SCHEMA", "public"),
        image_tag=get_str("POSTGRES_IMAGE_TAG", "17-alpine"),
        bi_reader_user=get_str("BI_READER_USER", "bi_reader"),
        bi_reader_password=get_str("BI_READER_PASSWORD", "changeme_bi_reader_password"),
    )

    etl_config = ETLConfig(
        chunk_size=get_int("CHUNK_SIZE", 50000),
        max_quarantine_rate=get_rate("MAX_QUARANTINE_RATE", 0.05),
        anon_hmac_key=get_str("ANON_HMAC_KEY", "dev-insecure-default-hmac-key"),
        log_level=get_str("LOG_LEVEL", "INFO").upper(),
    )

    return Settings(
        database=db_config,
        etl=etl_config,
        thresholds=thresholds,
        config_hash=compute_config_hash(thresholds),
    )
