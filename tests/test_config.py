"""Unit tests for configuration and threshold loading."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from src.config import ConfigurationError, load_settings


def test_load_default_settings_succeeds(
    default_thresholds_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("POSTGRES_HOST", "db.local")
    monkeypatch.setenv("POSTGRES_PORT", "5433")
    monkeypatch.setenv("CHUNK_SIZE", "25000")

    settings = load_settings(thresholds_path=default_thresholds_path, env_path=None)

    assert settings.database.host == "db.local"
    assert settings.database.port == 5433
    assert settings.etl.chunk_size == 25000
    assert settings.thresholds.brute_force.min_failures == 15
    assert settings.thresholds.directory_scan.min_distinct_404_paths == 20
    assert settings.thresholds.volumetric_anomaly.z_score_threshold == 2.5
    assert len(settings.config_hash) == 64
    assert "loader" in settings.database.sqlalchemy_url()
    assert "bi_reader" in settings.database.sqlalchemy_url(read_only=True)


def test_config_hash_is_deterministic(default_thresholds_path: Path) -> None:
    first = load_settings(thresholds_path=default_thresholds_path, env_path=None)
    second = load_settings(thresholds_path=default_thresholds_path, env_path=None)
    assert first.config_hash == second.config_hash


def test_env_file_is_loaded_when_env_vars_unset(
    tmp_path: Path, default_thresholds_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for key in ("POSTGRES_HOST", "POSTGRES_DB", "POSTGRES_PORT", "CHUNK_SIZE"):
        monkeypatch.delenv(key, raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "POSTGRES_HOST=envfile-host\nPOSTGRES_DB=analytics_test\n", encoding="utf-8"
    )

    settings = load_settings(thresholds_path=default_thresholds_path, env_path=env_file)
    assert settings.database.host == "envfile-host"
    assert settings.database.database == "analytics_test"


def test_unknown_yaml_key_raises_configuration_error(
    tmp_path: Path, default_thresholds_path: Path
) -> None:
    data = yaml.safe_load(default_thresholds_path.read_text(encoding="utf-8"))
    data["unexpected_section"] = {"foo": 1}
    bad_path = tmp_path / "bad.yaml"
    bad_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    with pytest.raises(ConfigurationError, match="Unknown key"):
        load_settings(thresholds_path=bad_path, env_path=None)


def test_invalid_weight_sum_raises_configuration_error(
    tmp_path: Path, default_thresholds_path: Path
) -> None:
    data = yaml.safe_load(default_thresholds_path.read_text(encoding="utf-8"))
    data["threat_score"]["weights"]["brute_force"] = 0.90
    bad_path = tmp_path / "bad_weights.yaml"
    bad_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    with pytest.raises(ConfigurationError, match="sum to 1.0"):
        load_settings(thresholds_path=bad_path, env_path=None)


def test_invalid_action_bands_raise_configuration_error(
    tmp_path: Path, default_thresholds_path: Path
) -> None:
    data = yaml.safe_load(default_thresholds_path.read_text(encoding="utf-8"))
    data["threat_score"]["action_bands"]["monitor_min"] = 90.0
    bad_path = tmp_path / "bad_bands.yaml"
    bad_path.write_text(yaml.safe_dump(data), encoding="utf-8")

    with pytest.raises(ConfigurationError, match="action_bands"):
        load_settings(thresholds_path=bad_path, env_path=None)


def test_invalid_env_port_raises_configuration_error(
    default_thresholds_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("POSTGRES_PORT", "70000")
    with pytest.raises(ConfigurationError, match="POSTGRES_PORT"):
        load_settings(thresholds_path=default_thresholds_path, env_path=None)
