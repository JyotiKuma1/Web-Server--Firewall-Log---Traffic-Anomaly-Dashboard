"""Shared pytest fixtures and test configuration helpers."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Return the repository root path."""
    return Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def default_thresholds_path(repo_root: Path) -> Path:
    """Return the path to the repository thresholds configuration file."""
    return repo_root / "config" / "thresholds.yaml"
