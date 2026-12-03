"""Integration tests for PostgreSQL COPY loader, idempotency, --force, and rollback."""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pandas as pd
import pytest
from sqlalchemy import text
from src.config import Settings, load_settings
from src.etl.loader import (
    DatabaseLoadError,
    build_engine,
    compute_file_sha256,
    load_chunks_transactionally,
)
from src.etl.parsers import parse_firewall_lines, parse_web_lines
from src.etl.transformers import transform_firewall_chunk, transform_web_chunk

pytestmark = pytest.mark.db


@pytest.fixture
def clean_db(repo_root: Path) -> Settings:
    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    engine = build_engine(settings)
    with engine.begin() as conn:
        conn.exec_driver_sql(schema_sql)
        conn.execute(
            text(
                "TRUNCATE TABLE server_logs, firewall_logs, ingestion_batches, "
                "dim_endpoints, dim_ip_profiles RESTART IDENTITY CASCADE"
            )
        )
    engine.dispose()
    return settings


def _write_sample_web_file(path: Path, count: int, start_idx: int = 0) -> None:
    lines = [
        f"198.51.100.{(i % 5) + 1} - - [01/Oct/2026:12:{(i // 60) % 60:02d}:{i % 60:02d} +0000] "
        f'"GET /api/v1/items/{i} HTTP/1.1" 200 256 "-" "Mozilla/5.0"\n'
        for i in range(start_idx, start_idx + count)
    ]
    path.write_text("".join(lines), encoding="utf-8")


def _stream_web_chunks(path: Path, chunk_size: int = 500) -> list[tuple[pd.DataFrame, int, int]]:
    counts: Counter[bytes] = Counter()
    chunks: list[tuple[pd.DataFrame, int, int]] = []
    batch_lines: list[tuple[int, str]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_num, line in enumerate(handle, start=1):
            batch_lines.append((line_num, line))
            if len(batch_lines) >= chunk_size:
                parsed, read_cnt, quar_cnt = parse_web_lines(batch_lines)
                chunks.append(
                    (transform_web_chunk(parsed, occurrence_counts=counts), read_cnt, quar_cnt)
                )
                batch_lines = []
    if batch_lines:
        parsed, read_cnt, quar_cnt = parse_web_lines(batch_lines)
        chunks.append((transform_web_chunk(parsed, occurrence_counts=counts), read_cnt, quar_cnt))
    return chunks


def test_loader_idempotency_overlap_force_and_dimensions(
    clean_db: Settings, tmp_path: Path
) -> None:
    engine = build_engine(clean_db)
    file_a = tmp_path / "access_a.log"
    _write_sample_web_file(file_a, count=1200, start_idx=0)
    sha_a = compute_file_sha256(file_a)

    # First load
    res1 = load_chunks_transactionally(
        engine=engine,
        settings=clean_db,
        source_type="web",
        source_file=file_a,
        file_sha256=sha_a,
        chunks=_stream_web_chunks(file_a),
    )
    assert res1.status == "SUCCESS"
    assert res1.rows_loaded == 1200
    assert res1.duplicates_skipped == 0

    # Second load of unchanged file -> SKIPPED_ALREADY_LOADED, 0 rows added
    res2 = load_chunks_transactionally(
        engine=engine,
        settings=clean_db,
        source_type="web",
        source_file=file_a,
        file_sha256=sha_a,
        chunks=_stream_web_chunks(file_a),
    )
    assert res2.status == "SKIPPED_ALREADY_LOADED"
    assert res2.rows_loaded == 0

    # Overlapping rotated file sharing first 1000 lines + 200 new lines
    file_b = tmp_path / "access_b.log"
    _write_sample_web_file(file_b, count=1200, start_idx=200)
    sha_b = compute_file_sha256(file_b)
    res3 = load_chunks_transactionally(
        engine=engine,
        settings=clean_db,
        source_type="web",
        source_file=file_b,
        file_sha256=sha_b,
        chunks=_stream_web_chunks(file_b),
    )
    assert res3.status == "SUCCESS"
    assert res3.duplicates_skipped == 1000
    assert res3.rows_loaded == 200

    # Verify total rows == 1400 and dimension tables populated
    with engine.connect() as conn:
        total_web = conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one()
        dim_eps = conn.execute(text("SELECT COUNT(*) FROM dim_endpoints")).scalar_one()
        dim_ips = conn.execute(text("SELECT COUNT(*) FROM dim_ip_profiles")).scalar_one()
        cfg_hash = conn.execute(
            text("SELECT config_hash FROM config_thresholds WHERE id = 1")
        ).scalar_one()
        assert total_web == 1400
        assert dim_eps == 1400
        assert dim_ips == 5
        assert cfg_hash == clean_db.config_hash

    # --force reload on file_a must keep total_web identical (delete & reinsert cleanly)
    res_force = load_chunks_transactionally(
        engine=engine,
        settings=clean_db,
        source_type="web",
        source_file=file_a,
        file_sha256=sha_a,
        chunks=_stream_web_chunks(file_a),
        force=True,
    )
    assert res_force.status == "SUCCESS"
    with engine.connect() as conn:
        total_after_force = conn.execute(text("SELECT COUNT(*) FROM server_logs")).scalar_one()
        assert total_after_force == 1400
    engine.dispose()


def test_loader_rolls_back_mid_load_failure_and_logs_failed_batch(
    clean_db: Settings, tmp_path: Path
) -> None:
    engine = build_engine(clean_db)
    fw_file = tmp_path / "firewall.csv"
    fw_file.write_text(
        "event_time,src_ip,dst_ip,dst_port,protocol,action,rule_id,bytes_transferred\n"
        "2026-10-01T12:00:00Z,198.51.100.1,10.0.0.1,443,TCP,DROP,R1,64\n",
        encoding="utf-8",
    )
    parsed_fw, lines_read, quar = parse_firewall_lines(
        [(idx + 1, line) for idx, line in enumerate(fw_file.read_text("utf-8").splitlines())],
        expect_header=True,
    )
    transformed_fw = transform_firewall_chunk(parsed_fw)

    # Inject a failure via chunk generator after a valid chunk
    def _chunk_iter() -> Iterator[tuple[pd.DataFrame, int, int]]:
        yield transformed_fw, lines_read, quar
        raise RuntimeError("Simulated mid-load crash")

    with pytest.raises(DatabaseLoadError, match="Simulated mid-load crash"):
        load_chunks_transactionally(
            engine=engine,
            settings=clean_db,
            source_type="firewall",
            source_file=fw_file,
            file_sha256=compute_file_sha256(fw_file),
            chunks=_chunk_iter(),
            batch_id="batch-fail-test",
        )

    with engine.connect() as conn:
        fw_count = conn.execute(text("SELECT COUNT(*) FROM firewall_logs")).scalar_one()
        batch_row = conn.execute(
            text("SELECT status, error_message FROM ingestion_batches WHERE batch_id = :b"),
            {"b": "batch-fail-test"},
        ).one()
        assert fw_count == 0
        assert batch_row[0] == "FAILED"
        assert "Simulated mid-load crash" in (batch_row[1] or "")
    engine.dispose()
