"""PostgreSQL 17 schema idempotency, constraint, index, and role tests."""

from __future__ import annotations

from pathlib import Path

import psycopg
import pytest
from src.config import load_settings

pytestmark = pytest.mark.db


@pytest.fixture(scope="module")
def db_dsn(repo_root: Path) -> str:
    """Return PostgreSQL DSN and verify database connectivity."""
    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    return settings.database.psycopg_dsn()


def test_schema_executes_twice_idempotently(repo_root: Path, db_dsn: str) -> None:
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    with psycopg.connect(db_dsn, autocommit=True) as conn:
        conn.execute(schema_sql)
        conn.execute(schema_sql)

        rows = conn.execute(
            """
            SELECT tablename
            FROM pg_tables
            WHERE schemaname = 'public'
            ORDER BY tablename
            """
        ).fetchall()
        table_names = {r[0] for r in rows}
        assert {
            "ingestion_batches",
            "server_logs",
            "firewall_logs",
            "dim_endpoints",
            "dim_ip_profiles",
            "config_thresholds",
        }.issubset(table_names)

        idx_rows = conn.execute(
            """
            SELECT indexname
            FROM pg_indexes
            WHERE schemaname = 'public'
            """
        ).fetchall()
        indexes = {r[0] for r in idx_rows}
        assert {
            "uq_server_logs_dedup_key",
            "ix_server_logs_event_time_brin",
            "ix_server_logs_ip_time",
            "ix_server_logs_status_time",
            "ix_server_logs_endpoint_status",
            "uq_firewall_logs_dedup_key",
            "ix_firewall_logs_src_ip_time",
        }.issubset(indexes)


def test_schema_rejects_invalid_constraints(repo_root: Path, db_dsn: str) -> None:
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    batch_id = "test-schema-batch-001"
    with psycopg.connect(db_dsn) as conn:
        conn.execute(schema_sql)
        conn.execute(
            """
            INSERT INTO ingestion_batches (
                batch_id, source_type, source_file, file_sha256, config_hash, status
            ) VALUES (%s, 'web', 'test.log', repeat('a', 64), repeat('b', 64), 'RUNNING')
            ON CONFLICT (batch_id) DO NOTHING
            """,
            (batch_id,),
        )

        # Invalid status_code (999)
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("SAVEPOINT sp_status")
            conn.execute(
                """
                INSERT INTO server_logs (
                    batch_id, dedup_key, event_time, hour_bucket, day_of_week,
                    ip_address, method, raw_endpoint, endpoint_path, protocol,
                    status_code, status_category, bytes_sent, client_type
                ) VALUES (
                    %s, repeat('1', 64), NOW(), date_trunc('hour', NOW()), 1,
                    '192.0.2.1', 'GET', '/', '/', 'HTTP/1.1',
                    999, '2xx Success', 100, 'Browser'
                )
                """,
                (batch_id,),
            )
        conn.execute("ROLLBACK TO SAVEPOINT sp_status")

        # Negative bytes_sent
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("SAVEPOINT sp_bytes")
            conn.execute(
                """
                INSERT INTO server_logs (
                    batch_id, dedup_key, event_time, hour_bucket, day_of_week,
                    ip_address, method, raw_endpoint, endpoint_path, protocol,
                    status_code, status_category, bytes_sent, client_type
                ) VALUES (
                    %s, repeat('2', 64), NOW(), date_trunc('hour', NOW()), 1,
                    '192.0.2.1', 'GET', '/', '/', 'HTTP/1.1',
                    200, '2xx Success', -5, 'Browser'
                )
                """,
                (batch_id,),
            )
        conn.execute("ROLLBACK TO SAVEPOINT sp_bytes")

        # Invalid firewall action
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("SAVEPOINT sp_fw_action")
            conn.execute(
                """
                INSERT INTO firewall_logs (
                    batch_id, dedup_key, event_time, hour_bucket,
                    src_ip, dst_ip, dst_port, protocol, action, rule_id, bytes_transferred
                ) VALUES (
                    %s, repeat('3', 64), NOW(), date_trunc('hour', NOW()),
                    '192.0.2.1', '10.0.0.1', 443, 'TCP', 'REJECT', 'R1', 64
                )
                """,
                (batch_id,),
            )
        conn.execute("ROLLBACK TO SAVEPOINT sp_fw_action")

        # Out-of-range dst_port (70000)
        with pytest.raises(psycopg.errors.CheckViolation):
            conn.execute("SAVEPOINT sp_fw_port")
            conn.execute(
                """
                INSERT INTO firewall_logs (
                    batch_id, dedup_key, event_time, hour_bucket,
                    src_ip, dst_ip, dst_port, protocol, action, rule_id, bytes_transferred
                ) VALUES (
                    %s, repeat('4', 64), NOW(), date_trunc('hour', NOW()),
                    '192.0.2.1', '10.0.0.1', 70000, 'TCP', 'DROP', 'R1', 64
                )
                """,
                (batch_id,),
            )
        conn.execute("ROLLBACK TO SAVEPOINT sp_fw_port")

        # Roll back everything so test DB stays clean
        conn.rollback()


def test_bi_reader_role_permissions(repo_root: Path, db_dsn: str) -> None:
    settings = load_settings(
        thresholds_path=repo_root / "config" / "thresholds.yaml",
        env_path=repo_root / ".env" if (repo_root / ".env").is_file() else None,
    )
    schema_sql = (repo_root / "sql" / "01_schema.sql").read_text(encoding="utf-8")
    with psycopg.connect(db_dsn, autocommit=True) as conn:
        conn.execute(schema_sql)

    ro_dsn = settings.database.psycopg_dsn(read_only=True)
    with psycopg.connect(ro_dsn) as ro_conn:
        row = ro_conn.execute("SELECT id FROM config_thresholds").fetchone()
        assert row == (1,)
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            ro_conn.execute("SELECT COUNT(*) FROM server_logs")
        ro_conn.rollback()
