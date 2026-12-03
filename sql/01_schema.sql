-- Web Server / Firewall Log & Traffic Anomaly Analytics Platform
-- Idempotent PostgreSQL 17 warehouse schema (FR-26, FR-27, FR-30, FR-38, NFR-08)

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'loader') THEN
        CREATE ROLE loader LOGIN PASSWORD 'changeme_loader_password';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bi_reader') THEN
        CREATE ROLE bi_reader LOGIN PASSWORD 'changeme_bi_reader_password';
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS ingestion_batches (
    batch_id TEXT PRIMARY KEY,
    source_type TEXT NOT NULL CHECK (source_type IN ('web', 'firewall')),
    source_file TEXT NOT NULL,
    file_sha256 CHAR(64) NOT NULL,
    config_hash CHAR(64) NOT NULL,
    status TEXT NOT NULL CHECK (
        status IN (
            'RUNNING',
            'SUCCESS',
            'SKIPPED_ALREADY_LOADED',
            'FAILED',
            'FAILED_RECONCILIATION'
        )
    ),
    total_lines_read BIGINT NOT NULL DEFAULT 0 CHECK (total_lines_read >= 0),
    parsed_successfully BIGINT NOT NULL DEFAULT 0 CHECK (parsed_successfully >= 0),
    malformed_quarantined BIGINT NOT NULL DEFAULT 0 CHECK (malformed_quarantined >= 0),
    duplicates_skipped BIGINT NOT NULL DEFAULT 0 CHECK (duplicates_skipped >= 0),
    rows_loaded BIGINT NOT NULL DEFAULT 0 CHECK (rows_loaded >= 0),
    execution_seconds DOUBLE PRECISION NOT NULL DEFAULT 0.0 CHECK (execution_seconds >= 0.0),
    anonymized BOOLEAN NOT NULL DEFAULT FALSE,
    error_message TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_ingestion_batches_sha_status
    ON ingestion_batches (file_sha256, status);

CREATE TABLE IF NOT EXISTS server_logs (
    id BIGSERIAL PRIMARY KEY,
    batch_id TEXT NOT NULL REFERENCES ingestion_batches (batch_id) ON DELETE CASCADE,
    dedup_key CHAR(64) NOT NULL,
    event_time TIMESTAMPTZ NOT NULL,
    hour_bucket TIMESTAMPTZ NOT NULL,
    day_of_week SMALLINT NOT NULL CHECK (day_of_week BETWEEN 0 AND 6),
    ip_address TEXT NOT NULL CHECK (char_length(ip_address) > 0),
    ident TEXT NOT NULL DEFAULT '-',
    remote_user TEXT NOT NULL DEFAULT '-',
    method TEXT NOT NULL CHECK (char_length(method) BETWEEN 1 AND 16),
    raw_endpoint TEXT NOT NULL,
    endpoint_path TEXT NOT NULL,
    protocol TEXT NOT NULL,
    status_code SMALLINT NOT NULL CHECK (status_code BETWEEN 100 AND 599),
    status_category TEXT NOT NULL CHECK (
        status_category IN (
            '2xx Success',
            '3xx Redirect',
            '4xx Client Error',
            '5xx Server Error',
            'Other'
        )
    ),
    bytes_sent BIGINT NOT NULL CHECK (bytes_sent >= 0),
    referer TEXT NOT NULL DEFAULT '-',
    user_agent TEXT NOT NULL DEFAULT '-',
    client_type TEXT NOT NULL CHECK (
        client_type IN ('Browser', 'Known Bot', 'Script/CLI', 'Suspicious Scanner')
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_server_logs_dedup_key
    ON server_logs (dedup_key);

CREATE INDEX IF NOT EXISTS ix_server_logs_event_time_brin
    ON server_logs USING BRIN (event_time);

CREATE INDEX IF NOT EXISTS ix_server_logs_ip_time
    ON server_logs (ip_address, event_time);

CREATE INDEX IF NOT EXISTS ix_server_logs_status_time
    ON server_logs (status_code, event_time);

CREATE INDEX IF NOT EXISTS ix_server_logs_endpoint_status
    ON server_logs (endpoint_path, status_code);

CREATE INDEX IF NOT EXISTS ix_server_logs_batch_id
    ON server_logs (batch_id);

CREATE TABLE IF NOT EXISTS firewall_logs (
    id BIGSERIAL PRIMARY KEY,
    batch_id TEXT NOT NULL REFERENCES ingestion_batches (batch_id) ON DELETE CASCADE,
    dedup_key CHAR(64) NOT NULL,
    event_time TIMESTAMPTZ NOT NULL,
    hour_bucket TIMESTAMPTZ NOT NULL,
    src_ip TEXT NOT NULL CHECK (char_length(src_ip) > 0),
    dst_ip TEXT NOT NULL CHECK (char_length(dst_ip) > 0),
    dst_port INTEGER NOT NULL CHECK (dst_port BETWEEN 0 AND 65535),
    protocol TEXT NOT NULL CHECK (char_length(protocol) BETWEEN 1 AND 16),
    action TEXT NOT NULL CHECK (action IN ('ALLOW', 'DENY', 'DROP')),
    rule_id TEXT NOT NULL,
    bytes_transferred BIGINT NOT NULL CHECK (bytes_transferred >= 0)
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_firewall_logs_dedup_key
    ON firewall_logs (dedup_key);

CREATE INDEX IF NOT EXISTS ix_firewall_logs_src_ip_time
    ON firewall_logs (src_ip, event_time);

CREATE INDEX IF NOT EXISTS ix_firewall_logs_event_time_brin
    ON firewall_logs USING BRIN (event_time);

CREATE INDEX IF NOT EXISTS ix_firewall_logs_action_time
    ON firewall_logs (action, event_time);

CREATE INDEX IF NOT EXISTS ix_firewall_logs_batch_id
    ON firewall_logs (batch_id);

CREATE TABLE IF NOT EXISTS dim_endpoints (
    endpoint_path TEXT PRIMARY KEY,
    sensitivity_class TEXT NOT NULL CHECK (
        sensitivity_class IN (
            'public',
            'auth',
            'admin',
            'api',
            'static',
            'sensitive_probe_target'
        )
    ),
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    total_requests BIGINT NOT NULL DEFAULT 0 CHECK (total_requests >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dim_ip_profiles (
    ip_address TEXT PRIMARY KEY,
    first_seen TIMESTAMPTZ NOT NULL,
    last_seen TIMESTAMPTZ NOT NULL,
    total_requests BIGINT NOT NULL DEFAULT 0 CHECK (total_requests >= 0),
    total_bytes BIGINT NOT NULL DEFAULT 0 CHECK (total_bytes >= 0),
    error_4xx_count BIGINT NOT NULL DEFAULT 0 CHECK (error_4xx_count >= 0),
    error_5xx_count BIGINT NOT NULL DEFAULT 0 CHECK (error_5xx_count >= 0),
    dominant_client_type TEXT NOT NULL CHECK (
        dominant_client_type IN ('Browser', 'Known Bot', 'Script/CLI', 'Suspicious Scanner')
    ),
    firewall_drop_count BIGINT NOT NULL DEFAULT 0 CHECK (firewall_drop_count >= 0),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS config_thresholds (
    id SMALLINT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    brute_force_window_minutes INTEGER NOT NULL CHECK (brute_force_window_minutes > 0),
    brute_force_min_failures INTEGER NOT NULL CHECK (brute_force_min_failures > 0),
    directory_scan_window_minutes INTEGER NOT NULL CHECK (directory_scan_window_minutes > 0),
    directory_scan_min_distinct_404 INTEGER NOT NULL CHECK (directory_scan_min_distinct_404 > 0),
    volumetric_rolling_window_hours INTEGER NOT NULL CHECK (volumetric_rolling_window_hours > 0),
    volumetric_z_score_threshold DOUBLE PRECISION NOT NULL CHECK (volumetric_z_score_threshold > 0),
    endpoint_min_requests INTEGER NOT NULL CHECK (endpoint_min_requests > 0),
    endpoint_warning_5xx_pct DOUBLE PRECISION NOT NULL CHECK (endpoint_warning_5xx_pct > 0),
    endpoint_high_5xx_pct DOUBLE PRECISION NOT NULL CHECK (endpoint_high_5xx_pct > 0),
    port_scan_window_minutes INTEGER NOT NULL CHECK (port_scan_window_minutes > 0),
    port_scan_min_distinct_ports INTEGER NOT NULL CHECK (port_scan_min_distinct_ports > 0),
    weight_brute_force DOUBLE PRECISION NOT NULL CHECK (weight_brute_force >= 0),
    weight_directory_scan DOUBLE PRECISION NOT NULL CHECK (weight_directory_scan >= 0),
    weight_volumetric_share DOUBLE PRECISION NOT NULL CHECK (weight_volumetric_share >= 0),
    weight_firewall_drops DOUBLE PRECISION NOT NULL CHECK (weight_firewall_drops >= 0),
    cap_brute_force_failures INTEGER NOT NULL CHECK (cap_brute_force_failures > 0),
    cap_directory_scan_paths INTEGER NOT NULL CHECK (cap_directory_scan_paths > 0),
    cap_volumetric_share_pct DOUBLE PRECISION NOT NULL CHECK (cap_volumetric_share_pct > 0),
    cap_firewall_drops INTEGER NOT NULL CHECK (cap_firewall_drops > 0),
    band_block_min DOUBLE PRECISION NOT NULL CHECK (band_block_min > 0),
    band_rate_limit_min DOUBLE PRECISION NOT NULL CHECK (band_rate_limit_min > 0),
    band_monitor_min DOUBLE PRECISION NOT NULL CHECK (band_monitor_min > 0),
    config_hash CHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT chk_weights_sum CHECK (
        ABS(
            (
                weight_brute_force
                + weight_directory_scan
                + weight_volumetric_share
                + weight_firewall_drops
            ) - 1.0
        ) <= 1e-6
    ),
    CONSTRAINT chk_action_bands CHECK (
        0 < band_monitor_min
        AND band_monitor_min < band_rate_limit_min
        AND band_rate_limit_min < band_block_min
        AND band_block_min <= 100
    )
);

INSERT INTO config_thresholds (
    id,
    brute_force_window_minutes,
    brute_force_min_failures,
    directory_scan_window_minutes,
    directory_scan_min_distinct_404,
    volumetric_rolling_window_hours,
    volumetric_z_score_threshold,
    endpoint_min_requests,
    endpoint_warning_5xx_pct,
    endpoint_high_5xx_pct,
    port_scan_window_minutes,
    port_scan_min_distinct_ports,
    weight_brute_force,
    weight_directory_scan,
    weight_volumetric_share,
    weight_firewall_drops,
    cap_brute_force_failures,
    cap_directory_scan_paths,
    cap_volumetric_share_pct,
    cap_firewall_drops,
    band_block_min,
    band_rate_limit_min,
    band_monitor_min,
    config_hash
) VALUES (
    1,
    5, 15,
    60, 20,
    24, 2.5,
    50, 5.0, 15.0,
    10, 10,
    0.30, 0.25, 0.20, 0.25,
    50, 60, 10.0, 25,
    80.0, 60.0, 30.0,
    '0000000000000000000000000000000000000000000000000000000000000000'
) ON CONFLICT (id) DO NOTHING;

-- Privileges: loader owns DDL/DML; bi_reader gets SELECT on dimensions/config (plus views in 02_analytics_views.sql).
GRANT USAGE ON SCHEMA public TO loader, bi_reader;
GRANT ALL PRIVILEGES ON TABLE
    ingestion_batches,
    server_logs,
    firewall_logs,
    dim_endpoints,
    dim_ip_profiles,
    config_thresholds
TO loader;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO loader;

REVOKE ALL ON TABLE ingestion_batches, server_logs, firewall_logs FROM bi_reader;
GRANT SELECT ON TABLE dim_endpoints, dim_ip_profiles, config_thresholds TO bi_reader;
