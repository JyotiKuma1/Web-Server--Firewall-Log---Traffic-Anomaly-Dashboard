-- Web Server / Firewall Log & Traffic Anomaly Analytics Platform
-- Analytical Views (FR-31..FR-38)

SET TIME ZONE 'UTC';

-- 1. Executive KPI Summary (1 row)
CREATE OR REPLACE VIEW vw_kpi_executive_summary AS
WITH web_stats AS (
    SELECT
        COUNT(*)::bigint AS total_requests,
        COUNT(DISTINCT ip_address)::bigint AS unique_ips,
        CASE
            WHEN COUNT(*) = 0 THEN 0.0
            ELSE 100.0 * COUNT(*) FILTER (WHERE status_code BETWEEN 400 AND 499)::double precision
                / COUNT(*)::double precision
        END AS pct_4xx,
        CASE
            WHEN COUNT(*) = 0 THEN 0.0
            ELSE 100.0 * COUNT(*) FILTER (WHERE status_code BETWEEN 500 AND 599)::double precision
                / COUNT(*)::double precision
        END AS pct_5xx,
        CASE
            WHEN COUNT(*) = 0 THEN 0.0
            ELSE 100.0 * COUNT(*) FILTER (WHERE status_code >= 400)::double precision
                / COUNT(*)::double precision
        END AS overall_error_rate_pct,
        COALESCE(SUM(bytes_sent), 0)::double precision / POWER(1024.0, 3) AS total_bandwidth_gb
    FROM server_logs
),
fw_stats AS (
    SELECT
        CASE
            WHEN COUNT(*) = 0 THEN 0.0
            ELSE 100.0 * COUNT(*) FILTER (WHERE action = 'DROP')::double precision
                / COUNT(*)::double precision
        END AS firewall_drop_rate_pct
    FROM firewall_logs
),
ip_scores AS (
    SELECT
        p.ip_address,
        LEAST(
            100.0,
            100.0 * (
                cfg.weight_brute_force * LEAST(
                    1.0,
                    COALESCE(a.auth_failures, 0)::double precision / cfg.cap_brute_force_failures
                )
                + cfg.weight_directory_scan * LEAST(
                    1.0,
                    COALESCE(s.distinct_404s, 0)::double precision / cfg.cap_directory_scan_paths
                )
                + cfg.weight_volumetric_share * LEAST(
                    1.0,
                    (100.0 * p.total_requests::double precision / GREATEST(ws.total_requests, 1))
                    / cfg.cap_volumetric_share_pct
                )
                + cfg.weight_firewall_drops * LEAST(
                    1.0,
                    COALESCE(f.dropped_ports, 0)::double precision / cfg.cap_firewall_drops
                )
            )
        ) AS threat_score,
        cfg.band_rate_limit_min
    FROM dim_ip_profiles p
    CROSS JOIN web_stats ws
    CROSS JOIN config_thresholds cfg
    LEFT JOIN (
        SELECT ip_address, COUNT(*) FILTER (WHERE status_code IN (401, 403)) AS auth_failures
        FROM server_logs
        GROUP BY ip_address
    ) a ON a.ip_address = p.ip_address
    LEFT JOIN (
        SELECT
            ip_address,
            COUNT(DISTINCT endpoint_path) FILTER (WHERE status_code = 404) AS distinct_404s
        FROM server_logs
        GROUP BY ip_address
    ) s ON s.ip_address = p.ip_address
    LEFT JOIN (
        SELECT src_ip AS ip_address, COUNT(DISTINCT dst_port) FILTER (WHERE action = 'DROP')
            AS dropped_ports
        FROM firewall_logs
        GROUP BY src_ip
    ) f ON f.ip_address = p.ip_address
),
flagged_ips AS (
    SELECT COUNT(*) FILTER (WHERE threat_score >= band_rate_limit_min)::bigint AS flagged_high_risk_ips
    FROM ip_scores
)
SELECT
    ws.total_requests,
    ws.unique_ips,
    ws.pct_4xx,
    ws.pct_5xx,
    ws.overall_error_rate_pct,
    ws.total_bandwidth_gb,
    fi.flagged_high_risk_ips,
    fs.firewall_drop_rate_pct
FROM web_stats ws
CROSS JOIN fw_stats fs
CROSS JOIN flagged_ips fi;

-- 2. Hourly Traffic Anomalies (trailing N-hour rolling Z-score excluding current hour)
CREATE OR REPLACE VIEW vw_hourly_traffic_anomalies AS
WITH bounds AS (
    SELECT
        date_trunc('hour', MIN(event_time) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS min_hour,
        date_trunc('hour', MAX(event_time) AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS max_hour
    FROM server_logs
),
hour_grid AS (
    SELECT gs AS hour_bucket
    FROM bounds b
    CROSS JOIN LATERAL generate_series(b.min_hour, b.max_hour, INTERVAL '1 hour') AS gs
    WHERE b.min_hour IS NOT NULL
),
hourly_agg AS (
    SELECT
        date_trunc('hour', event_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS hour_bucket,
        COUNT(*)::bigint AS request_count,
        COUNT(*) FILTER (WHERE status_code >= 400)::bigint AS error_count
    FROM server_logs
    GROUP BY 1
),
hourly_series AS (
    SELECT
        g.hour_bucket,
        COALESCE(a.request_count, 0)::bigint AS request_count,
        COALESCE(a.error_count, 0)::bigint AS error_count
    FROM hour_grid g
    LEFT JOIN hourly_agg a ON a.hour_bucket = g.hour_bucket
),
rolling_stats AS (
    SELECT
        cur.hour_bucket,
        cur.request_count,
        cur.error_count,
        cfg.volumetric_z_score_threshold,
        AVG(prev.request_count)::double precision AS rolling_mean,
        STDDEV_SAMP(prev.request_count)::double precision AS rolling_std
    FROM hourly_series cur
    CROSS JOIN config_thresholds cfg
    LEFT JOIN hourly_series prev
        ON prev.hour_bucket >= cur.hour_bucket - make_interval(
            hours => cfg.volumetric_rolling_window_hours
        )
        AND prev.hour_bucket < cur.hour_bucket
    GROUP BY
        cur.hour_bucket,
        cur.request_count,
        cur.error_count,
        cfg.volumetric_z_score_threshold
)
SELECT
    hour_bucket,
    request_count,
    error_count,
    COALESCE(rolling_mean, 0.0) AS rolling_mean,
    COALESCE(rolling_std, 0.0) AS rolling_std,
    CASE
        WHEN rolling_mean IS NULL OR rolling_std IS NULL OR rolling_std = 0.0 THEN 0.0
        ELSE (request_count::double precision - rolling_mean) / rolling_std
    END AS z_score,
    CASE
        WHEN rolling_mean IS NULL OR rolling_std IS NULL OR rolling_std = 0.0 THEN FALSE
        ELSE ((request_count::double precision - rolling_mean) / rolling_std)
            > volumetric_z_score_threshold
    END AS is_anomaly
FROM rolling_stats
ORDER BY hour_bucket;

-- 3. Endpoint Reliability Health (ranked by outage/5xx pct above minimum volume threshold)
CREATE OR REPLACE VIEW vw_endpoint_reliability_health AS
WITH overall AS (
    SELECT
        s.endpoint_path,
        COUNT(*)::bigint AS total_requests,
        COUNT(*) FILTER (WHERE s.status_code BETWEEN 400 AND 499)::bigint AS error_4xx_count,
        COUNT(*) FILTER (WHERE s.status_code BETWEEN 500 AND 599)::bigint AS error_5xx_count,
        100.0 * COUNT(*) FILTER (WHERE s.status_code BETWEEN 400 AND 499)::double precision
            / COUNT(*)::double precision AS pct_4xx,
        100.0 * COUNT(*) FILTER (WHERE s.status_code BETWEEN 500 AND 599)::double precision
            / COUNT(*)::double precision AS pct_5xx,
        COALESCE(SUM(s.bytes_sent), 0)::bigint AS total_bytes_served
    FROM server_logs s
    GROUP BY s.endpoint_path
),
hourly_ep AS (
    SELECT
        s.endpoint_path,
        date_trunc('hour', s.event_time AT TIME ZONE 'UTC') AS hour_utc,
        COUNT(*)::bigint AS reqs,
        COUNT(*) FILTER (WHERE s.status_code BETWEEN 500 AND 599)::bigint AS err_5xx
    FROM server_logs s
    GROUP BY 1, 2
),
rolling_2h AS (
    SELECT
        h.endpoint_path,
        (
            MIN(h.hour_utc) OVER (
                PARTITION BY h.endpoint_path
                ORDER BY h.hour_utc
                RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW
            ) AT TIME ZONE 'UTC'
        ) AS window_start_utc,
        SUM(h.reqs) OVER (
            PARTITION BY h.endpoint_path
            ORDER BY h.hour_utc
            RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW
        )::bigint AS win_requests,
        SUM(h.err_5xx) OVER (
            PARTITION BY h.endpoint_path
            ORDER BY h.hour_utc
            RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW
        )::bigint AS win_5xx_count
    FROM hourly_ep h
),
peak_2h AS (
    SELECT DISTINCT ON (r.endpoint_path)
        r.endpoint_path,
        r.window_start_utc AS peak_2h_start_utc,
        r.win_requests AS peak_2h_requests,
        r.win_5xx_count AS peak_2h_5xx_count,
        (
            100.0 * r.win_5xx_count::double precision / r.win_requests::double precision
        ) AS peak_2h_5xx_pct
    FROM rolling_2h r
    CROSS JOIN config_thresholds cfg
    WHERE cfg.id = 1
      AND r.win_requests >= cfg.endpoint_min_requests
    ORDER BY
        r.endpoint_path,
        (100.0 * r.win_5xx_count::double precision / r.win_requests::double precision) DESC,
        r.win_5xx_count DESC,
        r.window_start_utc ASC
)
SELECT
    o.endpoint_path,
    o.total_requests,
    o.error_4xx_count,
    o.error_5xx_count,
    o.pct_4xx,
    o.pct_5xx,
    o.total_bytes_served,
    CASE
        WHEN GREATEST(o.pct_5xx, COALESCE(p.peak_2h_5xx_pct, 0.0)) >= cfg.endpoint_high_5xx_pct
            THEN 'Critical'
        WHEN GREATEST(o.pct_5xx, COALESCE(p.peak_2h_5xx_pct, 0.0)) >= cfg.endpoint_warning_5xx_pct
            THEN 'Warning'
        ELSE 'Healthy'
    END AS health_status,
    p.peak_2h_start_utc,
    COALESCE(p.peak_2h_requests, 0)::bigint AS peak_2h_requests,
    COALESCE(p.peak_2h_5xx_count, 0)::bigint AS peak_2h_5xx_count,
    COALESCE(p.peak_2h_5xx_pct, 0.0)::double precision AS peak_2h_5xx_pct
FROM overall o
CROSS JOIN config_thresholds cfg
LEFT JOIN peak_2h p
    ON p.endpoint_path = o.endpoint_path
WHERE cfg.id = 1
  AND o.total_requests >= cfg.endpoint_min_requests
ORDER BY
    GREATEST(o.pct_5xx, COALESCE(p.peak_2h_5xx_pct, 0.0)) DESC,
    o.pct_5xx DESC,
    o.error_5xx_count DESC,
    o.total_requests DESC;

-- 4. Traffic Heatmap Matrix (UTC Day-of-Week x Hour, guaranteed 168 cells)
CREATE OR REPLACE VIEW vw_traffic_heatmap_matrix AS
WITH grid AS (
    SELECT
        d.dow::smallint AS day_of_week,
        CASE d.dow
            WHEN 0 THEN 'Mon'
            WHEN 1 THEN 'Tue'
            WHEN 2 THEN 'Wed'
            WHEN 3 THEN 'Thu'
            WHEN 4 THEN 'Fri'
            WHEN 5 THEN 'Sat'
            ELSE 'Sun'
        END AS day_name,
        h.hr::smallint AS hour_of_day
    FROM generate_series(0, 6) AS d(dow)
    CROSS JOIN generate_series(0, 23) AS h(hr)
),
agg AS (
    SELECT
        (EXTRACT(ISODOW FROM (event_time AT TIME ZONE 'UTC'))::smallint - 1) AS day_of_week,
        EXTRACT(HOUR FROM (event_time AT TIME ZONE 'UTC'))::smallint AS hour_of_day,
        COUNT(*)::bigint AS request_count,
        COUNT(*) FILTER (WHERE status_code >= 400)::bigint AS error_count
    FROM server_logs
    GROUP BY 1, 2
)
SELECT
    g.day_of_week,
    g.day_name,
    g.hour_of_day,
    COALESCE(a.request_count, 0)::bigint AS request_count,
    COALESCE(a.error_count, 0)::bigint AS error_count,
    CASE
        WHEN COALESCE(a.request_count, 0) = 0 THEN 0.0
        ELSE 100.0 * COALESCE(a.error_count, 0)::double precision
            / a.request_count::double precision
    END AS error_rate_pct
FROM grid g
LEFT JOIN agg a
    ON a.day_of_week = g.day_of_week
    AND a.hour_of_day = g.hour_of_day
ORDER BY g.day_of_week, g.hour_of_day;

GRANT SELECT ON
    vw_kpi_executive_summary,
    vw_hourly_traffic_anomalies,
    vw_endpoint_reliability_health,
    vw_traffic_heatmap_matrix
TO bi_reader;
