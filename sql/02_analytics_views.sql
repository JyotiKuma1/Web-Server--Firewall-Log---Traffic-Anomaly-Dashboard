-- Web Server / Firewall Log & Traffic Anomaly Analytics Platform
-- Analytical Views (FR-31..FR-38)

SET TIME ZONE 'UTC';

-- 1. Hourly Traffic Anomalies (trailing N-hour rolling Z-score excluding current hour)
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
        cfg.volumetric_rolling_window_hours,
        (SELECT COUNT(*)::bigint FROM hourly_series) AS total_hours,
        COUNT(prev.request_count)::bigint AS prev_hours_count,
        AVG(prev.request_count)::double precision AS rolling_mean,
        STDDEV_SAMP(prev.request_count)::double precision AS rolling_std
    FROM hourly_series cur
    CROSS JOIN config_thresholds cfg
    LEFT JOIN hourly_series prev
        ON prev.hour_bucket >= cur.hour_bucket - make_interval(
            hours => cfg.volumetric_rolling_window_hours
        )
        AND prev.hour_bucket < cur.hour_bucket
    WHERE cfg.id = 1
    GROUP BY
        cur.hour_bucket,
        cur.request_count,
        cur.error_count,
        cfg.volumetric_z_score_threshold,
        cfg.volumetric_rolling_window_hours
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
        WHEN total_hours >= volumetric_rolling_window_hours
             AND prev_hours_count < volumetric_rolling_window_hours THEN FALSE
        ELSE ((request_count::double precision - rolling_mean) / rolling_std)
            > volumetric_z_score_threshold
    END AS is_anomaly
FROM rolling_stats
ORDER BY hour_bucket;

-- 2. Endpoint Reliability Health (ranked by outage/5xx pct above minimum volume threshold)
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

-- 3. Traffic Heatmap Matrix (UTC Day-of-Week x Hour, guaranteed 168 cells)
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

-- 4. Brute-Force Suspects (RANGE 5-min window + dynamic threshold support)
CREATE OR REPLACE VIEW vw_brute_force_suspects AS
WITH auth_events AS (
    SELECT
        s.ip_address,
        s.event_time,
        s.endpoint_path,
        s.client_type
    FROM server_logs s
    WHERE s.status_code IN (401, 403)
),
windowed AS (
    SELECT
        a.ip_address,
        a.event_time,
        a.endpoint_path,
        a.client_type,
        COUNT(*) OVER (
            PARTITION BY a.ip_address
            ORDER BY a.event_time
            RANGE BETWEEN INTERVAL '5 minutes' PRECEDING AND CURRENT ROW
        )::bigint AS burst_5m_count,
        cfg.brute_force_window_minutes,
        cfg.brute_force_min_failures
    FROM auth_events a
    CROSS JOIN config_thresholds cfg
    WHERE cfg.id = 1
),
effective_bursts AS (
    SELECT
        w.ip_address,
        w.event_time,
        w.endpoint_path,
        w.client_type,
        w.brute_force_min_failures,
        CASE
            WHEN w.brute_force_window_minutes = 5 THEN w.burst_5m_count
            ELSE (
                SELECT COUNT(*)::bigint
                FROM auth_events a2
                WHERE a2.ip_address = w.ip_address
                  AND a2.event_time >= w.event_time - make_interval(
                      mins => w.brute_force_window_minutes
                  )
                  AND a2.event_time <= w.event_time
            )
        END AS burst_count
    FROM windowed w
),
aggregated AS (
    SELECT
        e.ip_address,
        MIN(e.event_time) AS first_seen,
        MAX(e.event_time) AS last_seen,
        MAX(e.burst_count)::bigint AS peak_burst_count,
        ARRAY_AGG(DISTINCT e.endpoint_path ORDER BY e.endpoint_path) AS target_endpoints,
        COUNT(*)::bigint AS total_failures,
        MODE() WITHIN GROUP (ORDER BY e.client_type) AS dominant_client_type,
        MAX(e.brute_force_min_failures) AS min_failures_threshold
    FROM effective_bursts e
    GROUP BY e.ip_address
)
SELECT
    ip_address,
    first_seen,
    last_seen,
    peak_burst_count,
    target_endpoints,
    total_failures,
    dominant_client_type
FROM aggregated
WHERE peak_burst_count >= min_failures_threshold
ORDER BY peak_burst_count DESC, total_failures DESC, ip_address ASC;

-- 5. Directory & Vulnerability Scanners (distinguishing Known Bot crawlers)
CREATE OR REPLACE VIEW vw_directory_scanners AS
WITH not_found_events AS (
    SELECT
        s.ip_address,
        date_bin(
            make_interval(mins => cfg.directory_scan_window_minutes),
            s.event_time,
            TIMESTAMPTZ '2026-01-01 00:00:00+00'
        ) AS window_start_utc,
        s.event_time,
        s.endpoint_path,
        s.user_agent,
        s.client_type,
        (
            COALESCE(de.sensitivity_class, 'public') IN ('sensitive_probe_target', 'admin', 'auth')
            OR s.endpoint_path ~* (
                '(\\.env|\\.git|wp-admin|wp-login|phpmyadmin|\\.bak|\\.sql|'
                'passwd|actuator|server-status|phpinfo|\\.htaccess|\\.aws|\\.ssh|'
                'xmlrpc|cgi-bin|swagger|eval-stdin|secrets|oldsitedb)'
            )
        ) AS is_sensitive_path,
        cfg.directory_scan_min_distinct_404
    FROM server_logs s
    CROSS JOIN config_thresholds cfg
    LEFT JOIN dim_endpoints de ON de.endpoint_path = s.endpoint_path
    WHERE cfg.id = 1
      AND s.status_code = 404
),
per_window AS (
    SELECT
        n.ip_address,
        n.window_start_utc,
        MIN(n.event_time) AS first_seen,
        MAX(n.event_time) AS last_seen,
        COUNT(DISTINCT n.endpoint_path)::bigint AS distinct_404_paths,
        COUNT(*)::bigint AS total_404_requests,
        (
            COUNT(*)::double precision
            / GREATEST(
                EXTRACT(EPOCH FROM (MAX(n.event_time) - MIN(n.event_time))) / 60.0,
                1.0
            )
        ) AS scan_rate_per_min,
        MODE() WITHIN GROUP (ORDER BY n.user_agent) AS ua_fingerprint,
        MODE() WITHIN GROUP (ORDER BY n.client_type) AS client_type,
        COUNT(*) FILTER (WHERE n.is_sensitive_path)::bigint AS sensitive_path_hits,
        MAX(n.directory_scan_min_distinct_404) AS min_distinct_404_threshold
    FROM not_found_events n
    GROUP BY n.ip_address, n.window_start_utc
)
SELECT
    ip_address,
    window_start_utc,
    first_seen,
    last_seen,
    distinct_404_paths,
    total_404_requests,
    scan_rate_per_min,
    ua_fingerprint,
    client_type,
    (client_type = 'Known Bot') AS is_known_bot,
    sensitive_path_hits,
    CASE
        WHEN client_type = 'Known Bot' THEN 'Known Bot'
        ELSE 'Malicious Scanner'
    END AS scanner_classification
FROM per_window
WHERE distinct_404_paths >= min_distinct_404_threshold
ORDER BY is_known_bot ASC, distinct_404_paths DESC, sensitive_path_hits DESC, ip_address ASC;

-- 6. Composite IP Threat Scorecard (0-100 weighted + detector-escalated action bands)
CREATE OR REPLACE VIEW vw_ip_threat_scorecard AS
WITH site_totals AS (
    SELECT COUNT(*)::bigint AS total_site_requests
    FROM server_logs
),
web_per_ip AS (
    SELECT
        s.ip_address,
        MIN(s.event_time) AS first_seen,
        MAX(s.event_time) AS last_seen,
        COUNT(*)::bigint AS total_requests,
        COALESCE(SUM(s.bytes_sent), 0)::bigint AS total_bytes,
        COUNT(*) FILTER (WHERE s.status_code IN (401, 403))::bigint AS total_auth_failures
    FROM server_logs s
    GROUP BY s.ip_address
),
dominant_client AS (
    SELECT DISTINCT ON (ip_address)
        ip_address,
        client_type AS dominant_client_type
    FROM (
        SELECT ip_address, client_type, COUNT(*) AS cnt
        FROM server_logs
        GROUP BY ip_address, client_type
    ) c
    ORDER BY ip_address, cnt DESC, client_type ASC
),
not_found_per_ip_win AS (
    SELECT
        s.ip_address,
        date_bin(
            make_interval(mins => cfg.directory_scan_window_minutes),
            s.event_time,
            TIMESTAMPTZ '2026-01-01 00:00:00+00'
        ) AS window_start_utc,
        COUNT(DISTINCT s.endpoint_path)::bigint AS distinct_404_paths,
        COUNT(*) FILTER (
            WHERE COALESCE(de.sensitivity_class, 'public') IN ('sensitive_probe_target', 'admin', 'auth')
               OR s.endpoint_path ~* (
                   '(\\.env|\\.git|wp-admin|wp-login|phpmyadmin|\\.bak|\\.sql|'
                   'passwd|actuator|server-status|phpinfo|\\.htaccess|\\.aws|\\.ssh|'
                   'xmlrpc|cgi-bin|swagger|eval-stdin|secrets|oldsitedb)'
               )
        )::bigint AS sensitive_hits
    FROM server_logs s
    CROSS JOIN config_thresholds cfg
    LEFT JOIN dim_endpoints de ON de.endpoint_path = s.endpoint_path
    WHERE cfg.id = 1
      AND s.status_code = 404
    GROUP BY s.ip_address, 2
),
max_scan_per_ip AS (
    SELECT
        ip_address,
        MAX(distinct_404_paths)::bigint AS max_window_404_paths,
        SUM(sensitive_hits)::bigint AS sensitive_path_hits
    FROM not_found_per_ip_win
    GROUP BY ip_address
),
fw_drops_raw AS (
    SELECT
        f.src_ip AS ip_address,
        f.event_time,
        f.dst_port
    FROM firewall_logs f
    WHERE f.action = 'DROP'
),
fw_per_ip AS (
    SELECT
        f.ip_address,
        MIN(f.event_time) AS fw_first_seen,
        MAX(f.event_time) AS fw_last_seen,
        COUNT(*)::bigint AS firewall_drop_count,
        COUNT(DISTINCT f.dst_port)::bigint AS distinct_dropped_ports,
        MAX(
            (
                SELECT COUNT(DISTINCT f2.dst_port)::bigint
                FROM fw_drops_raw f2
                WHERE f2.ip_address = f.ip_address
                  AND f2.event_time >= f.event_time - make_interval(
                      mins => cfg.port_scan_window_minutes
                  )
                  AND f2.event_time <= f.event_time
            )
        )::bigint AS max_window_dropped_ports
    FROM fw_drops_raw f
    CROSS JOIN config_thresholds cfg
    WHERE cfg.id = 1
    GROUP BY f.ip_address
),
all_ips AS (
    SELECT ip_address FROM web_per_ip
    UNION
    SELECT ip_address FROM fw_per_ip
),
features AS (
    SELECT
        a.ip_address,
        LEAST(
            COALESCE(w.first_seen, fw.fw_first_seen),
            COALESCE(fw.fw_first_seen, w.first_seen)
        ) AS first_seen,
        GREATEST(
            COALESCE(w.last_seen, fw.fw_last_seen),
            COALESCE(fw.fw_last_seen, w.last_seen)
        ) AS last_seen,
        COALESCE(w.total_requests, 0)::bigint AS total_requests,
        COALESCE(w.total_bytes, 0)::bigint AS total_bytes,
        COALESCE(dc.dominant_client_type, 'Script/CLI') AS dominant_client_type,
        (COALESCE(dc.dominant_client_type, 'Script/CLI') = 'Known Bot') AS is_known_bot,
        COALESCE(bf.peak_burst_count, 0)::bigint AS brute_force_peak_burst,
        COALESCE(w.total_auth_failures, 0)::bigint AS total_auth_failures,
        COALESCE(ms.max_window_404_paths, 0)::bigint AS max_window_404_paths,
        COALESCE(ms.sensitive_path_hits, 0)::bigint AS sensitive_path_hits,
        (
            100.0 * COALESCE(w.total_requests, 0)::double precision
            / GREATEST(st.total_site_requests, 1)::double precision
        ) AS volume_share_pct,
        COALESCE(fw.firewall_drop_count, 0)::bigint AS firewall_drop_count,
        COALESCE(fw.distinct_dropped_ports, 0)::bigint AS distinct_dropped_ports,
        COALESCE(fw.max_window_dropped_ports, 0)::bigint AS max_window_dropped_ports
    FROM all_ips a
    CROSS JOIN site_totals st
    LEFT JOIN web_per_ip w ON w.ip_address = a.ip_address
    LEFT JOIN dominant_client dc ON dc.ip_address = a.ip_address
    LEFT JOIN vw_brute_force_suspects bf ON bf.ip_address = a.ip_address
    LEFT JOIN max_scan_per_ip ms ON ms.ip_address = a.ip_address
    LEFT JOIN fw_per_ip fw ON fw.ip_address = a.ip_address
),
scored AS (
    SELECT
        f.*,
        LEAST(
            1.0,
            GREATEST(f.brute_force_peak_burst, f.total_auth_failures)::double precision
            / cfg.cap_brute_force_failures::double precision
        ) AS norm_bf,
        CASE
            WHEN f.is_known_bot THEN 0.0
            ELSE LEAST(
                1.0,
                f.max_window_404_paths::double precision
                / cfg.cap_directory_scan_paths::double precision
            )
        END AS norm_ds,
        LEAST(1.0, f.volume_share_pct / cfg.cap_volumetric_share_pct) AS norm_vol,
        LEAST(
            1.0,
            f.firewall_drop_count::double precision / cfg.cap_firewall_drops::double precision
        ) AS norm_fw,
        (
            NOT f.is_known_bot
            AND f.brute_force_peak_burst >= cfg.brute_force_min_failures
            AND cfg.weight_brute_force > 0.0
        ) AS is_bf_confirmed,
        (
            NOT f.is_known_bot
            AND f.max_window_404_paths >= cfg.directory_scan_min_distinct_404
            AND cfg.weight_directory_scan > 0.0
        ) AS is_ds_confirmed,
        (
            NOT f.is_known_bot
            AND f.max_window_dropped_ports >= cfg.port_scan_min_distinct_ports
            AND cfg.weight_firewall_drops > 0.0
        ) AS is_ps_confirmed,
        cfg.weight_brute_force,
        cfg.weight_directory_scan,
        cfg.weight_volumetric_share,
        cfg.weight_firewall_drops,
        cfg.band_block_min,
        cfg.band_rate_limit_min,
        cfg.band_monitor_min
    FROM features f
    CROSS JOIN config_thresholds cfg
    WHERE cfg.id = 1
),
final_calc AS (
    SELECT
        s.*,
        (
            100.0 * (
                s.weight_brute_force * s.norm_bf
                + s.weight_directory_scan * s.norm_ds
                + s.weight_volumetric_share * s.norm_vol
                + s.weight_firewall_drops * s.norm_fw
            )
        ) AS weighted_base_score,
        CASE
            WHEN s.is_bf_confirmed THEN
                s.band_rate_limit_min
                + (s.band_block_min - s.band_rate_limit_min) * 0.75 * s.norm_bf
            ELSE 0.0
        END AS bf_floor,
        CASE
            WHEN s.is_ds_confirmed THEN
                s.band_rate_limit_min
                + (100.0 - s.band_rate_limit_min) * (
                    0.40 * s.norm_ds
                    + CASE
                        WHEN s.sensitive_path_hits > 0
                             AND s.dominant_client_type = 'Suspicious Scanner'
                            THEN 0.35
                        ELSE 0.0
                    END
                )
            ELSE 0.0
        END AS ds_floor,
        CASE
            WHEN s.is_ps_confirmed THEN
                s.band_rate_limit_min
                + (s.band_block_min - s.band_rate_limit_min) * 0.80 * s.norm_fw
            ELSE 0.0
        END AS ps_floor,
        (
            s.is_bf_confirmed::int
            + s.is_ds_confirmed::int
            + s.is_ps_confirmed::int
        ) AS confirmed_vector_count
    FROM scored s
),
banded AS (
    SELECT
        fc.*,
        LEAST(
            100.0,
            GREATEST(
                0.0,
                GREATEST(
                    fc.weighted_base_score,
                    fc.bf_floor,
                    fc.ds_floor,
                    fc.ps_floor,
                    CASE
                        WHEN fc.confirmed_vector_count >= 2 THEN
                            GREATEST(
                                fc.band_block_min,
                                LEAST(
                                    100.0,
                                    GREATEST(fc.bf_floor, fc.ds_floor, fc.ps_floor) + 15.0
                                )
                            )
                        ELSE 0.0
                    END
                )
            )
        ) AS threat_score
    FROM final_calc fc
)
SELECT
    ip_address,
    first_seen,
    last_seen,
    total_requests,
    total_bytes,
    dominant_client_type,
    brute_force_peak_burst,
    total_auth_failures,
    max_window_404_paths,
    sensitive_path_hits,
    volume_share_pct,
    firewall_drop_count,
    distinct_dropped_ports,
    threat_score,
    CASE
        WHEN threat_score >= band_block_min THEN 'Block IP Immediately'
        WHEN threat_score >= band_rate_limit_min THEN 'Apply Rate Limit'
        WHEN threat_score >= band_monitor_min THEN 'Monitor'
        ELSE 'Normal'
    END AS recommended_action,
    COALESCE(
        NULLIF(
            CONCAT_WS(
                ', ',
                CASE WHEN is_bf_confirmed THEN 'Brute Force' END,
                CASE WHEN is_ds_confirmed THEN 'Directory Scan' END,
                CASE WHEN is_ps_confirmed THEN 'Firewall Port Scan' END
            ),
            ''
        ),
        CASE WHEN is_known_bot THEN 'Known Crawler' ELSE 'Baseline Traffic' END
    ) AS risk_drivers
FROM banded
ORDER BY threat_score DESC, total_requests DESC, ip_address ASC;

-- 7. Executive KPI Summary (1 row, backed by vw_ip_threat_scorecard)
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
flagged_ips AS (
    SELECT COUNT(*)::bigint AS flagged_high_risk_ips
    FROM vw_ip_threat_scorecard v
    CROSS JOIN config_thresholds cfg
    WHERE cfg.id = 1
      AND v.threat_score >= cfg.band_rate_limit_min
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

-- 8. Hourly Status Category & Client-Type Summary (dashboard cross-filtering)
CREATE OR REPLACE VIEW vw_status_category_summary AS
SELECT
    date_trunc('hour', event_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS hour_bucket,
    client_type,
    status_category,
    COUNT(*)::bigint AS request_count,
    COUNT(*) FILTER (WHERE status_code >= 400)::bigint AS error_count,
    COALESCE(SUM(bytes_sent), 0)::bigint AS total_bytes_sent
FROM server_logs
GROUP BY 1, 2, 3
ORDER BY hour_bucket, client_type, status_category;

-- 9. Hourly Endpoint Reliability Trend (dashboard endpoint drill-down)
CREATE OR REPLACE VIEW vw_endpoint_hourly_health AS
SELECT
    endpoint_path,
    date_trunc('hour', event_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS hour_bucket,
    COUNT(*)::bigint AS total_requests,
    COUNT(*) FILTER (WHERE status_code BETWEEN 500 AND 599)::bigint AS error_5xx_count,
    CASE
        WHEN COUNT(*) = 0 THEN 0.0
        ELSE 100.0 * COUNT(*) FILTER (WHERE status_code BETWEEN 500 AND 599)::double precision
            / COUNT(*)::double precision
    END AS pct_5xx,
    COALESCE(SUM(bytes_sent), 0)::bigint AS total_bytes_served
FROM server_logs
GROUP BY 1, 2
ORDER BY hour_bucket, endpoint_path;

-- 10. Per-IP Activity Timeline (query with WHERE ip_address = :ip for index pushdown)
CREATE OR REPLACE VIEW vw_ip_activity_timeline AS
SELECT
    ip_address,
    date_trunc('hour', event_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC' AS hour_bucket,
    endpoint_path,
    client_type,
    user_agent,
    status_code,
    COUNT(*)::bigint AS request_count,
    COUNT(*) FILTER (WHERE status_code >= 400)::bigint AS error_count,
    COALESCE(SUM(bytes_sent), 0)::bigint AS total_bytes_sent
FROM server_logs
GROUP BY 1, 2, 3, 4, 5, 6;

-- 11. Firewall Denied / Dropped Events (query with WHERE src_ip = :ip for index pushdown)
CREATE OR REPLACE VIEW vw_firewall_drop_events AS
SELECT
    hour_bucket,
    event_time,
    src_ip,
    dst_ip,
    dst_port,
    protocol,
    action,
    rule_id,
    bytes_transferred
FROM firewall_logs
WHERE action IN ('DROP', 'DENY');

GRANT SELECT ON
    vw_hourly_traffic_anomalies,
    vw_endpoint_reliability_health,
    vw_traffic_heatmap_matrix,
    vw_brute_force_suspects,
    vw_directory_scanners,
    vw_ip_threat_scorecard,
    vw_kpi_executive_summary,
    vw_status_category_summary,
    vw_endpoint_hourly_health,
    vw_ip_activity_timeline,
    vw_firewall_drop_events
TO bi_reader;
