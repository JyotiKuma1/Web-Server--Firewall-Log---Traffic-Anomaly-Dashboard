-- Web Server / Firewall Log & Traffic Anomaly Analytics Platform
-- Automated SQL Invariant & Reconciliation Validation Suite (US-012 / SC-2)

WITH latest_success_batch AS (
    SELECT config_hash
    FROM ingestion_batches
    WHERE status = 'SUCCESS'
    ORDER BY finished_at DESC NULLS LAST, started_at DESC
    LIMIT 1
),
checks AS (
    SELECT
        'batch_row_conservation' AS check_name,
        COUNT(*)::bigint AS violation_count,
        'SUCCESS batches where parsed + quarantined != read or loaded + dup != parsed' AS details
    FROM ingestion_batches
    WHERE status = 'SUCCESS'
      AND (
          parsed_successfully + malformed_quarantined <> total_lines_read
          OR rows_loaded + duplicates_skipped <> parsed_successfully
      )

    UNION ALL

    SELECT
        'server_logs_batch_totals_match' AS check_name,
        ABS(
            COALESCE(
                (
                    SELECT SUM(rows_loaded)::bigint
                    FROM ingestion_batches
                    WHERE source_type = 'web' AND status = 'SUCCESS'
                ),
                0
            ) - (SELECT COUNT(*)::bigint FROM server_logs)
        ) AS violation_count,
        'Difference between summed web batch rows_loaded and server_logs count' AS details

    UNION ALL

    SELECT
        'firewall_logs_batch_totals_match' AS check_name,
        ABS(
            COALESCE(
                (
                    SELECT SUM(rows_loaded)::bigint
                    FROM ingestion_batches
                    WHERE source_type = 'firewall' AND status = 'SUCCESS'
                ),
                0
            ) - (SELECT COUNT(*)::bigint FROM firewall_logs)
        ) AS violation_count,
        'Difference between summed firewall batch rows_loaded and firewall_logs count' AS details

    UNION ALL

    SELECT
        'server_logs_required_fields_non_null' AS check_name,
        COUNT(*)::bigint AS violation_count,
        'Invalid NULL, range, or category values in server_logs' AS details
    FROM server_logs
    WHERE event_time IS NULL
       OR hour_bucket IS NULL
       OR ip_address IS NULL
       OR char_length(ip_address) = 0
       OR endpoint_path IS NULL
       OR status_code NOT BETWEEN 100 AND 599
       OR bytes_sent < 0
       OR day_of_week NOT BETWEEN 0 AND 6

    UNION ALL

    SELECT
        'firewall_logs_required_fields_non_null' AS check_name,
        COUNT(*)::bigint AS violation_count,
        'Invalid NULL or range values in firewall_logs' AS details
    FROM firewall_logs
    WHERE event_time IS NULL
       OR hour_bucket IS NULL
       OR src_ip IS NULL
       OR dst_ip IS NULL
       OR dst_port NOT BETWEEN 0 AND 65535
       OR bytes_transferred < 0

    UNION ALL

    SELECT
        'utc_hour_bucket_alignment' AS check_name,
        (
            (
                SELECT COUNT(*)::bigint
                FROM server_logs
                WHERE hour_bucket <> (
                    date_trunc('hour', event_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                )
            )
            + (
                SELECT COUNT(*)::bigint
                FROM firewall_logs
                WHERE hour_bucket <> (
                    date_trunc('hour', event_time AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'
                )
            )
        ) AS violation_count,
        'Fact rows whose hour_bucket is misaligned with UTC date_trunc' AS details

    UNION ALL

    SELECT
        'threshold_config_singleton_and_weights' AS check_name,
        (
            CASE WHEN (SELECT COUNT(*) FROM config_thresholds) <> 1 THEN 1 ELSE 0 END
            + (
                SELECT COUNT(*)::bigint
                FROM config_thresholds
                WHERE ABS(
                    (
                        weight_brute_force
                        + weight_directory_scan
                        + weight_volumetric_share
                        + weight_firewall_drops
                    ) - 1.0
                ) > 1e-6
            )
            + CASE
                WHEN EXISTS (SELECT 1 FROM latest_success_batch)
                 AND EXISTS (
                     SELECT 1
                     FROM config_thresholds cfg
                     CROSS JOIN latest_success_batch lsb
                     WHERE cfg.config_hash <> lsb.config_hash
                 )
                THEN 1
                ELSE 0
            END
        )::bigint AS violation_count,
        'config_thresholds singleton, weight sum == 1.0, or config_hash sync check' AS details

    UNION ALL

    SELECT
        'threat_scorecard_bounds' AS check_name,
        COUNT(*)::bigint AS violation_count,
        'Threat scores outside [0, 100] or invalid recommended_action values' AS details
    FROM vw_ip_threat_scorecard
    WHERE threat_score < 0.0
       OR threat_score > 100.0
       OR recommended_action NOT IN (
           'Block IP Immediately',
           'Apply Rate Limit',
           'Monitor',
           'Normal'
       )

    UNION ALL

    SELECT
        'heatmap_parity_with_server_logs' AS check_name,
        (
            CASE WHEN (SELECT COUNT(*) FROM vw_traffic_heatmap_matrix) <> 168 THEN 1 ELSE 0 END
            + ABS(
                COALESCE((SELECT SUM(request_count)::bigint FROM vw_traffic_heatmap_matrix), 0)
                - (SELECT COUNT(*)::bigint FROM server_logs)
            )
        )::bigint AS violation_count,
        'Heatmap matrix cell count != 168 or request sum != server_logs' AS details

    UNION ALL

    SELECT
        'bi_reader_least_privilege' AS check_name,
        (
            CASE
                WHEN has_table_privilege('bi_reader', 'vw_kpi_executive_summary', 'SELECT')
                 AND has_table_privilege('bi_reader', 'vw_hourly_traffic_anomalies', 'SELECT')
                 AND has_table_privilege('bi_reader', 'vw_endpoint_reliability_health', 'SELECT')
                 AND has_table_privilege('bi_reader', 'vw_traffic_heatmap_matrix', 'SELECT')
                 AND has_table_privilege('bi_reader', 'vw_brute_force_suspects', 'SELECT')
                 AND has_table_privilege('bi_reader', 'vw_directory_scanners', 'SELECT')
                 AND has_table_privilege('bi_reader', 'vw_ip_threat_scorecard', 'SELECT')
                 AND NOT has_table_privilege('bi_reader', 'server_logs', 'INSERT')
                 AND NOT has_table_privilege('bi_reader', 'server_logs', 'SELECT')
                 AND NOT has_table_privilege('bi_reader', 'firewall_logs', 'SELECT')
                THEN 0
                ELSE 1
            END
        )::bigint AS violation_count,
        'bi_reader lacks view SELECT or holds unauthorized fact-table privileges' AS details
)
SELECT check_name, violation_count, details
FROM checks
ORDER BY check_name;
