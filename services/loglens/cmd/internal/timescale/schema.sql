-- Create hypertable for log latency
CREATE TABLE IF NOT EXISTS log_latency (
    timestamp TIMESTAMPTZ NOT NULL,
    tenant_id VARCHAR(50) NOT NULL,
    source VARCHAR(100) NOT NULL,
    latency_ms DOUBLE PRECISION NOT NULL
);

SELECT create_hypertable('log_latency', 'timestamp', if_not_exists => TRUE);

CREATE INDEX IF NOT EXISTS idx_tenant_source_time ON log_latency (tenant_id, source, timestamp DESC);

-- Materialized view for continuous alerts
CREATE MATERIALIZED VIEW IF NOT EXISTS alert_thresholds
WITH (timescaledb.continuous) AS
SELECT
    source,
    percentile_cont(0.99) WITHIN GROUP (ORDER BY latency_ms) AS p99_current,
    5000.0 AS threshold  -- 5 seconds threshold
FROM log_latency
WHERE timestamp > NOW() - INTERVAL '1 hour'
GROUP BY source;

-- Add a policy to refresh the view every 5 minutes
SELECT add_continuous_aggregate_policy('alert_thresholds',
    start_offset => INTERVAL '1 hour',
    end_offset => INTERVAL '5 minutes',
    schedule_interval => INTERVAL '5 minutes');