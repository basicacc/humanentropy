-- HumanEntropy — initial schema
-- Targets PostgreSQL 14+ with TimescaleDB extension.
-- Run with:  psql $DATABASE_URL -f 001_initial.sql
--
-- TimescaleDB hypertables give automatic time-partitioning on session_events,
-- which is the high-volume table (one row per flow, potentially millions/day).
-- Alerts and jobs are low-volume and stay as regular tables.

-- Extension (requires TimescaleDB to be installed on the server).
-- If TimescaleDB is not available, comment out these two lines and the
-- SELECT create_hypertable(...) call below — everything else is plain Postgres.
CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;

-- -------------------------------------------------------------------------
-- alerts
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    id           BIGSERIAL PRIMARY KEY,
    flow_id      TEXT             NOT NULL,
    layer        SMALLINT         NOT NULL,
    confidence   DOUBLE PRECISION,
    features     JSONB,
    metadata     JSONB,
    reason       TEXT,
    timestamp    DOUBLE PRECISION NOT NULL DEFAULT extract(epoch FROM now()),
    reviewed     SMALLINT         NOT NULL DEFAULT 0,
    review_label TEXT
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp  ON alerts (timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_flow_id    ON alerts (flow_id);
CREATE INDEX IF NOT EXISTS idx_alerts_layer      ON alerts (layer);

-- -------------------------------------------------------------------------
-- session_events  (time-series — becomes a TimescaleDB hypertable)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS session_events (
    id           BIGSERIAL,
    flow_id      TEXT             NOT NULL,
    src_ip       INET,
    dst_ip       INET,
    dst_port     INTEGER,
    proto        SMALLINT,
    bytes_sent   BIGINT           DEFAULT 0,
    packets      BIGINT           DEFAULT 0,
    start_ts     DOUBLE PRECISION,
    end_ts       DOUBLE PRECISION NOT NULL,
    asn          TEXT,
    asn_name     TEXT,
    segment      CIDR,
    extra        JSONB,
    PRIMARY KEY (id, end_ts)
);

-- TimescaleDB: partition by end_ts, 1-day chunks
SELECT create_hypertable(
    'session_events', 'end_ts',
    chunk_time_interval => 86400,   -- 1 day in seconds
    if_not_exists => TRUE
);

-- Retention policy: keep 90 days of session events
SELECT add_retention_policy(
    'session_events',
    INTERVAL '90 days',
    if_not_exists => TRUE
);

-- Compression: compress chunks older than 7 days
SELECT add_compression_policy(
    'session_events',
    compress_after => INTERVAL '7 days',
    if_not_exists => TRUE
);

CREATE INDEX IF NOT EXISTS idx_session_dst_ip ON session_events (dst_ip, end_ts DESC);
CREATE INDEX IF NOT EXISTS idx_session_src_ip ON session_events (src_ip, end_ts DESC);

-- -------------------------------------------------------------------------
-- emit_cooldowns  (pipeline — cooldown persistence)
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS emit_cooldowns (
    layer   SMALLINT         NOT NULL,
    flow_id TEXT             NOT NULL,
    last_ts DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (layer, flow_id)
);

-- -------------------------------------------------------------------------
-- jobs
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS jobs (
    id           BIGSERIAL PRIMARY KEY,
    type         TEXT             NOT NULL,
    status       TEXT             NOT NULL DEFAULT 'pending',
    created_at   DOUBLE PRECISION NOT NULL DEFAULT extract(epoch FROM now()),
    started_at   DOUBLE PRECISION,
    finished_at  DOUBLE PRECISION,
    log          TEXT,
    result       TEXT
);

CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs (status);

-- -------------------------------------------------------------------------
-- users
-- -------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id          BIGSERIAL PRIMARY KEY,
    username    TEXT             NOT NULL UNIQUE,
    password    TEXT             NOT NULL,
    role        TEXT             NOT NULL DEFAULT 'viewer',
    created_at  DOUBLE PRECISION NOT NULL DEFAULT extract(epoch FROM now())
);
