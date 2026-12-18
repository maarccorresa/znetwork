CREATE TABLE IF NOT EXISTS scans (
    id BIGSERIAL PRIMARY KEY,
    target_cidr CIDR NOT NULL,
    port INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued'
        CHECK (status IN ('queued', 'running', 'completed', 'failed')),
    requested_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ,
    packets_per_second INTEGER NOT NULL,
    result_count INTEGER NOT NULL DEFAULT 0,
    error TEXT
);

CREATE TABLE IF NOT EXISTS scan_results (
    id BIGSERIAL PRIMARY KEY,
    scan_id BIGINT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ip INET NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    detected_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (scan_id, ip, port, protocol)
);

CREATE TABLE IF NOT EXISTS host_observations (
    id BIGSERIAL PRIMARY KEY,
    provider TEXT NOT NULL,
    ip INET NOT NULL,
    port INTEGER NOT NULL,
    transport TEXT,
    product TEXT,
    version TEXT,
    banner TEXT,
    country_code TEXT,
    organization TEXT,
    hostnames TEXT[] NOT NULL DEFAULT '{}',
    observed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    raw JSONB NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (provider, ip, port)
);

CREATE INDEX IF NOT EXISTS idx_scan_results_ip ON scan_results(ip);
CREATE INDEX IF NOT EXISTS idx_scan_results_scan_id ON scan_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_scans_requested_at ON scans(requested_at DESC);
CREATE INDEX IF NOT EXISTS idx_host_obs_ip ON host_observations(ip);
CREATE INDEX IF NOT EXISTS idx_host_obs_port ON host_observations(port);
CREATE INDEX IF NOT EXISTS idx_host_obs_country ON host_observations(country_code);
CREATE INDEX IF NOT EXISTS idx_host_obs_product ON host_observations(product);
