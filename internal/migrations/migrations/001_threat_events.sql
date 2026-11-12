-- Migration 001: Threat Events and Collector Runs Tables for zen-meerkat
-- Purpose: Create tables for storing threat intelligence events and collector execution history
-- Created: 2025-11-24
--
-- IMPORTANT: This migration is idempotent and safe to run multiple times
-- Uses CREATE TABLE IF NOT EXISTS and CREATE INDEX IF NOT EXISTS patterns

BEGIN;

-- threat_events table: Stores threat intelligence from NVD, CISA KEV, GitHub Security Advisories, EPSS
CREATE TABLE IF NOT EXISTS threat_events (
    id TEXT PRIMARY KEY,                -- CVE-2024-12345 or GHSA-xxx
    source TEXT NOT NULL,               -- NVD, CISA_KEV, GITHUB_ADVISORY
    type TEXT NOT NULL,                 -- CVE, KEV, ADVISORY
    severity TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
    cvss FLOAT NOT NULL DEFAULT 0.0,    -- 0.0-10.0
    epss FLOAT DEFAULT 0.0,             -- 0.0-1.0 (exploit prediction score)
    is_kev BOOLEAN DEFAULT FALSE,       -- CISA Known Exploited Vulnerability
    title TEXT NOT NULL,
    description TEXT,
    "references" TEXT[],                -- Array of URLs (quoted: reserved SQL keyword)
    published TIMESTAMPTZ,              -- Original publication date
    updated TIMESTAMPTZ,                -- Last update date
    ingested_at TIMESTAMPTZ DEFAULT NOW(), -- When we ingested it
    components TEXT[],                  -- [kubernetes, docker, etc.]
    actions TEXT[],                     -- [cache_purge, brain_update, ui_banner]
    risk_score FLOAT DEFAULT 0.0,       -- 0.0-100.0
    raw_data JSONB,                     -- Original JSON from source
    checksum TEXT UNIQUE                -- For deduplication
);

-- Indexes for performance
CREATE INDEX IF NOT EXISTS idx_threat_events_severity ON threat_events(severity);
CREATE INDEX IF NOT EXISTS idx_threat_events_published ON threat_events(published DESC);
CREATE INDEX IF NOT EXISTS idx_threat_events_is_kev ON threat_events(is_kev) WHERE is_kev = TRUE;
CREATE INDEX IF NOT EXISTS idx_threat_events_components ON threat_events USING GIN(components);
CREATE INDEX IF NOT EXISTS idx_threat_events_ingested ON threat_events(ingested_at DESC);
CREATE INDEX IF NOT EXISTS idx_threat_events_risk_score ON threat_events(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_threat_events_source ON threat_events(source, ingested_at DESC);
CREATE INDEX IF NOT EXISTS idx_threat_events_cvss ON threat_events(cvss DESC) WHERE cvss >= 7.0;

-- collector_runs table: Tracks collector execution history for monitoring and debugging
CREATE TABLE IF NOT EXISTS collector_runs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    collector_name TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('success', 'failed', 'partial')),
    events_collected INT NOT NULL DEFAULT 0,
    events_stored INT NOT NULL DEFAULT 0,
    duration_ms INT NOT NULL,
    error_message TEXT,
    started_at TIMESTAMPTZ DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_collector_runs_collector ON collector_runs(collector_name, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_collector_runs_status ON collector_runs(status, started_at DESC);

-- Comments
COMMENT ON TABLE threat_events IS 'Threat intelligence events collected by zen-meerkat from NVD, CISA KEV, GitHub, and EPSS';
COMMENT ON COLUMN threat_events.epss IS 'Exploit Prediction Scoring System - probability of exploitation (0.0-1.0)';
COMMENT ON COLUMN threat_events.is_kev IS 'CISA Known Exploited Vulnerability - actively exploited in the wild';
COMMENT ON COLUMN threat_events.risk_score IS 'Composite risk score (0.0-100.0) combining CVSS, EPSS, and KEV status';
COMMENT ON TABLE collector_runs IS 'Tracks collector execution history for monitoring and debugging';

COMMIT;

