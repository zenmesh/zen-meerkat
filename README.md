> ⚠ **STALE-CODE / SUPERSEDED BY THE CURRENTNESS PROJECTION** (docsai staleness CI, 2026-10-08): this document's last update (2026-10-01) predates the repository's latest code change (2026-10-06) by ~4 days. The CURRENT status projection lives at zen-mgmt `generated/docs-portal/CURRENTNESS.md`; verify against the source — tracked on the docs drift register.

# zen-meerkat

Threat intelligence event bus collecting CVEs, advisories, and security bulletins from multiple sources.

**Status**: ✅ Production-ready with comprehensive improvements

**P0 Classification**: Non-P0 service (threat intelligence enrichment). Service failures do not block core UI v2 functionality. Used for CVE enrichment and threat intelligence, but UI v2 can operate without it (with degraded threat intelligence features).

## Overview

**Purpose:** Aggregate threat intelligence from NVD, CISA KEV, GitHub Security Advisories, and EPSS

**Tech Stack:** Go 1.24, CockroachDB, Redis

**Port:** 8080 (API), 9090 (Metrics)

**Docker:** `k3d-zen-registry:5000/kubezen/zen-meerkat:latest` (sandbox/dev registry)

## Features

### Data Sources

1. **NVD (National Vulnerability Database)**
   - CVEs with CVSS scores (v3.1)
   - CWE classifications
   - Vendor advisories
   - Rate limiting support (with API key: 2000 req/10min, without: 10 req/30sec)

2. **CISA KEV (Known Exploited Vulnerabilities)**
   - Actively exploited CVEs
   - Required action dates
   - Government advisories
   - Automatically marked as critical severity

3. **GitHub Security Advisories**
   - Package vulnerabilities (npm, Go, Python, etc.)
   - Ecosystem-specific advisories
   - Severity scores
   - Rate limiting support (with token: 5000 req/hour)

4. **EPSS (Exploit Prediction Scoring System)**
   - Exploit probability scores (0.0-1.0)
   - Predictive scoring for CVEs
   - Updated daily from FIRST.org
   - Enhances risk prioritization beyond CVSS
   - Supports JSON and CSV formats

### Core Capabilities

- **Multi-Source Collection**: Collects from NVD, CISA KEV, and GitHub simultaneously
- **EPSS Enrichment**: Automatically enriches CVEs with exploit probability scores
- **Normalization**: Deduplicates and normalizes events from different sources
- **Risk Scoring**: Composite risk score combining CVSS, EPSS, and KEV status
- **Policy Engine**: Determines actions based on severity and risk (cache purge, brain update, UI banner)
- **Cache Invalidation**: Automatically invalidates zen-brain cache when critical threats detected
- **Database Storage**: Stores all threat events in CockroachDB for historical analysis
- **Collector Status Tracking**: Tracks collector execution history and performance

## Quick Start

### Local Development

```bash
# 1. Set database
export CRDB_DSN=postgresql://root@localhost:26257/kube_zen?sslmode=disable
export REDIS_URL=localhost:6379

# 2. Optional: API keys for rate limits
export NVD_API_KEY=...
export GITHUB_TOKEN=...

# 3. Run
cd zen-saas/zen-meerkat
go run cmd/main.go
```

### Docker

```bash
# Build
./scripts/meerkat-build.sh

# Push
./scripts/meerkat-push.sh

# Run locally (using sandbox registry)
docker run --rm \
  -e CRDB_DSN=postgresql://root@host.docker.internal:26257/kube_zen?sslmode=disable \
  -e REDIS_URL=host.docker.internal:6379 \
  -e NVD_API_KEY=... \
  -e GITHUB_TOKEN=... \
  k3d-zen-registry:5000/kubezen/zen-meerkat:edge
```

## Configuration

### Required

| Variable | Description |
|----------|-------------|
| `CRDB_DSN` | CockroachDB connection string |
| `REDIS_URL` | Redis connection URL (default: redis-saas:6379) |

### Optional

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `8080` | HTTP API port |
| `METRICS_PORT` | `9090` | Prometheus metrics port |
| `NVD_API_KEY` | - | NVD API key (higher rate limits: 2000 req/10min) |
| `GITHUB_TOKEN` | - | GitHub API token (higher rate limits: 5000 req/hour) |
| `POLL_INTERVAL_HOURS` | `1` | Collection interval in hours |
| `TLS_ENABLED` | `false` | Enable HTTPS |

## API Endpoints

### Threat Events

- `GET /api/v1/threat-events` - List recent threat events
  - Query params: `limit` (default: 100, max: 1000), `severity` (critical/high/medium/low)
  - Returns: Array of threat event summaries

- `GET /api/v1/threat-events/search` - Search threat events with filters
  - Query params:
    - `cve` - Search by CVE ID (e.g., CVE-2024-1234)
    - `severity` - Filter by severity
    - `source` - Filter by source (NVD, CISA_KEV, GITHUB_ADVISORY)
    - `is_kev` - Filter KEVs only (true/false)
    - `limit` - Results per page (default: 100, max: 1000)
    - `offset` - Pagination offset (default: 0)
  - Returns: Paginated results with metadata

- `GET /api/v1/threat-events/{id}` - Get specific threat event by ID
  - Returns: Full threat event details including description, references, raw data

### CVE Enrichment (Real-Time)

- `POST /api/v1/enrich/cves` - Enrich CVEs with EPSS and KEV data
  - **Purpose**: Real-time enrichment of scanner-detected CVEs before AI analysis
  - **Request Body**:
    ```json
    {
      "cves": ["CVE-2024-12345", "CVE-2024-67890"]
    }
    ```
  - **Response**:
    ```json
    {
      "enriched": [
        {
          "cve": "CVE-2024-12345",
          "epss": 0.75,
          "is_kev": true,
          "cvss": 8.5,
          "severity": "critical",
          "risk_score": 100.0,
          "title": "Remote Code Execution in Kubernetes",
          "description": "...",
          "references": ["https://..."],
          "kev_record": {
            "cve": "CVE-2024-12345",
            "date_added": "2024-11-15",
            "required_action": "Apply updates"
          }
        }
      ],
      "not_found": ["CVE-2024-67890"],
      "count": 1
    }
    ```
  - **Features**:
    - EPSS scores (exploit probability 0.0-1.0)
    - KEV status (Known Exploited Vulnerabilities)
    - Composite risk score (CVSS + EPSS + KEV)
    - CVE metadata (CVSS, severity, title, description, references)
    - Fast caching (EPSS: 24h, KEV: 1h, Metadata: 6h)
  - **Performance**: <10ms (p95) with cache hits, <50ms with database lookup
  - **Rate Limits**: Max 1000 CVEs per request
  - **Used By**: zen-back for enriching scanner-detected vulnerabilities before AI analysis

### Collectors

- `GET /api/v1/collectors/status` - Get collector status and recent runs
  - Returns: Collector execution history, event counts by severity, performance metrics

- `POST /api/v1/collectors/run` - Trigger manual collection run
  - Returns: Status confirmation

### Health

- `GET /health` - Health check with database connectivity
  - Returns: Health status, collector list, last poll time, event count
  - Status codes: 200 (healthy), 503 (degraded/unhealthy)

- `GET /metrics` - Prometheus metrics

## Data Processing Pipeline

```
External Sources (NVD/CISA/GitHub)
    ↓
Collectors (with retry logic)
    ↓
Normalizer (deduplication, EPSS enrichment)
    ↓
Policy Engine (risk scoring, action determination)
    ↓
Database Storage (threat_events table)
    ↓
Cache Invalidation (Redis cache purge for zen-brain)
```

## Database Schema

### threat_events Table

```sql
CREATE TABLE threat_events (
    id TEXT PRIMARY KEY,                -- CVE-2024-12345 or GHSA-xxx
    source TEXT NOT NULL,               -- NVD, CISA_KEV, GITHUB_ADVISORY
    type TEXT NOT NULL,                 -- CVE, KEV, ADVISORY
    severity TEXT NOT NULL,             -- critical, high, medium, low
    cvss FLOAT NOT NULL DEFAULT 0.0,    -- 0.0-10.0
    epss FLOAT DEFAULT 0.0,             -- 0.0-1.0 (exploit prediction)
    is_kev BOOLEAN DEFAULT FALSE,       -- CISA Known Exploited Vulnerability
    title TEXT NOT NULL,
    description TEXT,
    references TEXT[],                  -- Array of URLs
    published TIMESTAMPTZ,
    updated TIMESTAMPTZ,
    ingested_at TIMESTAMPTZ DEFAULT NOW(),
    components TEXT[],                  -- [kubernetes, docker, etc.]
    actions TEXT[],                     -- [cache_purge, brain_update, ui_banner]
    risk_score FLOAT DEFAULT 0.0,       -- 0.0-100.0 (composite score)
    raw_data JSONB,
    checksum TEXT UNIQUE                -- For deduplication
);
```

### collector_runs Table

```sql
CREATE TABLE collector_runs (
    id UUID PRIMARY KEY,
    collector_name TEXT NOT NULL,
    status TEXT NOT NULL,               -- success, failed, partial
    events_collected INT NOT NULL,
    events_stored INT NOT NULL,
    duration_ms INT NOT NULL,
    error_message TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ
);
```

## Risk Scoring

The policy engine calculates a composite risk score (0.0-100.0) combining:

1. **CVSS Base Score** (0-100): `CVSS * 10`
2. **KEV Multiplier**: If KEV, score = 100.0 (maximum risk)
3. **EPSS Multiplier**: 
   - High EPSS (>0.5): +30 points
   - Medium EPSS (>0.1): +15 points
   - Low EPSS (>0.0): +5 points

**Example:**
- CVE with CVSS 7.5, EPSS 0.6, not KEV
- Score = (7.5 * 10) + (0.6 * 30) = 75 + 18 = 93.0

## Policy Actions

Based on risk score and severity, the policy engine determines actions:

- **cache_purge**: Invalidate zen-brain's CVE context cache
- **brain_update**: Trigger AI knowledge update
- **ui_banner**: Show banner in UI for critical threats

**Action Rules:**
- KEV or CVSS >= 9.0: All actions
- CVSS >= 7.0: brain_update, ui_banner
- CVSS >= 4.0: brain_update

## Monitoring

### Prometheus Metrics

**Collector Metrics:**
- `meerkat_collector_runs_total` - Collector runs by status
- `meerkat_collector_duration_seconds` - Collection duration histogram
- `meerkat_collector_events_collected_total` - Events collected by collector
- `meerkat_collector_errors_total` - Collector errors by type

**Threat Event Metrics:**
- `meerkat_threat_events_stored_total` - Events stored by source and severity
- `meerkat_threat_events_by_severity` - Current count by severity (gauge)
- `meerkat_threat_events_kev_total` - Current KEV count (gauge)

**EPSS Metrics:**
- `meerkat_epss_enriched_total` - CVEs enriched with EPSS scores
- `meerkat_epss_cache_size` - EPSS cache size (gauge)
- `meerkat_epss_fetch_duration_seconds` - EPSS fetch duration

**Cache Metrics:**
- `meerkat_cache_invalidations_total` - Cache invalidations by mode and reason
- `meerkat_cache_keys_invalidated_total` - Keys invalidated by namespace

**API Metrics:**
- `meerkat_api_requests_total` - API requests by method, endpoint, status
- `meerkat_api_request_duration_seconds` - API request duration histogram

**Database Metrics:**
- `meerkat_database_queries_total` - Database queries by operation and status
- `meerkat_database_query_duration_seconds` - Query duration histogram

**Health Metrics:**
- `meerkat_health_check_status` - Health check status by component (1=healthy, 0=unhealthy)

### Alerts

```promql
# Collector failing
rate(meerkat_collector_errors_total[5m]) > 0.1

# No new threats in 24h (stale data)
time() - meerkat_last_collection_timestamp > 86400

# High error rate
rate(meerkat_collector_errors_total[5m]) / rate(meerkat_collector_runs_total[5m]) > 0.1

# Database connectivity issues
meerkat_health_check_status{component="database"} == 0
```

## Error Handling & Retry Logic

### Collector Retry Logic

All collectors implement retry logic with exponential backoff:

- **Max Retries**: 3 attempts
- **Initial Delay**: 1 second
- **Backoff**: Exponential (2x multiplier)
- **Max Delay**: 30 seconds
- **Jitter**: ±20% to prevent thundering herd

**Retryable Errors:**
- Network timeouts
- Connection refused/reset
- HTTP 429 (Rate Limited)
- HTTP 5xx (Server Errors)

**Non-Retryable Errors:**
- HTTP 4xx (Client Errors, except 429)
- Invalid API responses

### Graceful Degradation

- If one collector fails, others continue
- Partial success is tracked in `collector_runs` table
- EPSS enrichment failures don't block collection
- Cache invalidation failures are logged but don't fail collection

## Production Deployment

### Kubernetes Deployment

```yaml
env:
- name: CRDB_DSN
  valueFrom:
    secretKeyRef:
      name: zen-shared
      key: DATABASE_URL
- name: REDIS_URL
  value: redis-saas:6379
- name: NVD_API_KEY
  valueFrom:
    secretKeyRef:
      name: threat-intel-secrets
      key: nvd-api-key
- name: GITHUB_TOKEN
  valueFrom:
    secretKeyRef:
      name: threat-intel-secrets
      key: github-token
- name: POLL_INTERVAL_HOURS
  value: "1"
```

### Build & Deploy

```bash
# Build Docker image
./scripts/meerkat-build.sh

# Push to sandbox registry (k3d-zen-registry:5000)
./scripts/meerkat-push.sh

# Redeploy to Kubernetes
./scripts/meerkat-redeploy.sh
```

## Troubleshooting

### Collector not running

```bash
# Check interval
echo $POLL_INTERVAL_HOURS

# Trigger manually
curl -X POST http://localhost:8080/api/v1/collectors/run

# Check collector status
curl http://localhost:8080/api/v1/collectors/status

# Check logs
kubectl logs -n zen-saas -l app=zen-meerkat
```

### NVD rate limited

```bash
# With API key: 2000 requests/10min
# Without: 10 requests/30sec

# Set API key
export NVD_API_KEY=...

# Check collector status for rate limit errors
curl http://localhost:8080/api/v1/collectors/status | jq '.runs[] | select(.error_message | contains("429"))'
```

### EPSS enrichment failing

```bash
# Check EPSS cache size
curl http://localhost:9090/metrics | grep meerkat_epss_cache_size

# Check EPSS fetch duration
curl http://localhost:9090/metrics | grep meerkat_epss_fetch_duration_seconds

# EPSS API may be slow or unavailable - service continues with CVSS-only scoring
```

### Database connectivity issues

```bash
# Check health endpoint
curl http://localhost:8080/health

## Operational Checks

**Ops Check Script:**

```bash
ENVIRONMENT=<env> ./scripts/ci/zen-meerkat-ops-check.sh
```

**What it checks:**
- `/health` endpoint returns 200 with healthy status
- Validates health JSON response if available
- Prints summary: `zen-meerkat(<env>): OK|DEGRADED|FAIL` with reasons

**Status meanings:**
- **`OK`**: Health endpoint returns 200 with healthy status
- **`DEGRADED`**: Health endpoint returns 200 but status is not "healthy", or endpoint not found
- **`FAIL`**: Health endpoint returns 5xx, timeout, or unreachable

**Integration:**
- **Daily P0 health**: Meerkat status is included in daily P0 health JSON as `meerkat.status` and `meerkat.reasons`
- **Non-P0 classification**: Meerkat status does NOT affect `all_green` calculation - it's informational only
- **Platform operations**: Meerkat failures are informational unless explicitly required for a scenario

**See also:**
- [Platform Guardrails](../../docs/06-administration/PLATFORM_GUARDRAILS.md#zen-meerkat-ops-check-non-p0) - Full documentation on meerkat ops checks and non-P0 classification

# Verify database connection
psql "$CRDB_DSN" -c "SELECT COUNT(*) FROM threat_events;"

# Check collector runs table
psql "$CRDB_DSN" -c "SELECT * FROM collector_runs ORDER BY started_at DESC LIMIT 5;"
```

## Integration with zen-brain

zen-meerkat integrates with zen-brain for AI-powered remediation proposal generation:

### Cache Invalidation

When critical threats are detected, zen-meerkat invalidates zen-brain's cache:

1. **Cache Invalidation**: When KEV or critical CVSS >= 9.0 events are detected, zen-meerkat invalidates Redis cache patterns:
   - `ai:retrieval:cve:{component}:*`
   - `ai:retrieval:security:*`
   - `ai:answers:remediation:*`

2. **Rate Limiting**: Cache invalidations are rate-limited (3/hour/namespace) to prevent cache stampede, except for KEV events which bypass rate limits.

3. **Automatic Refresh**: zen-brain fetches fresh CVE context on next analysis after cache invalidation.

### CVE Knowledge Index

zen-brain maintains a CVE knowledge index for AI prompt patching:

1. **CVE Mitigations Table**: Stores detailed mitigation/remediation text for CVEs in `cve_mitigations` table
2. **Knowledge Upsert Endpoint**: `POST /ai/v1/knowledge/upsert` - Allows storing CVE mitigation text for AI context
3. **Prompt Patching**: zen-brain automatically appends relevant security bulletins to AI system prompts based on:
   - CVE IDs extracted from events
   - Recent critical threats from `threat_events` table
   - Stored mitigation text from `cve_mitigations` table

### Remediation Proposal Generation

zen-brain can generate remediation proposals for threat events from zen-meerkat:

1. **Proposal Job Endpoint**: `POST /ai/v1/proposals/generate` - Generates AI-based remediation proposals for threats
2. **Threat Querying**: Queries `threat_events` table to find threats requiring proposals
3. **Prioritization**: Prioritizes KEV threats, high CVSS (>=9.0), and high EPSS (>0.7) threats
4. **AI Analysis**: Uses prompt-patched AI analysis to generate context-aware remediation proposals
5. **Proposal Storage**: Stores proposals in `ai_proposals` and `remediations` tables for review and application

### Data Flow

```
zen-meerkat (threat_events table)
    ↓
zen-brain queries threats
    ↓
zen-brain patches prompts with CVE mitigations
    ↓
zen-brain generates AI remediation proposals
    ↓
zen-brain stores proposals in database
    ↓
Proposals available for review/application
```

## Related Documentation

- [Threat Intelligence Architecture](../../docs/01-architecture/COMPREHENSIVE_ARCHITECTURE.md)
- [Database Schema](../../infrastructure/database/README.md)
- [EPSS Integration](../../docs/20-product/EPSS_INTEGRATION.md)
