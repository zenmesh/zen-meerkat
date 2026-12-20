package enrichers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/httpclient"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/observability"
)

// EPSSAPIURL is the FIRST.org EPSS API base. Enrichment queries the API
// PER CVE SET (?cve=<comma list>): exact coverage for exactly the CVEs
// asked about.
//
// HISTORY (the fix, 2026-12-18): enrichment used to bulk-fetch the
// epss.cyentia.com scores file with the paginated API as a fallback. The
// bulk host moved (301 to epss.empiricalsecurity.com) and the new host
// 403s every client, so the bulk path died silently on every deployment;
// the fallback then fetched the API's FIRST page slice — the API returns
// rows in CVE-id order, so the slice was an arbitrary id window that
// covered effectively none of the CVEs consumers actually ask about, and
// the enrich response presented the missing scores as epss: 0. Both paths
// are gone: a closed endpoint is not a fallback, and an arbitrary slice
// presented as coverage is the absence-as-zero class this project exists
// to prevent.
var EPSSAPIURL = "https://api.first.org/data/v1/epss"

// epssQueryBatchSize bounds the per-query CVE list (the API's page limit
// is 100 rows; a filtered query of ≤100 ids returns in one request).
const epssQueryBatchSize = 100

// epssQueryConcurrency bounds the in-flight queries for one enrich batch
// (a 1000-CVE request is 10 round-trips; sequential latency would blow
// every consumer's client timeout).
const epssQueryConcurrency = 4

// maxEPSSResponseBytes bounds a query response (≤100 rows is a few KB;
// anything beyond this is hostile or broken — bounded, not unbounded
// trust in the source).
const maxEPSSResponseBytes = 1 << 20

// EPSSEnricher enriches threat events with EPSS scores.
type EPSSEnricher struct {
	logger     *logging.Logger
	httpClient *httpclient.HardenedHTTPClient

	// mu guards cache and lastFetch: enrichment requests arrive
	// concurrently and each may merge query results — an unsynchronized
	// map swap is a crash, not a quirk.
	mu        sync.RWMutex
	cache     map[string]float64 // CVE ID -> EPSS score
	lastFetch time.Time          // the last successful query merge
	cacheTTL  time.Duration

	// MaxRecords is retained as a no-op field for config compatibility;
	// the fetch-all posture it bounded is gone (see the EPSSAPIURL
	// history note).
	MaxRecords int
}

// EPSSRecord represents a single EPSS record.
type EPSSRecord struct {
	CVE        string    `json:"cve"`
	EPSS       EPSSFloat `json:"epss"`
	Percentile EPSSFloat `json:"percentile"`
	Date       string    `json:"date"`
}

// EPSSFloat accepts the score as a JSON number OR string — the live
// FIRST.org API returns strings ("0.1234"); refusing them silently
// zeroed the whole dataset (found in live-feed testing 2026-11-13).
type EPSSFloat float64

func (f *EPSSFloat) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `" `)
	if s == "" || s == "null" {
		*f = 0
		return nil
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return fmt.Errorf("epss score %q: %w", s, err)
	}
	if !finiteInUnitInterval(v) {
		return fmt.Errorf("epss score %q out of [0,1] or non-finite", s)
	}
	*f = EPSSFloat(v)
	return nil
}

// finiteInUnitInterval rejects NaN/Inf and out-of-range scores: a NaN
// would poison the API JSON encoding (encoding/json cannot emit NaN) and
// a negative/large value is not an exploit probability.
func finiteInUnitInterval(v float64) bool {
	return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 1
}

// EPSSResponse represents the EPSS API response
type EPSSResponse struct {
	Status  string       `json:"status"`
	Data    []EPSSRecord `json:"data"`
	Version string       `json:"version"`
	Total   int          `json:"total"`
}

// NewEPSSEnricher creates a new EPSS enricher
func NewEPSSEnricher(logger *logging.Logger) *EPSSEnricher {
	// Create hardened HTTP client with retry and logging
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 30 * time.Second
	httpConfig.RetryConfig.MaxAttempts = 3
	httpConfig.RetryConfig.BaseDelay = 1 * time.Second

	return &EPSSEnricher{
		logger:     logger,
		httpClient: httpclient.NewHardenedHTTPClient(httpConfig),
		cache:      make(map[string]float64),
		cacheTTL:   24 * time.Hour, // Refresh daily
	}
}

// EnrichBatch enriches a batch of CVE IDs with EPSS scores.
// LAW: a query failure never fabricates scores — the returned map carries
// only what the cache and the successful queries honestly hold; the
// caller presents the missing scores as UNOBSERVED, never zero.
func (e *EPSSEnricher) EnrichBatch(ctx context.Context, cveIDs []string) (map[string]float64, error) {
	// The hits under the current cache; everything else is a miss. A
	// stale cache (older than the TTL) makes every requested id a miss.
	e.mu.RLock()
	stale := time.Since(e.lastFetch) > e.cacheTTL
	result := make(map[string]float64, len(cveIDs))
	misses := make([]string, 0, len(cveIDs))
	for _, cveID := range cveIDs {
		if score, exists := e.cache[cveID]; exists && !stale {
			result[cveID] = score
		} else {
			misses = append(misses, cveID)
		}
	}
	e.mu.RUnlock()

	if len(misses) == 0 {
		return result, nil
	}

	// Slice the misses into sub-batches and query them with bounded
	// concurrency; merge what lands. The first failure is returned (the
	// caller's observability warn fires) but the merged map still travels
	// — partial truth beats none.
	batches := make([][]string, 0, (len(misses)+epssQueryBatchSize-1)/epssQueryBatchSize)
	for start := 0; start < len(misses); start += epssQueryBatchSize {
		end := start + epssQueryBatchSize
		if end > len(misses) {
			end = len(misses)
		}
		batches = append(batches, misses[start:end])
	}

	type queryOutcome struct {
		fresh map[string]float64
		err   error
	}
	sem := make(chan struct{}, epssQueryConcurrency)
	outcomes := make(chan queryOutcome, len(batches))
	for _, batch := range batches {
		sem <- struct{}{}
		go func(ids []string) {
			defer func() { <-sem }()
			fresh, err := e.queryBatch(ctx, ids)
			outcomes <- queryOutcome{fresh: fresh, err: err}
		}(batch)
	}

	merged := make(map[string]float64, len(misses))
	var firstErr error
	for range batches {
		outcome := <-outcomes
		if outcome.err != nil {
			if firstErr == nil {
				firstErr = outcome.err
			}
			e.logger.Warn(ctx, "EPSS query failed; scores for those CVEs stay unobserved",
				logging.Op("epss_query"), logging.String("error", outcome.err.Error()))
			continue
		}
		for cveID, score := range outcome.fresh {
			merged[cveID] = score
		}
	}

	// One synchronized merge for the whole batch (the concurrent merges
	// would thrash the lock and interleave lastFetch updates).
	e.mu.Lock()
	for cveID, score := range merged {
		e.cache[cveID] = score
	}
	if len(merged) > 0 {
		e.lastFetch = time.Now()
	}
	observability.EPSSCacheSize.Set(float64(len(e.cache)))
	e.mu.Unlock()
	observability.EPSSEnrichedTotal.Add(float64(len(merged)))
	for cveID, score := range merged {
		result[cveID] = score
	}

	return result, firstErr
}

// queryBatch asks the API for exactly this CVE list (?cve=<comma list>)
// and returns the scores it answered with — nothing more.
func (e *EPSSEnricher) queryBatch(ctx context.Context, cveIDs []string) (map[string]float64, error) {
	ids := make([]string, 0, len(cveIDs))
	for _, id := range cveIDs {
		if id = strings.TrimSpace(id); id != "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil, nil
	}

	q := url.Values{}
	q.Set("cve", strings.Join(ids, ","))
	req, err := http.NewRequestWithContext(ctx, "GET", EPSSAPIURL+"?"+q.Encode(), nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	fetchStart := time.Now()
	defer func() { observability.EPSSFetchDurationSeconds.Observe(time.Since(fetchStart).Seconds()) }()
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "zen-meerkat/1.0")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch EPSS data: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("EPSS API returned %d", resp.StatusCode)
	}

	var epssResp EPSSResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEPSSResponseBytes)).Decode(&epssResp); err != nil {
		return nil, fmt.Errorf("failed to decode EPSS response: %w", err)
	}

	fresh := make(map[string]float64, len(epssResp.Data))
	for _, record := range epssResp.Data {
		// a parsed EPSSFloat is already validated in [0,1] and finite —
		// garbage never reaches this loop
		fresh[record.CVE] = float64(record.EPSS)
	}

	e.logger.Info(ctx, "EPSS queried",
		logging.Op("epss_query"),
		logging.Int("requested", len(ids)),
		logging.Int("answered", len(fresh)),
		logging.String("source", EPSSAPIURL))

	return fresh, nil
}

// EnrichSingle enriches a single CVE ID with EPSS score
func (e *EPSSEnricher) EnrichSingle(ctx context.Context, cveID string) (float64, bool) {
	scores, err := e.EnrichBatch(ctx, []string{cveID})
	if err != nil {
		return 0.0, false
	}
	score, exists := scores[cveID]
	return score, exists
}

// GetCacheStats returns cache statistics
func (e *EPSSEnricher) GetCacheStats() (int, time.Time) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.cache), e.lastFetch
}
