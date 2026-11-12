package enrichers

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/httpclient"
	"github.com/zenmesh/zen-meerkat/internal/logging"
)

var (
	EPSSAPIURL = "https://api.first.org/data/v1/epss"
)

// maxEPSSResponseBytes bounds the dataset fetch (the real EPSS dataset is
// single-digit MB; anything beyond this is hostile or broken — bounded, not
// unbounded trust in the source).
const maxEPSSResponseBytes = 64 << 20

// EPSSEnricher enriches threat events with EPSS scores.
type EPSSEnricher struct {
	logger     *logging.Logger
	httpClient *httpclient.HardenedHTTPClient

	// mu guards cache, lastFetch and fetchInFlight: enrichment requests
	// arrive concurrently and each may trigger the background refresh —
	// an unsynchronized map swap is a crash, not a quirk.
	mu            sync.RWMutex
	cache         map[string]float64 // CVE ID -> EPSS score
	lastFetch     time.Time
	fetchInFlight bool
	cacheTTL      time.Duration
}

// EPSSRecord represents a single EPSS record
type EPSSRecord struct {
	CVE        string  `json:"cve"`
	EPSS       float64 `json:"epss"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date"`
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
	httpConfig.Timeout = 60 * time.Second // EPSS dataset can be large
	httpConfig.RetryConfig.MaxAttempts = 3
	httpConfig.RetryConfig.BaseDelay = 1 * time.Second // Longer delay for large downloads

	return &EPSSEnricher{
		logger:     logger,
		httpClient: httpclient.NewHardenedHTTPClient(httpConfig),
		cache:      make(map[string]float64),
		cacheTTL:   24 * time.Hour, // Refresh daily
	}
}

// EnrichBatch enriches a batch of CVE IDs with EPSS scores.
// LAW: a fetch failure never fabricates scores — the returned map carries
// only what the (possibly stale) cache honestly holds.
func (e *EPSSEnricher) EnrichBatch(ctx context.Context, cveIDs []string) (map[string]float64, error) {
	e.mu.RLock()
	stale := time.Since(e.lastFetch) > e.cacheTTL || len(e.cache) == 0
	e.mu.RUnlock()

	if stale {
		e.tryRefresh(ctx)
	}

	// Snapshot under read lock; build the result outside the lock.
	e.mu.RLock()
	snapshot := make(map[string]float64, len(cveIDs))
	for _, cveID := range cveIDs {
		if score, exists := e.cache[cveID]; exists {
			snapshot[cveID] = score
		}
	}
	e.mu.RUnlock()

	return snapshot, nil
}

// tryRefresh refreshes the dataset if no refresh is already running
// (dedup: concurrent stale-cache requests share one fetch; the others
// proceed on the current cache).
func (e *EPSSEnricher) tryRefresh(ctx context.Context) {
	e.mu.Lock()
	if e.fetchInFlight {
		e.mu.Unlock()
		return
	}
	e.fetchInFlight = true
	e.mu.Unlock()

	defer func() {
		e.mu.Lock()
		e.fetchInFlight = false
		e.mu.Unlock()
	}()

	if err := e.fetchEPSSData(ctx); err != nil {
		e.logger.Warn(ctx, "Failed to fetch EPSS data, using existing cache", logging.Op("epss_enrich"), logging.String("error", err.Error()))
		// Continue with the existing cache if available — honest staleness,
		// never fabricated freshness.
	}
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

// fetchEPSSData fetches the full EPSS dataset
func (e *EPSSEnricher) fetchEPSSData(ctx context.Context) error {
	e.logger.Info(ctx, "Fetching EPSS data from FIRST.org...", logging.Op("epss_fetch"))
	start := time.Now()

	// Try JSON format first (more efficient)
	url := fmt.Sprintf("%s?format=json", EPSSAPIURL)
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "zen-meerkat/1.0")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch EPSS data: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		// Fallback to CSV format
		return e.fetchEPSSDataCSV(ctx)
	}

	// Bounded decode: the source is public and trusted-ish, but the cache
	// swap is atomic — a truncated/hostile body fails the whole refresh
	// instead of landing half a dataset.
	var epssResp EPSSResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxEPSSResponseBytes)).Decode(&epssResp); err != nil {
		e.logger.Warn(ctx, "Failed to decode JSON, trying CSV format", logging.Op("epss_fetch"), logging.String("error", err.Error()))
		return e.fetchEPSSDataCSV(ctx)
	}

	// Build locally, swap atomically under the write lock.
	fresh := make(map[string]float64, len(epssResp.Data))
	for _, record := range epssResp.Data {
		fresh[record.CVE] = record.EPSS
	}

	e.mu.Lock()
	e.cache = fresh
	e.lastFetch = time.Now()
	e.mu.Unlock()

	duration := time.Since(start)

	e.logger.Info(ctx, "EPSS data fetched successfully",
		logging.Op("epss_fetch"),
		logging.Int("records", len(epssResp.Data)),
		logging.Duration("duration", duration))

	return nil
}

// fetchEPSSDataCSV fetches EPSS data in CSV format (fallback)
func (e *EPSSEnricher) fetchEPSSDataCSV(ctx context.Context) error {
	e.logger.Info(ctx, "Fetching EPSS data in CSV format...", logging.Op("epss_fetch_csv"))

	req, err := http.NewRequestWithContext(ctx, "GET", EPSSAPIURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", "text/csv")
	req.Header.Set("User-Agent", "zen-meerkat/1.0")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch EPSS CSV: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		return fmt.Errorf("EPSS API returned %d: %s", resp.StatusCode, string(body))
	}

	// Bounded parse (see fetchEPSSData for the atomicity law).
	reader := csv.NewReader(io.LimitReader(resp.Body, maxEPSSResponseBytes))
	reader.Comment = '#'

	// Skip header row
	_, err = reader.Read()
	if err != nil {
		return fmt.Errorf("failed to read CSV header: %w", err)
	}

	fresh := make(map[string]float64)
	recordCount := 0

	for {
		record, err := reader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			e.logger.Warn(ctx, "Failed to parse CSV record", logging.Op("epss_fetch_csv"), logging.String("error", err.Error()))
			continue
		}

		// CSV format: cve,epss,percentile,date
		if len(record) < 2 {
			continue
		}

		cveID := record[0]
		epssStr := record[1]

		epss, err := strconv.ParseFloat(epssStr, 64)
		if err != nil {
			e.logger.Debug(ctx, "Failed to parse EPSS score",
				logging.Op("epss_fetch_csv"),
				logging.String("cve", cveID),
				logging.String("epss", epssStr),
				logging.String("error", err.Error()))
			continue
		}

		fresh[cveID] = epss
		recordCount++
	}

	e.mu.Lock()
	e.cache = fresh
	e.lastFetch = time.Now()
	e.mu.Unlock()

	e.logger.Info(ctx, "EPSS CSV data fetched successfully",
		logging.Op("epss_fetch_csv"),
		logging.Int("records", recordCount))

	return nil
}

// GetCacheStats returns cache statistics
func (e *EPSSEnricher) GetCacheStats() (int, time.Time) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return len(e.cache), e.lastFetch
}
