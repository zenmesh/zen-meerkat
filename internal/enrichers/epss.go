package enrichers

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/httpclient"
	"github.com/zenmesh/zen-meerkat/internal/logging"
)

var (
	// EPSSAPIURL is the paginated FIRST.org API (top-scored pages are
	// fetched up to MaxRecords; the API's total is ~400k historical CVEs —
	// fetching "everything" is neither bounded nor useful for
	// prioritization, so the fetch is EXPLICITLY a top-N posture).
	EPSSAPIURL = "https://api.first.org/data/v1/epss"
	// EPSSBulkURL is the official full-dataset scores file used as the
	// CSV fallback (unreachable networks fall back honestly, never fake).
	EPSSBulkURL = "https://epss.cyentia.com/epss_scores-current.csv"
)

// DefaultEPSSMaxRecords bounds the paginated JSON fetch (50 pages of 100
// at the default; the high-score tail is what changes prioritization).
const DefaultEPSSMaxRecords = 5000

// hardEPSSRecordCap is the absolute bound regardless of configuration.
const hardEPSSRecordCap = 100000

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

	// MaxRecords bounds the paginated API fetch; 0 selects
	// DefaultEPSSMaxRecords (hard cap: hardEPSSRecordCap).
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

// fetchEPSSData fetches EPSS scores: the official bulk scores file FIRST
// (full current dataset, one download) with the paginated API as the
// fallback for networks where the bulk host is unreachable. The source
// that succeeded is logged with its coverage — enrichment facts stay
// observations with explicit provenance, never a completeness claim.
func (e *EPSSEnricher) fetchEPSSData(ctx context.Context) error {
	e.logger.Info(ctx, "Fetching EPSS data (bulk scores file, API fallback)...", logging.Op("epss_fetch"))
	if err := e.fetchEPSSDataCSV(ctx); err == nil {
		e.mu.RLock()
		n := len(e.cache)
		e.mu.RUnlock()
		e.logger.Info(ctx, "EPSS bulk dataset fetched",
			logging.Op("epss_fetch"),
			logging.Int("records", n),
			logging.String("source", EPSSBulkURL))
		return nil
	} else {
		e.logger.Warn(ctx, "Bulk EPSS fetch failed, falling back to paginated API",
			logging.Op("epss_fetch"))
	}
	return e.fetchEPSSDataAPI(ctx)
}

// fetchEPSSDataAPI fetches EPSS scores over the paginated API. NOTE (live
// finding 2026-11-13): the API returns rows in CVE-id order, NOT score
// order — a bounded fetch is an arbitrary slice, so this path is a
// FALLBACK and its partial coverage is logged, never presented as the
// full dataset.
func (e *EPSSEnricher) fetchEPSSDataAPI(ctx context.Context) error {
	start := time.Now()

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
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		// Fallback to CSV format
		return e.fetchEPSSDataCSV(ctx)
	}

	// Paginate up to the record bound (an arbitrary id-ordered slice —
	// see the function doc). Build locally, swap atomically under the
	// write lock — a truncated/hostile page fails the refresh instead of
	// landing half a dataset.
	e.mu.RLock()
	maxRecords := e.MaxRecords
	e.mu.RUnlock()
	if maxRecords <= 0 {
		maxRecords = DefaultEPSSMaxRecords
	}
	if maxRecords > hardEPSSRecordCap {
		maxRecords = hardEPSSRecordCap
	}

	const pageSize = 100
	// Hard iteration cap: termination must never depend on feed honesty
	// (a hostile page stream of duplicates with a huge declared total
	// would otherwise spin ~maxRecords/pageSize×∞ requests and freeze the
	// cache under fetchInFlight).
	maxPages := (maxRecords + pageSize - 1) / pageSize
	fresh := make(map[string]float64)
	declaredTotal := 0
	for offset, page := 0, 0; len(fresh) < maxRecords && page < maxPages; offset, page = offset+pageSize, page+1 {
		pageURL := fmt.Sprintf("%s?format=json&limit=%d&offset=%d", EPSSAPIURL, pageSize, offset)
		req, err := http.NewRequestWithContext(ctx, "GET", pageURL, nil)
		if err != nil {
			return fmt.Errorf("failed to create request: %w", err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "zen-meerkat/1.0")

		resp, err := e.httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("failed to fetch EPSS data (offset %d): %w", offset, err)
		}
		var epssResp EPSSResponse
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, maxEPSSResponseBytes)).Decode(&epssResp)
		statusCode := resp.StatusCode
		_ = resp.Body.Close()
		if decodeErr != nil {
			e.logger.Warn(ctx, "Failed to decode JSON, trying bulk CSV", logging.Op("epss_fetch"), logging.String("error", decodeErr.Error()))
			return e.fetchEPSSDataCSV(ctx)
		}
		if statusCode != http.StatusOK {
			e.logger.Warn(ctx, "EPSS API non-OK page, trying bulk CSV", logging.Op("epss_fetch"), logging.Int("status", statusCode))
			return e.fetchEPSSDataCSV(ctx)
		}
		declaredTotal = epssResp.Total
		for _, record := range epssResp.Data {
			fresh[record.CVE] = float64(record.EPSS)
		}
		// Short page = end of the dataset.
		if len(epssResp.Data) < pageSize || offset+pageSize >= declaredTotal {
			break
		}
	}

	e.mu.Lock()
	e.cache = fresh
	e.lastFetch = time.Now()
	e.mu.Unlock()

	duration := time.Since(start)

	e.logger.Info(ctx, "EPSS data fetched successfully (PARTIAL: API fallback, id-ordered slice)",
		logging.Op("epss_fetch"),
		logging.Int("records", len(fresh)),
		logging.Int("source_total", declaredTotal),
		logging.String("source", EPSSAPIURL),
		logging.Duration("duration", duration))

	return nil
}

// fetchEPSSDataCSV fetches EPSS data in CSV format (fallback)
func (e *EPSSEnricher) fetchEPSSDataCSV(ctx context.Context) error {
	e.logger.Info(ctx, "Fetching EPSS data in CSV format...", logging.Op("epss_fetch_csv"))

	req, err := http.NewRequestWithContext(ctx, "GET", EPSSBulkURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", "text/csv")
	req.Header.Set("User-Agent", "zen-meerkat/1.0")

	resp, err := e.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("failed to fetch EPSS CSV: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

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
		if err != nil || !finiteInUnitInterval(epss) {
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
