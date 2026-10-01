package enrichers

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/kube-zen/zen-meerkat/internal/httpclient"
	"github.com/kube-zen/zen-meerkat/internal/logging"
)

var (
	EPSSAPIURL = "https://api.first.org/data/v1/epss"
)

// EPSSEnricher enriches threat events with EPSS scores
type EPSSEnricher struct {
	logger     *logging.Logger
	httpClient *httpclient.HardenedHTTPClient
	cache      map[string]float64 // CVE ID -> EPSS score cache
	lastFetch  time.Time
	cacheTTL   time.Duration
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

// EnrichBatch enriches a batch of CVE IDs with EPSS scores
func (e *EPSSEnricher) EnrichBatch(ctx context.Context, cveIDs []string) (map[string]float64, error) {
	// Check if cache is stale
	if time.Since(e.lastFetch) > e.cacheTTL || len(e.cache) == 0 {
		e.logger.Info(ctx, "Cache stale or empty, fetching fresh data...", logging.Op("epss_enrich"))
		if err := e.fetchEPSSData(ctx); err != nil {
			e.logger.Warn(ctx, "Failed to fetch EPSS data, using stale cache", logging.Op("epss_enrich"), logging.String("error", err.Error()))
			// Continue with stale cache if available
		}
	}

	// Build result map
	result := make(map[string]float64)
	for _, cveID := range cveIDs {
		if score, exists := e.cache[cveID]; exists {
			result[cveID] = score
		}
	}

	return result, nil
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

	var epssResp EPSSResponse
	if err := json.NewDecoder(resp.Body).Decode(&epssResp); err != nil {
		e.logger.Warn(ctx, "Failed to decode JSON, trying CSV format", logging.Op("epss_fetch"), logging.String("error", err.Error()))
		return e.fetchEPSSDataCSV(ctx)
	}

	// Populate cache
	e.cache = make(map[string]float64, len(epssResp.Data))
	for _, record := range epssResp.Data {
		e.cache[record.CVE] = record.EPSS
	}

	e.lastFetch = time.Now()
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
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("EPSS API returned %d: %s", resp.StatusCode, string(body))
	}

	// Parse CSV
	reader := csv.NewReader(resp.Body)
	reader.Comment = '#'

	// Skip header row
	_, err = reader.Read()
	if err != nil {
		return fmt.Errorf("failed to read CSV header: %w", err)
	}

	e.cache = make(map[string]float64)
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

		e.cache[cveID] = epss
		recordCount++
	}

	e.lastFetch = time.Now()

	e.logger.Info(ctx, "EPSS CSV data fetched successfully",
		logging.Op("epss_fetch_csv"),
		logging.Int("records", recordCount))

	return nil
}

// GetCacheStats returns cache statistics
func (e *EPSSEnricher) GetCacheStats() (int, time.Time) {
	return len(e.cache), e.lastFetch
}
