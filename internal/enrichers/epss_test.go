package enrichers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/httpclient"
	"github.com/zenmesh/zen-meerkat/internal/logging"
)

func TestNewEPSSEnricher(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := NewEPSSEnricher(logger)

	if enricher == nil {
		t.Fatal("NewEPSSEnricher returned nil")
	}

	if enricher.logger == nil {
		t.Error("logger is nil")
	}

	if enricher.httpClient == nil {
		t.Error("httpClient is nil")
	}

	if enricher.cache == nil {
		t.Error("cache is nil")
	}

	if enricher.cacheTTL != 24*time.Hour {
		t.Errorf("expected cacheTTL to be 24h, got %v", enricher.cacheTTL)
	}
}

func TestEPSSEnricher_EnrichBatch_EmptyCache(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := NewEPSSEnricher(logger)

	ctx := context.Background()
	cveIDs := []string{"CVE-2024-1234", "CVE-2024-5678"}

	scores, err := enricher.EnrichBatch(ctx, cveIDs)
	if err != nil {
		t.Fatalf("EnrichBatch failed: %v", err)
	}

	// Should return empty map when cache is empty and fetch fails
	if len(scores) != 0 {
		t.Errorf("expected empty scores map, got %d entries", len(scores))
	}
}

func TestEPSSEnricher_EnrichBatch_WithCache(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := NewEPSSEnricher(logger)

	// Pre-populate cache
	enricher.cache["CVE-2024-1234"] = 0.75
	enricher.cache["CVE-2024-5678"] = 0.50
	enricher.lastFetch = time.Now()

	ctx := context.Background()
	cveIDs := []string{"CVE-2024-1234", "CVE-2024-5678", "CVE-2024-9999"}

	scores, err := enricher.EnrichBatch(ctx, cveIDs)
	if err != nil {
		t.Fatalf("EnrichBatch failed: %v", err)
	}

	if len(scores) != 2 {
		t.Errorf("expected 2 scores, got %d", len(scores))
	}

	if scores["CVE-2024-1234"] != 0.75 {
		t.Errorf("expected score 0.75 for CVE-2024-1234, got %f", scores["CVE-2024-1234"])
	}

	if scores["CVE-2024-5678"] != 0.50 {
		t.Errorf("expected score 0.50 for CVE-2024-5678, got %f", scores["CVE-2024-5678"])
	}

	if _, exists := scores["CVE-2024-9999"]; exists {
		t.Error("CVE-2024-9999 should not be in scores")
	}
}

func TestEPSSEnricher_EnrichSingle(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := NewEPSSEnricher(logger)

	// Pre-populate cache
	enricher.cache["CVE-2024-1234"] = 0.75
	enricher.lastFetch = time.Now()

	ctx := context.Background()

	score, exists := enricher.EnrichSingle(ctx, "CVE-2024-1234")
	if !exists {
		t.Error("expected CVE-2024-1234 to exist")
	}

	if score != 0.75 {
		t.Errorf("expected score 0.75, got %f", score)
	}

	score, exists = enricher.EnrichSingle(ctx, "CVE-2024-9999")
	if exists {
		t.Error("expected CVE-2024-9999 to not exist")
	}

	if score != 0.0 {
		t.Errorf("expected score 0.0, got %f", score)
	}
}

func TestEPSSEnricher_FetchEPSSData_JSON(t *testing.T) {
	logger := logging.NewLogger("epss-test")

	// Create mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("format") != "json" {
			t.Error("expected format=json parameter")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"status": "ok",
			"data": [
				{"cve": "CVE-2024-1234", "epss": 0.75, "percentile": 0.95, "date": "2024-01-01"},
				{"cve": "CVE-2024-5678", "epss": 0.50, "percentile": 0.80, "date": "2024-01-01"}
			],
			"version": "1.0",
			"total": 2
		}`))
	}))
	defer server.Close()

	enricher := NewEPSSEnricher(logger)
	// Create test-friendly HardenedHTTPClient
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	enricher.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	// Override API URL for testing
	originalURL := EPSSAPIURL
	defer func() { EPSSAPIURL = originalURL }()
	EPSSAPIURL = server.URL

	ctx := context.Background()
	err := enricher.fetchEPSSData(ctx)
	if err != nil {
		t.Fatalf("fetchEPSSData failed: %v", err)
	}

	if len(enricher.cache) != 2 {
		t.Errorf("expected 2 entries in cache, got %d", len(enricher.cache))
	}

	if enricher.cache["CVE-2024-1234"] != 0.75 {
		t.Errorf("expected score 0.75 for CVE-2024-1234, got %f", enricher.cache["CVE-2024-1234"])
	}

	if enricher.cache["CVE-2024-5678"] != 0.50 {
		t.Errorf("expected score 0.50 for CVE-2024-5678, got %f", enricher.cache["CVE-2024-5678"])
	}
}

func TestEPSSEnricher_FetchEPSSData_CSV(t *testing.T) {
	logger := logging.NewLogger("epss-test")

	// Create mock server returning CSV
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/csv")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`cve,epss,percentile,date
CVE-2024-1234,0.75,0.95,2024-01-01
CVE-2024-5678,0.50,0.80,2024-01-01
# Comment line
CVE-2024-9999,0.25,0.60,2024-01-01`))
	}))
	defer server.Close()

	enricher := NewEPSSEnricher(logger)
	// Create test-friendly HardenedHTTPClient
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	enricher.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	// Override the BULK URL for testing (the CSV fallback fetches the
	// official full-dataset file, not the paginated API).
	originalURL := EPSSBulkURL
	defer func() { EPSSBulkURL = originalURL }()
	EPSSBulkURL = server.URL + "/epss_scores-current.csv"

	ctx := context.Background()
	err := enricher.fetchEPSSDataCSV(ctx)

	// Reset URL before checking results
	EPSSAPIURL = originalURL
	if err != nil {
		t.Fatalf("fetchEPSSDataCSV failed: %v", err)
	}

	if len(enricher.cache) != 3 {
		t.Errorf("expected 3 entries in cache, got %d", len(enricher.cache))
	}

	if enricher.cache["CVE-2024-1234"] != 0.75 {
		t.Errorf("expected score 0.75 for CVE-2024-1234, got %f", enricher.cache["CVE-2024-1234"])
	}

	if enricher.cache["CVE-2024-9999"] != 0.25 {
		t.Errorf("expected score 0.25 for CVE-2024-9999, got %f", enricher.cache["CVE-2024-9999"])
	}
}

func TestEPSSEnricher_FetchEPSSData_HTTPError(t *testing.T) {
	logger := logging.NewLogger("epss-test")

	// Create mock server returning error
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("Internal Server Error"))
	}))
	defer server.Close()

	enricher := NewEPSSEnricher(logger)
	// Create test-friendly HardenedHTTPClient
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	enricher.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	// Override API URL for testing
	originalURL := EPSSAPIURL
	defer func() { EPSSAPIURL = originalURL }()
	EPSSAPIURL = server.URL

	ctx := context.Background()
	err := enricher.fetchEPSSData(ctx)
	if err == nil {
		t.Error("expected error for HTTP 500, got nil")
	}
}

func TestEPSSEnricher_GetCacheStats(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := NewEPSSEnricher(logger)

	enricher.cache["CVE-2024-1234"] = 0.75
	enricher.cache["CVE-2024-5678"] = 0.50
	enricher.lastFetch = time.Now()

	count, lastFetch := enricher.GetCacheStats()

	if count != 2 {
		t.Errorf("expected cache count 2, got %d", count)
	}

	if lastFetch.IsZero() {
		t.Error("expected lastFetch to be set")
	}
}

func TestEPSSEnricher_CacheStaleness(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := NewEPSSEnricher(logger)

	// Set cache to stale (older than TTL)
	enricher.cache["CVE-2024-1234"] = 0.75
	enricher.lastFetch = time.Now().Add(-25 * time.Hour) // 25 hours ago

	ctx := context.Background()

	// Mock server for refresh
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"status": "ok",
			"data": [
				{"cve": "CVE-2024-1234", "epss": 0.80, "percentile": 0.96, "date": "2024-01-02"}
			],
			"version": "1.0",
			"total": 1
		}`))
	}))
	defer server.Close()

	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	enricher.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	originalURL := EPSSAPIURL
	defer func() { EPSSAPIURL = originalURL }()
	EPSSAPIURL = server.URL + "/data/v1/epss"

	scores, err := enricher.EnrichBatch(ctx, []string{"CVE-2024-1234"})

	// Reset URL before checking results
	EPSSAPIURL = originalURL
	if err != nil {
		t.Fatalf("EnrichBatch failed: %v", err)
	}

	// Should have refreshed cache and got new score
	if scores["CVE-2024-1234"] != 0.80 {
		t.Errorf("expected refreshed score 0.80, got %f", scores["CVE-2024-1234"])
	}
}
