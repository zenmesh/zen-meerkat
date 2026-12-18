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

// testEnricher builds an enricher pointed at the mock endpoint with a
// short-lived client (the hardened client's retry would otherwise slow
// the error-path tests).
func testEnricher(logger *logging.Logger) *EPSSEnricher {
	e := NewEPSSEnricher(logger)
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	httpConfig.RetryConfig.MaxAttempts = 1
	e.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)
	return e
}

func withEPSSAPIURL(t *testing.T, u string) {
	t.Helper()
	old := EPSSAPIURL
	EPSSAPIURL = u
	t.Cleanup(func() { EPSSAPIURL = old })
}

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

// THE QUERY PATH: the requested CVEs are asked for EXACTLY (?cve=<ids>) —
// the coverage is the answer set, never an arbitrary slice.
func TestEPSSEnricher_EnrichBatch_QueriesTheRequestedCVEs(t *testing.T) {
	logger := logging.NewLogger("epss-test")

	var askedFor string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		askedFor = r.URL.Query().Get("cve")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"status": "ok",
			"data": [
				{"cve": "CVE-2024-1234", "epss": "0.75", "percentile": "0.95", "date": "2026-01-01"},
				{"cve": "CVE-2024-5678", "epss": 0.5, "percentile": 0.8, "date": "2026-01-01"}
			],
			"version": "1.0",
			"total": 2
		}`))
	}))
	defer server.Close()
	withEPSSAPIURL(t, server.URL)

	enricher := testEnricher(logger)

	scores, err := enricher.EnrichBatch(context.Background(),
		[]string{"CVE-2024-1234", "CVE-2024-5678", "CVE-2024-9999"})
	if err != nil {
		t.Fatalf("EnrichBatch failed: %v", err)
	}

	if askedFor != "CVE-2024-1234,CVE-2024-5678,CVE-2024-9999" {
		t.Errorf("the API was asked for %q, want the exact requested list", askedFor)
	}

	if len(scores) != 2 {
		t.Fatalf("expected 2 scores (the answered set), got %d: %v", len(scores), scores)
	}

	if scores["CVE-2024-1234"] != 0.75 {
		t.Errorf("expected score 0.75 for CVE-2024-1234, got %f", scores["CVE-2024-1234"])
	}

	if scores["CVE-2024-5678"] != 0.50 {
		t.Errorf("expected score 0.50 for CVE-2024-5678, got %f", scores["CVE-2024-5678"])
	}

	// the unanswered id stays ABSENT — absence is absence
	if _, exists := scores["CVE-2024-9999"]; exists {
		t.Error("CVE-2024-9999 was not answered; it must stay absent, never zero")
	}
}

func TestEPSSEnricher_EnrichBatch_CacheHitSkipsTheQuery(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := NewEPSSEnricher(logger)

	// Pre-populate a FRESH cache
	enricher.cache["CVE-2024-1234"] = 0.75
	enricher.cache["CVE-2024-5678"] = 0.50
	enricher.lastFetch = time.Now()

	var hits int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	withEPSSAPIURL(t, server.URL)

	scores, err := enricher.EnrichBatch(context.Background(),
		[]string{"CVE-2024-1234", "CVE-2024-5678"})
	if err != nil {
		t.Fatalf("EnrichBatch failed: %v", err)
	}

	if hits != 0 {
		t.Errorf("a fresh cache must answer from the cache; %d queries fired", hits)
	}
	if len(scores) != 2 || scores["CVE-2024-1234"] != 0.75 {
		t.Errorf("cache answers lost: %v", scores)
	}
}

func TestEPSSEnricher_EnrichSingle(t *testing.T) {
	logger := logging.NewLogger("epss-test")
	enricher := testEnricher(logger)

	// Pre-populate cache
	enricher.cache["CVE-2024-1234"] = 0.75
	enricher.lastFetch = time.Now()

	// The miss queries the endpoint; the dataset does not carry the id,
	// so the honest answer is an empty set (hermetic — never the network).
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","data":[],"version":"1.0","total":0}`))
	}))
	defer server.Close()
	withEPSSAPIURL(t, server.URL)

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

// A query failure keeps the truth partial: the answered CVEs travel, the
// failed ones stay absent, and the error surfaces to the caller.
func TestEPSSEnricher_EnrichBatch_QueryFailureKeepsPartialTruth(t *testing.T) {
	logger := logging.NewLogger("epss-test")

	// A FRESH cache holding one hit; the query endpoint 500s (1 attempt).
	enricher := NewEPSSEnricher(logger)
	enricher.cache["CVE-HIT"] = 0.4
	enricher.lastFetch = time.Now()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	withEPSSAPIURL(t, server.URL)

	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	httpConfig.RetryConfig.MaxAttempts = 1
	enricher.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	scores, err := enricher.EnrichBatch(context.Background(), []string{"CVE-HIT", "CVE-MISS"})
	if err == nil {
		t.Error("expected the query error to surface")
	}
	if len(scores) != 1 || scores["CVE-HIT"] != 0.4 {
		t.Errorf("the cached hit must survive the failed query, got %v", scores)
	}
	if _, exists := scores["CVE-MISS"]; exists {
		t.Error("the failed CVE must stay absent")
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

	// Set cache to stale (older than TTL): the cached value must be
	// re-queried, not served stale.
	enricher := testEnricher(logger)
	enricher.cache["CVE-2024-1234"] = 0.75
	enricher.lastFetch = time.Now().Add(-25 * time.Hour) // 25 hours ago

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"status": "ok",
			"data": [
				{"cve": "CVE-2024-1234", "epss": 0.80, "percentile": 0.96, "date": "2026-01-02"}
			],
			"version": "1.0",
			"total": 1
		}`))
	}))
	defer server.Close()
	withEPSSAPIURL(t, server.URL)

	scores, err := enricher.EnrichBatch(context.Background(), []string{"CVE-2024-1234"})
	if err != nil {
		t.Fatalf("EnrichBatch failed: %v", err)
	}

	// Should have re-queried and got the fresh score
	if scores["CVE-2024-1234"] != 0.80 {
		t.Errorf("expected refreshed score 0.80, got %f", scores["CVE-2024-1234"])
	}
}
