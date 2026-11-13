// Copyright 2026 Zen Mesh. All rights reserved.

// CONCURRENCY REGRESSION: enrichment requests arrive concurrently and each
// may trigger the background refresh — the cache swap, the stats read and
// the refresh dedup are all synchronized. Run with -race (CI does).
package enrichers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
)

func TestEnricherConcurrentAccessWithRefresh(t *testing.T) {
	// A slow JSON feed: the fetch takes long enough that concurrent
	// requests overlap the refresh window. Serves ONE short page (2 < 100
	// records = end of dataset), matching the paginated API shape.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"OK","total":2,"offset":0,"limit":100,"data":[` +
			`{"cve":"CVE-2024-0001","epss":"0.5","percentile":"0.4","date":"2026-01-01"},` +
			`{"cve":"CVE-2024-0002","epss":0.9,"percentile":0.95,"date":"2026-01-01"}]}`))
	}))
	defer srv.Close()

	old := EPSSAPIURL
	EPSSAPIURL = srv.URL
	defer func() { EPSSAPIURL = old }()
	oldBulk := EPSSBulkURL
	EPSSBulkURL = srv.URL + "/bulk.csv"
	defer func() { EPSSBulkURL = oldBulk }()

	e := NewEPSSEnricher(logging.NewLogger("epss-race-test"))

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx := context.Background()
			_, err := e.EnrichBatch(ctx, []string{"CVE-2024-0001", "CVE-2024-0002"})
			if err != nil {
				errs <- err
				return
			}
			if i%4 == 0 {
				n, _ := e.GetCacheStats()
				_ = n
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent enrich failed: %v", err)
	}

	// The swap is atomic: the cache ends up holding the full fresh set.
	if n, _ := e.GetCacheStats(); n != 2 {
		t.Fatalf("expected 2 cached records after refresh, got %d", n)
	}
}

// LIVE-FEED REGRESSION (found 2026-11-13): the real FIRST.org API returns
// epss scores as JSON strings; a float64-only struct silently zeroed the
// whole dataset. Both encodings must parse.
func TestEPSSFloatAcceptsStringAndNumber(t *testing.T) {
	payloads := []string{
		`{"cve":"CVE-1","epss":"0.1234","percentile":"0.9","date":"2026-11-13"}`,
		`{"cve":"CVE-2","epss":0.5,"percentile":0.4,"date":"2026-11-13"}`,
	}
	for _, p := range payloads {
		var rec EPSSRecord
		if err := json.Unmarshal([]byte(p), &rec); err != nil {
			t.Fatalf("unmarshal %s: %v", p, err)
		}
		if rec.EPSS <= 0 {
			t.Fatalf("score lost for %s: %+v", p, rec)
		}
	}
	var rec EPSSRecord
	if err := json.Unmarshal([]byte(`{"cve":"x","epss":"not-a-number"}`), &rec); err == nil {
		t.Fatal("garbage score must refuse")
	}
}
