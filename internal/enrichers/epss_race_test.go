// Copyright 2026 Zen Mesh. All rights reserved.

// CONCURRENCY REGRESSION: enrichment requests arrive concurrently and each
// may trigger the background refresh — the cache swap, the stats read and
// the refresh dedup are all synchronized. Run with -race (CI does).
package enrichers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
)

func TestEnricherConcurrentAccessWithQuery(t *testing.T) {
	// A slow query endpoint: the fetch takes long enough that concurrent
	// requests overlap. Serves the ?cve= filtered shape (the rows for
	// exactly the requested ids).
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

	// The merge is synchronized: the cache ends up holding the full set.
	if n, _ := e.GetCacheStats(); n != 2 {
		t.Fatalf("expected 2 cached records after the queries, got %d", n)
	}
}

// The batched query path: >100 misses sub-batch into ≤100-id queries and
// every requested CVE still gets asked for exactly once per batch.
func TestEnrichBatchSubBatchesMisses(t *testing.T) {
	var mu sync.Mutex
	seen := []int{} // the id count per query
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cves := r.URL.Query().Get("cve")
		n := len(strings.Split(cves, ","))
		mu.Lock()
		seen = append(seen, n)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"OK","total":` + strconv.Itoa(n) + `,"data":[]}`))
	}))
	defer srv.Close()

	old := EPSSAPIURL
	EPSSAPIURL = srv.URL
	defer func() { EPSSAPIURL = old }()

	e := NewEPSSEnricher(logging.NewLogger("epss-batch-test"))

	ids := make([]string, 0, 250)
	for i := 0; i < 250; i++ {
		ids = append(ids, fmt.Sprintf("CVE-2024-%05d", i))
	}
	scores, err := e.EnrichBatch(context.Background(), ids)
	if err != nil {
		t.Fatalf("EnrichBatch failed: %v", err)
	}
	if len(scores) != 0 {
		t.Fatalf("empty answers must stay empty, got %d", len(scores))
	}
	mu.Lock()
	sort.Ints(seen)
	if len(seen) != 3 || seen[0] != 50 || seen[1] != 100 || seen[2] != 100 {
		t.Fatalf("sub-batches = %v, want [50 100 100] (any order — the queries run concurrently)", seen)
	}
	mu.Unlock()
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
