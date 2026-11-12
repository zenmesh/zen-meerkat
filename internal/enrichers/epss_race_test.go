// Copyright 2026 Zen Mesh. All rights reserved.

// CONCURRENCY REGRESSION: enrichment requests arrive concurrently and each
// may trigger the background refresh — the cache swap, the stats read and
// the refresh dedup are all synchronized. Run with -race (CI does).
package enrichers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
)

func TestEnricherConcurrentAccessWithRefresh(t *testing.T) {
	// A slow CSV feed: the fetch takes long enough that concurrent
	// requests overlap the refresh window.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(20 * time.Millisecond)
		w.Header().Set("Content-Type", "text/csv")
		_, _ = w.Write([]byte("# epss data\ncve,epss,percentile,date\nCVE-2024-0001,0.5,0.4,2026-01-01\nCVE-2024-0002,0.9,0.95,2026-01-01\n"))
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

	// The swap is atomic: the cache ends up holding the full fresh set.
	if n, _ := e.GetCacheStats(); n != 2 {
		t.Fatalf("expected 2 cached records after refresh, got %d", n)
	}
}
