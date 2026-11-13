// Copyright 2026 Zen Mesh. All rights reserved.

// SECURITY/CORRECTNESS REGRESSIONS: the search cve branch must not shadow
// store failures into empty 200s; collectors.run must deposit a REAL
// trigger (never a fake success); the enrich endpoint is body-bounded.
package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/zenmesh/zen-meerkat/internal/enrichers"
	"github.com/zenmesh/zen-meerkat/internal/enrichment"
	"github.com/zenmesh/zen-meerkat/internal/kev"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/policy"
)

func newTestHandler(store ThreatEventStore) *Handler {
	return NewHandler(logging.NewLogger("api-test"), store)
}

// A store FAILURE in the search-by-cve branch is a 500, never an empty 200
// (the pre-fix code shadowed the error and returned an empty success — the
// worst class for a search).
func TestSearchByCVEStoreFailureIs500(t *testing.T) {
	h := newTestHandler(&mockStore{err: errors.New("db down")})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/threat-events/search?cve=CVE-2024-1234", nil)
	rec := httptest.NewRecorder()
	h.SearchThreatEvents(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("store failure must be a 500, got %d", rec.Code)
	}
}

// A wrapped pgx not-found is an honest EMPTY 200 result.
func TestSearchByCVENotFoundIsEmpty200(t *testing.T) {
	h := newTestHandler(&mockStore{err: fmtErrNotFound()})
	req := httptest.NewRequest(http.MethodGet, "/api/v1/threat-events/search?cve=CVE-2024-1234", nil)
	rec := httptest.NewRecorder()
	h.SearchThreatEvents(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("wrapped not-found must stay a 200 empty result, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), `"count":0`) {
		t.Fatalf("expected empty result envelope, got %s", rec.Body.String())
	}
}

func fmtErrNotFound() error {
	return fmt.Errorf("query failed: %w", pgx.ErrNoRows)
}

// TestTriggerCollectionRealToken: the endpoint deposits a token the loop
// consumes; a pending token yields 429; no loop yields 409 — never a fake
// "triggered".
func TestTriggerCollectionRealToken(t *testing.T) {
	h := newTestHandler(&mockStore{})
	ch := make(chan struct{}, 1)
	h.SetCollectionTrigger(ch)

	// First trigger deposits (buffer now full).
	rec := httptest.NewRecorder()
	h.TriggerCollection(rec, httptest.NewRequest(http.MethodPost, "/api/v1/collectors/run", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"triggered"`) {
		t.Fatalf("first trigger must succeed: %d %s", rec.Code, rec.Body.String())
	}

	// A trigger with a full buffer is an honest 429, not a dropped token.
	rec = httptest.NewRecorder()
	h.TriggerCollection(rec, httptest.NewRequest(http.MethodPost, "/api/v1/collectors/run", nil))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("pending-run trigger must be 429, got %d", rec.Code)
	}

	// The loop consumes the deposited token.
	select {
	case <-ch:
	default:
		t.Fatal("trigger token was not deposited — the endpoint lied")
	}

	// No loop wired (COLLECTORS_ENABLED=false profile) is an honest 409.
	h2 := newTestHandler(&mockStore{})
	rec = httptest.NewRecorder()
	h2.TriggerCollection(rec, httptest.NewRequest(http.MethodPost, "/api/v1/collectors/run", nil))
	if rec.Code != http.StatusConflict {
		t.Fatalf("disabled collectors must be 409, got %d", rec.Code)
	}

	// GET is refused.
	rec = httptest.NewRecorder()
	h.TriggerCollection(rec, httptest.NewRequest(http.MethodGet, "/api/v1/collectors/run", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET must be 405, got %d", rec.Code)
	}
}

// The enrich endpoint bounds the request body: a >1 MiB body is refused at
// decode (4xx), not buffered whole — with an enrichment service wired, the
// bound fires before any downstream work.
func TestEnrichCVEsRejectsOversizeBody(t *testing.T) {
	logger := logging.NewLogger("api-test")
	h := NewHandler(logger, &mockStore{})
	h.SetEnrichmentService(enrichment.NewService(logger,
		enrichers.NewEPSSEnricher(logger),
		kev.NewStore(logger, nil, nil),
		nil,
		policy.NewEngine(logger)))
	big := `{"cves":["` + strings.Repeat("CVE-2024-1234", 100000) + `"]}`
	req := httptest.NewRequest(http.MethodPost, "/api/v1/enrich/cves", strings.NewReader(big))
	rec := httptest.NewRecorder()
	h.EnrichCVEs(rec, req)
	if rec.Code >= 500 || rec.Code == http.StatusOK {
		t.Fatalf("oversize body must be a 4xx client error, got %d", rec.Code)
	}
}

// SEARCH CORRECTNESS LAW (found in live testing 2026-11-13): filters must
// apply IN THE QUERY — post-fetch filtering over a bounded window silently
// missed matches beyond it (is_kev=true returned empty while KEV events
// existed). The store Search contract carries the filter and an honest
// global total; the handler must not pre-truncate.
func TestSearchHandlerUsesStoreFilterNotPostFetchFiltering(t *testing.T) {
	// A store whose Search reports 3 total matches; the handler must
	// surface that total verbatim (COUNT-in-SQL semantics).
	store := &searchCapturingStore{events: []*models.ThreatEvent{{ID: "CVE-1"}, {ID: "CVE-2"}}, total: 3}
	h := NewHandler(logging.NewLogger("api-test"), store)

	req := httptest.NewRequest(http.MethodGet, "/api/v1/threat-events/search?is_kev=true&limit=2", nil)
	rec := httptest.NewRecorder()
	h.SearchThreatEvents(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("search failed: %d %s", rec.Code, rec.Body.String())
	}
	if !store.captured {
		t.Fatal("handler must delegate filtering to the store Search")
	}
	if !store.capturedFilter.IsKEV || store.capturedFilter.Limit != 2 {
		t.Fatalf("filter not passed through: %+v", store.capturedFilter)
	}
	if !strings.Contains(rec.Body.String(), `"total":3`) {
		t.Fatalf("honest global total required, got %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"offset":0`) {
		t.Fatalf("pagination metadata required, got %s", rec.Body.String())
	}
}

type searchCapturingStore struct {
	mockStore
	events         []*models.ThreatEvent
	total          int
	captured       bool
	capturedFilter SearchFilter
}

func (s *searchCapturingStore) Search(ctx context.Context, f SearchFilter) ([]*models.ThreatEvent, int, error) {
	s.captured = true
	s.capturedFilter = f
	return s.events, s.total, nil
}
