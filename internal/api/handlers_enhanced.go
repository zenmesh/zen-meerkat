package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/observability"
)

// Search input bounds (unauthenticated endpoint: refuse abuse at the edge).
const (
	maxSearchTermBytes = 256
	maxSearchOffset    = 1_000_000
)

// SearchThreatEvents searches threat events with filters
// GET /api/v1/threat-events/search?cve=CVE-2024-1234&severity=critical&source=NVD&limit=50&offset=0
func (h *Handler) SearchThreatEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	start := time.Now()
	ctx := r.Context()

	// Parse query params
	cve := r.URL.Query().Get("cve")
	severity := r.URL.Query().Get("severity")
	source := r.URL.Query().Get("source")
	isKEV := r.URL.Query().Get("is_kev") == "true"

	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 1000 {
			limit = l
		}
	}

	offsetStr := r.URL.Query().Get("offset")
	offset := 0
	if offsetStr != "" {
		if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 && o <= maxSearchOffset {
			offset = o
		} else if o > maxSearchOffset {
			// Unbounded offsets drive COUNT+OFFSET row-skipping cost —
			// bounded honestly at the API edge.
			http.Error(w, fmt.Sprintf("offset must be <= %d", maxSearchOffset), http.StatusBadRequest)
			return
		}
	}

	// Free-text term filter (the registry's declared `q` semantic): a
	// case-insensitive substring over ID/title/description/source — inert
	// DATA matching, never command interpretation. Input hygiene: invalid
	// UTF-8 / NUL bytes would 500 at the database; refuse them as 400.
	term := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(term) > maxSearchTermBytes {
		http.Error(w, fmt.Sprintf("q must be <= %d bytes", maxSearchTermBytes), http.StatusBadRequest)
		return
	}
	if !utf8.ValidString(term) || strings.ContainsRune(term, '\x00') {
		http.Error(w, "q must be valid UTF-8 without NUL bytes", http.StatusBadRequest)
		return
	}

	// Exact CVE id lookups stay on GetByID (a store FAILURE must not be
	// shadowed into an empty 200: wrapped ErrNoRows, or the fixture
	// store's nil,nil, is an honest empty result; anything else is a 500).
	var events []*models.ThreatEvent
	var total int
	if cve != "" {
		// The store contract: (nil, nil) is an honest not-found; any real
		// error is a 500 (never shadowed into an empty 200).
		event, err := h.store.GetByID(ctx, cve)
		if err != nil {
			h.logger.Error(ctx, "Failed to fetch threat event", err, logging.Op("search_threat_events"))
			observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/threat-events/search", "500").Inc()
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
		if event != nil {
			events = []*models.ThreatEvent{event}
			total = 1
		}
	} else {
		// Filters apply IN THE QUERY (SQL), not after a bounded fetch —
		// post-fetch filtering silently missed matches outside the window
		// (found in live testing: is_kev=true returned empty while KEV
		// events existed beyond the first page). total is the honest
		// global count from COUNT(*).
		filter := SearchFilter{
			Severity: severity,
			Source:   source,
			IsKEV:    isKEV,
			Term:     term,
			Limit:    limit,
			Offset:   offset,
		}
		var err error
		events, total, err = h.store.Search(ctx, filter)
		if err != nil {
			h.logger.Error(ctx, "Failed to search threat events", err, logging.Op("search_threat_events"))
			observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/threat-events/search", "500").Inc()
			http.Error(w, "Internal server error", http.StatusInternalServerError)
			return
		}
	}

	// Convert to summaries
	summaries := make([]*models.ThreatEventSummary, len(events))
	for i, event := range events {
		summaries[i] = &models.ThreatEventSummary{
			ID:        event.ID,
			Title:     event.Title,
			Severity:  event.Severity,
			CVSS:      event.CVSS,
			IsKEV:     event.IsKEV,
			Published: event.Published,
			Actions:   event.Actions,
		}
	}

	duration := time.Since(start)
	observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/threat-events/search", "200").Inc()
	observability.APIRequestDurationSeconds.WithLabelValues(r.Method, "/api/v1/threat-events/search").Observe(duration.Seconds())

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"events": summaries,
		"count":  len(summaries),
		"limit":  limit,
		"offset": offset,
		"total":  total, // honest global match count (COUNT in SQL)
	})
}

// GetCollectorStatus returns collector status and recent runs
// GET /api/v1/collectors/status
func (h *Handler) GetCollectorStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	start := time.Now()
	ctx := r.Context()

	// Query collector runs from database
	status, err := h.store.GetCollectorStatus(ctx)
	if err != nil {
		h.logger.Error(ctx, "Failed to fetch collector status", err, logging.Op("get_collector_status"))
		observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/collectors/status", "500").Inc()
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	duration := time.Since(start)
	observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/collectors/status", "200").Inc()
	observability.APIRequestDurationSeconds.WithLabelValues(r.Method, "/api/v1/collectors/status").Observe(duration.Seconds())

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(status)
}

// TriggerCollection triggers a manual collection run
// POST /api/v1/collectors/run — REAL: deposits a trigger token the
// collection loop consumes (async run; status reports the deposit, not the
// outcome — the collector status endpoint tracks outcomes). When the loop
// is not running (COLLECTORS_ENABLED=false) the endpoint refuses honestly
// instead of pretending.
func (h *Handler) TriggerCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	start := time.Now()

	if h.collectionTrigger == nil {
		observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/collectors/run", "409").Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":  "unavailable",
			"message": "collection loop is not running (COLLECTORS_ENABLED=false)",
		})
		return
	}

	select {
	case h.collectionTrigger <- struct{}{}:
		observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/collectors/run", "200").Inc()
		observability.APIRequestDurationSeconds.WithLabelValues(r.Method, "/api/v1/collectors/run").Observe(time.Since(start).Seconds())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":  "triggered",
			"message": "collection trigger deposited; the loop will run it (a run may already be pending)",
		})
	default:
		// One pending run already — an honest refusal, not a dropped token.
		observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/collectors/run", "429").Inc()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"status":  "busy",
			"message": "a collection run is already pending; retry when the current one completes",
		})
	}
}
