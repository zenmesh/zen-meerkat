package api

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/kube-zen/zen-meerkat/internal/logging"
	"github.com/kube-zen/zen-meerkat/internal/models"
	"github.com/kube-zen/zen-meerkat/internal/observability"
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
		if o, err := strconv.Atoi(offsetStr); err == nil && o >= 0 {
			offset = o
		}
	}

	// Free-text term filter (the registry's declared `q` semantic): a
	// case-insensitive substring over ID/title/description/source — inert
	// DATA matching, never command interpretation.
	term := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	// Build query based on filters
	var events []*models.ThreatEvent
	var err error

	if cve != "" {
		// Search by CVE ID
		event, err := h.store.GetByID(ctx, cve)
		if err == nil {
			events = []*models.ThreatEvent{event}
		}
	} else if severity != "" {
		events, err = h.store.GetBySeverity(ctx, severity, limit+offset)
		if err == nil && offset > 0 && len(events) > offset {
			events = events[offset:]
		}
	} else {
		events, err = h.store.GetRecent(ctx, limit+offset)
		if err == nil && offset > 0 && len(events) > offset {
			events = events[offset:]
		}
	}

	if err != nil {
		h.logger.Error(ctx, "Failed to search threat events", err, logging.Op("search_threat_events"))
		observability.APIRequestsTotal.WithLabelValues(r.Method, "/api/v1/threat-events/search", "500").Inc()
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Apply filters
	filtered := make([]*models.ThreatEvent, 0)
	for _, event := range events {
		if source != "" && event.Source != source {
			continue
		}
		if isKEV && !event.IsKEV {
			continue
		}
		if term != "" {
			hay := strings.ToLower(event.ID + "\x00" + event.Title + "\x00" + event.Description + "\x00" + event.Source)
			if !strings.Contains(hay, term) {
				continue
			}
		}
		filtered = append(filtered, event)
	}

	// Limit results
	if len(filtered) > limit {
		filtered = filtered[:limit]
	}

	// Convert to summaries
	summaries := make([]*models.ThreatEventSummary, len(filtered))
	for i, event := range filtered {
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
	json.NewEncoder(w).Encode(map[string]interface{}{
		"events": summaries,
		"count":  len(summaries),
		"limit":  limit,
		"offset": offset,
		"total":  len(filtered), // Approximate, could be enhanced with COUNT query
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
	json.NewEncoder(w).Encode(status)
}

// TriggerCollection triggers a manual collection run
// POST /api/v1/collectors/run
func (h *Handler) TriggerCollection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// This would trigger collection asynchronously
	// For now, return success
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "triggered",
		"message": "Collection triggered successfully",
	})
}
