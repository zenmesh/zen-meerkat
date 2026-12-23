package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/enrichment"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/observability"
	"github.com/zenmesh/zen-meerkat/internal/storage"
)

// ThreatEventStore interface for data access
// ThreatEventStore is the storage contract (lives in internal/storage;
// aliased here for handler ergonomics).
type ThreatEventStore = storage.ThreatEventStore

// SearchFilter is the validated search-parameter carrier.
type SearchFilter = storage.SearchFilter

// Handler handles HTTP requests for threat events
type Handler struct {
	logger            *logging.Logger
	store             ThreatEventStore
	enrichmentService *enrichment.Service
	collectionTrigger chan struct{}
}

// NewHandler creates a new API handler
func NewHandler(logger *logging.Logger, store ThreatEventStore) *Handler {
	return &Handler{
		logger: logger,
		store:  store,
	}
}

// SetEnrichmentService sets the enrichment service (optional)
func (h *Handler) SetEnrichmentService(service *enrichment.Service) {
	h.enrichmentService = service
}

// SetCollectionTrigger wires the documented collectors.run surface to the
// real collection loop (a one-token deposit per trigger; nil = collectors
// are not running and the endpoint says so honestly).
func (h *Handler) SetCollectionTrigger(ch chan struct{}) {
	h.collectionTrigger = ch
}

// GetThreatEvents returns recent threat events
// GET /api/v1/threat-events?limit=100&severity=critical
func (h *Handler) GetThreatEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()

	// Parse query params
	limitStr := r.URL.Query().Get("limit")
	limit := 100
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 && l <= 1000 {
			limit = l
		}
	}

	severity := r.URL.Query().Get("severity")

	var events []*models.ThreatEvent
	var err error

	if severity != "" {
		events, err = h.store.GetBySeverity(ctx, severity, limit)
	} else {
		events, err = h.store.GetRecent(ctx, limit)
	}

	if err != nil {
		h.logger.Error(ctx, "Failed to fetch threat events", err, logging.Op("get_threat_events"))
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Convert to summaries for UI
	summaries := make([]*models.ThreatEventSummary, len(events))
	for i, event := range events {
		summaries[i] = &models.ThreatEventSummary{
			ID:        event.ID,
			Title:     event.Title,
			Severity:  event.Severity,
			CVSS:      event.CVSS,
			IsKEV:     event.IsKEV,
			RiskScore: event.RiskScore,
			Published: event.Published,
			Actions:   event.Actions,
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"events": summaries,
		"count":  len(summaries),
		"limit":  limit,
	})
}

// GetThreatEvent returns a specific threat event by ID
// GET /api/v1/threat-events/{id}
func (h *Handler) GetThreatEvent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx := r.Context()

	// Extract ID from path
	path := r.URL.Path
	id := path[strings.LastIndex(path, "/")+1:]

	if id == "" || id == "threat-events" {
		http.Error(w, "Invalid threat event ID", http.StatusBadRequest)
		return
	}

	event, err := h.store.GetByID(ctx, id)
	if err != nil || event == nil {
		h.logger.Error(ctx, "Failed to fetch threat event", err, logging.Op("get_threat_event"), logging.String("id", id))
		http.Error(w, "Not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(event)
}

// Health returns health status with database connectivity check
// GET /health
func (h *Handler) Health(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	status := "healthy"
	collectors := []string{"NVD", "CISA_KEV", "GITHUB"}

	// Stores that can answer health questions (the CRD store queries its
	// resources; the memory store reports in-process state).
	if hs, ok := h.store.(storage.HealthReporter); ok {
		health, err := hs.HealthStatus(ctx)
		if err != nil {
			status = "degraded"
			h.logger.Warn(ctx, "Health check: store query failed", logging.Op("health"), logging.String("error", err.Error()))
			health = &storage.HealthSnapshot{
				Status:     status,
				LastPoll:   time.Now(),
				EventCount: 0,
			}
		} else {
			if health.Status != "" {
				status = health.Status
			}
			if health.Collectors == nil {
				health.Collectors = collectors
			}
			health.Status = status
			health.Collectors = collectors
		}

		if status == "healthy" {
			observability.HealthCheckStatus.WithLabelValues("store").Set(1)
		} else {
			observability.HealthCheckStatus.WithLabelValues("store").Set(0)
		}
		healthStatus := &models.HealthStatus{
			Status:     status,
			Collectors: health.Collectors,
			LastPoll:   health.LastPoll,
			EventCount: health.EventCount,
			Timestamp:  time.Now(),
		}

		w.Header().Set("Content-Type", "application/json")
		if status == "healthy" {
			w.WriteHeader(http.StatusOK)
		} else {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(healthStatus)
		return
	}

	// Fallback if store doesn't support health checks
	healthStatus := &models.HealthStatus{
		Status:     status,
		Collectors: collectors,
		LastPoll:   time.Now(),
		EventCount: 0,
		Timestamp:  time.Now(),
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(healthStatus)
}

// EnrichCVEs enriches CVEs with EPSS and KEV data
// POST /api/v1/enrich/cves
func (h *Handler) EnrichCVEs(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if h.enrichmentService == nil {
		http.Error(w, "Enrichment service not available", http.StatusServiceUnavailable)
		return
	}

	ctx := r.Context()

	// Bound the request body BEFORE decode: the batch limit (1000 CVEs)
	// makes any body beyond ~1 MiB hostile padding, not input.
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)

	var request struct {
		CVEs []string `json:"cves"`
	}

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		http.Error(w, "Invalid request body", http.StatusBadRequest)
		return
	}

	if len(request.CVEs) == 0 {
		http.Error(w, "No CVEs provided", http.StatusBadRequest)
		return
	}

	// Limit batch size
	if len(request.CVEs) > 1000 {
		http.Error(w, "Too many CVEs (max 1000)", http.StatusBadRequest)
		return
	}

	start := time.Now()
	enriched, notFound, err := h.enrichmentService.EnrichCVEs(ctx, request.CVEs)
	duration := time.Since(start)

	// Record metrics
	observability.EnrichmentCVEsEnriched.Observe(float64(len(enriched)))
	observability.EnrichmentDurationSeconds.WithLabelValues("enrich_batch").Observe(duration.Seconds())

	if err != nil {
		observability.EnrichmentRequestsTotal.WithLabelValues("error").Inc()
		observability.EnrichmentErrorsTotal.WithLabelValues("api_error").Inc()
		h.logger.Error(ctx, "Failed to enrich CVEs", err, logging.Op("enrich_cves"), logging.Int("count", len(request.CVEs)))
		http.Error(w, "Enrichment failed", http.StatusInternalServerError)
		return
	}

	observability.EnrichmentRequestsTotal.WithLabelValues("success").Inc()

	// THE KEV CATALOG STATE rides the response (the PG-244 honesty): a
	// zero-count catalog means the KEV store never loaded — is_kev: false
	// in this response is "unknown", not "not in KEV". The consumer checks
	// this before trusting the KEV verdicts.
	kevEntries, kevSource := h.enrichmentService.KevCatalogStats()

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"enriched":  enriched,
		"not_found": notFound,
		"count":     len(enriched),
		"kev_catalog": map[string]interface{}{
			"entries": kevEntries,
			"source":  kevSource,
		},
	})
}
