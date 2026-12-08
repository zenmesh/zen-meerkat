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
)

// ThreatEventStore interface for data access
type ThreatEventStore interface {
	GetRecent(ctx context.Context, limit int) ([]*models.ThreatEvent, error)
	GetByID(ctx context.Context, id string) (*models.ThreatEvent, error)
	GetBySeverity(ctx context.Context, severity string, limit int) ([]*models.ThreatEvent, error)
	// Search applies filters in the QUERY (not after a bounded fetch):
	// filtering a window after fetching silently misses matches outside
	// it — a false-negative class for a search. total is the honest
	// global match count.
	Search(ctx context.Context, f SearchFilter) ([]*models.ThreatEvent, int, error)
	RecordCollectorRun(ctx context.Context, collectorName string, status string, eventsCollected, eventsStored int, durationMs int, errorMsg string) error
	GetCollectorStatus(ctx context.Context) (map[string]interface{}, error)
}

// SearchFilter carries validated search parameters (free-text term is a
// data pattern, never SQL syntax — the store escapes wildcards).
type SearchFilter struct {
	Severity string
	Source   string
	IsKEV    bool
	Term     string
	Limit    int
	Offset   int
}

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

	// Check database connectivity (only if store is *Store)
	if store, ok := h.store.(*Store); ok {
		var eventCount int64
		err := store.db.QueryRow(ctx, "SELECT COUNT(*) FROM threat_events WHERE ingested_at >= NOW() - INTERVAL '24 hours'").Scan(&eventCount)
		if err != nil {
			status = "degraded"
			h.logger.Warn(ctx, "Health check: database query failed", logging.Op("health"), logging.String("error", err.Error()))
		}

		// Get last poll time from collector_runs
		var lastPoll time.Time
		err = store.db.QueryRow(ctx, "SELECT MAX(started_at) FROM collector_runs").Scan(&lastPoll)
		if err != nil {
			// No runs yet, use current time
			lastPoll = time.Now()
		}

		healthStatus := &models.HealthStatus{
			Status:     status,
			Collectors: collectors,
			LastPoll:   lastPoll,
			EventCount: eventCount,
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

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"enriched":  enriched,
		"not_found": notFound,
		"count":     len(enriched),
	})
}
