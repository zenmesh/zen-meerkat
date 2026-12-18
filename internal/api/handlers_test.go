package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

// mockStore is a test implementation of ThreatEventStore
type mockStore struct {
	recentEvents     []*models.ThreatEvent
	eventsByID       map[string]*models.ThreatEvent
	eventsBySeverity map[string][]*models.ThreatEvent
	err              error
	collectorStatus  map[string]interface{}
}

func (m *mockStore) GetRecent(ctx context.Context, limit int) ([]*models.ThreatEvent, error) {
	if m.err != nil {
		return nil, m.err
	}
	if limit > len(m.recentEvents) {
		return m.recentEvents, nil
	}
	return m.recentEvents[:limit], nil
}

func (m *mockStore) GetByID(ctx context.Context, id string) (*models.ThreatEvent, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.eventsByID[id], nil
}


func (m *mockStore) GetByIDs(ctx context.Context, ids []string) (map[string]*models.ThreatEvent, error) {
	out := make(map[string]*models.ThreatEvent, len(ids))
	for _, id := range ids {
		ev, err := m.GetByID(ctx, id)
		if err != nil {
			return nil, err
		}
		if ev != nil {
			out[id] = ev
		}
	}
	return out, nil
}

func (m *mockStore) GetBySeverity(ctx context.Context, severity string, limit int) ([]*models.ThreatEvent, error) {
	if m.err != nil {
		return nil, m.err
	}
	events := m.eventsBySeverity[severity]
	if limit > len(events) {
		return events, nil
	}
	return events[:limit], nil
}

func (m *mockStore) Store(ctx context.Context, events []*models.ThreatEvent) error {
	return nil
}

func (m *mockStore) Search(ctx context.Context, f SearchFilter) ([]*models.ThreatEvent, int, error) {
	if m.err != nil {
		return nil, 0, m.err
	}
	return m.recentEvents, len(m.recentEvents), nil
}

func (m *mockStore) RecordCollectorRun(ctx context.Context, collectorName string, status string, eventsCollected, eventsStored int, durationMs int, errorMsg string) error {
	if m.err != nil {
		return m.err
	}
	return nil
}

func (m *mockStore) GetCollectorStatus(ctx context.Context) (map[string]interface{}, error) {
	if m.err != nil {
		return nil, m.err
	}
	if m.collectorStatus != nil {
		return m.collectorStatus, nil
	}
	return map[string]interface{}{}, nil
}

func TestNewHandler(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{}

	handler := NewHandler(logger, store)

	if handler == nil {
		t.Fatal("NewHandler returned nil")
	}

	if handler.logger == nil {
		t.Error("logger is nil")
	}

	if handler.store == nil {
		t.Error("store is nil")
	}
}

func TestHandler_GetThreatEvents_NoParams(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{
		recentEvents: []*models.ThreatEvent{
			{ID: "CVE-2024-1234", Title: "Test CVE", Severity: "high", CVSS: 7.5},
			{ID: "CVE-2024-5678", Title: "Another CVE", Severity: "critical", CVSS: 9.5},
		},
	}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/api/v1/threat-events", nil)
	w := httptest.NewRecorder()

	handler.GetThreatEvents(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("expected Content-Type application/json, got %s", w.Header().Get("Content-Type"))
	}
}

func TestHandler_GetThreatEvents_WithLimit(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{
		recentEvents: []*models.ThreatEvent{
			{ID: "CVE-2024-1234", Title: "Test CVE 1"},
			{ID: "CVE-2024-5678", Title: "Test CVE 2"},
			{ID: "CVE-2024-9999", Title: "Test CVE 3"},
		},
	}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/api/v1/threat-events?limit=2", nil)
	w := httptest.NewRecorder()

	handler.GetThreatEvents(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
}

func TestHandler_GetThreatEvents_WithSeverity(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{
		eventsBySeverity: map[string][]*models.ThreatEvent{
			"critical": {
				{ID: "CVE-2024-1234", Title: "Critical CVE", Severity: "critical"},
			},
		},
	}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/api/v1/threat-events?severity=critical", nil)
	w := httptest.NewRecorder()

	handler.GetThreatEvents(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
}

func TestHandler_GetThreatEvents_InvalidLimit(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{
		recentEvents: []*models.ThreatEvent{},
	}

	handler := NewHandler(logger, store)

	testCases := []struct {
		limitParam string
		name       string
	}{
		{"-1", "negative limit"},
		{"0", "zero limit"},
		{"abc", "non-numeric limit"},
		{"10000", "limit too high"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/v1/threat-events?limit="+tc.limitParam, nil)
			w := httptest.NewRecorder()

			handler.GetThreatEvents(w, req)

			// Should default to 100 or handle gracefully
			if w.Code != http.StatusOK {
				t.Errorf("expected status 200, got %d", w.Code)
			}
		})
	}
}

func TestHandler_GetThreatEvents_StoreError(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{
		err: context.DeadlineExceeded,
	}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/api/v1/threat-events", nil)
	w := httptest.NewRecorder()

	handler.GetThreatEvents(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Errorf("expected status 500, got %d", w.Code)
	}
}

func TestHandler_GetThreatEvent_Found(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{
		eventsByID: map[string]*models.ThreatEvent{
			"CVE-2024-1234": {
				ID:          "CVE-2024-1234",
				Title:       "Test CVE",
				Severity:    "high",
				CVSS:        7.5,
				Description: "Test description",
			},
		},
	}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/api/v1/threat-events/CVE-2024-1234", nil)
	w := httptest.NewRecorder()

	handler.GetThreatEvent(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("expected Content-Type application/json, got %s", w.Header().Get("Content-Type"))
	}
}

func TestHandler_GetThreatEvent_NotFound(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{
		eventsByID: map[string]*models.ThreatEvent{},
	}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/api/v1/threat-events/CVE-2024-9999", nil)
	w := httptest.NewRecorder()

	handler.GetThreatEvent(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected status 404, got %d", w.Code)
	}
}

func TestHandler_Health(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	store := &mockStore{}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/health", nil)
	w := httptest.NewRecorder()

	handler.Health(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}

	if w.Header().Get("Content-Type") != "application/json" {
		t.Errorf("expected Content-Type application/json, got %s", w.Header().Get("Content-Type"))
	}
}

func TestHandler_GetThreatEvents_SummaryFields(t *testing.T) {
	logger := logging.NewLogger("handlers-test")
	now := time.Now()
	store := &mockStore{
		recentEvents: []*models.ThreatEvent{
			{
				ID:        "CVE-2024-1234",
				Title:     "Test CVE",
				Severity:  "high",
				CVSS:      7.5,
				IsKEV:     false,
				Published: now,
				Actions:   []string{"brain_update"},
			},
		},
	}

	handler := NewHandler(logger, store)

	req := httptest.NewRequest("GET", "/api/v1/threat-events", nil)
	w := httptest.NewRecorder()

	handler.GetThreatEvents(w, req)

	if w.Code != http.StatusOK {
		t.Errorf("expected status 200, got %d", w.Code)
	}
}
