package collectors

import (
	"context"
	"testing"

	"github.com/kube-zen/zen-meerkat/internal/models"
)

// mockCollector is a test implementation of Collector
type mockCollector struct {
	name      string
	events    []*models.ThreatEvent
	err       error
	callCount int
}

func (m *mockCollector) Collect(ctx context.Context) ([]*models.ThreatEvent, error) {
	m.callCount++
	return m.events, m.err
}

func (m *mockCollector) Name() string {
	return m.name
}

func TestNewRegistry(t *testing.T) {
	registry := NewRegistry()

	if registry == nil {
		t.Fatal("NewRegistry returned nil")
	}

	if registry.collectors == nil {
		t.Error("collectors slice is nil")
	}

	if len(registry.collectors) != 0 {
		t.Errorf("expected empty registry, got %d collectors", len(registry.collectors))
	}
}

func TestRegistry_Register(t *testing.T) {
	registry := NewRegistry()

	collector1 := &mockCollector{name: "collector1"}
	collector2 := &mockCollector{name: "collector2"}

	registry.Register(collector1)
	registry.Register(collector2)

	if len(registry.collectors) != 2 {
		t.Errorf("expected 2 collectors, got %d", len(registry.collectors))
	}

	if registry.collectors[0] != collector1 {
		t.Error("first collector mismatch")
	}

	if registry.collectors[1] != collector2 {
		t.Error("second collector mismatch")
	}
}

func TestRegistry_GetAll(t *testing.T) {
	registry := NewRegistry()

	collector1 := &mockCollector{name: "collector1"}
	collector2 := &mockCollector{name: "collector2"}

	registry.Register(collector1)
	registry.Register(collector2)

	all := registry.GetAll()

	if len(all) != 2 {
		t.Errorf("expected 2 collectors, got %d", len(all))
	}
}

func TestRegistry_CollectAll_Success(t *testing.T) {
	registry := NewRegistry()

	event1 := &models.ThreatEvent{ID: "CVE-2024-1234"}
	event2 := &models.ThreatEvent{ID: "CVE-2024-5678"}
	event3 := &models.ThreatEvent{ID: "CVE-2024-9999"}

	collector1 := &mockCollector{
		name:   "collector1",
		events: []*models.ThreatEvent{event1, event2},
	}

	collector2 := &mockCollector{
		name:   "collector2",
		events: []*models.ThreatEvent{event3},
	}

	registry.Register(collector1)
	registry.Register(collector2)

	ctx := context.Background()
	allEvents, err := registry.CollectAll(ctx)

	if err != nil {
		t.Fatalf("CollectAll failed: %v", err)
	}

	if len(allEvents) != 3 {
		t.Errorf("expected 3 events, got %d", len(allEvents))
	}

	if collector1.callCount != 1 {
		t.Errorf("expected collector1 to be called once, got %d", collector1.callCount)
	}

	if collector2.callCount != 1 {
		t.Errorf("expected collector2 to be called once, got %d", collector2.callCount)
	}
}

func TestRegistry_CollectAll_WithErrors(t *testing.T) {
	registry := NewRegistry()

	event1 := &models.ThreatEvent{ID: "CVE-2024-1234"}

	collector1 := &mockCollector{
		name:   "collector1",
		events: []*models.ThreatEvent{event1},
		err:    nil,
	}

	collector2 := &mockCollector{
		name:   "collector2",
		events: nil,
		err:    context.DeadlineExceeded, // Simulate error
	}

	collector3 := &mockCollector{
		name:   "collector3",
		events: []*models.ThreatEvent{{ID: "CVE-2024-5678"}},
		err:    nil,
	}

	registry.Register(collector1)
	registry.Register(collector2)
	registry.Register(collector3)

	ctx := context.Background()
	allEvents, err := registry.CollectAll(ctx)

	// Should not return error, but continue with successful collectors
	if err != nil {
		t.Fatalf("CollectAll should not fail on individual collector errors: %v", err)
	}

	// Should have events from collector1 and collector3
	if len(allEvents) != 2 {
		t.Errorf("expected 2 events from successful collectors, got %d", len(allEvents))
	}
}

func TestRegistry_CollectAll_EmptyResults(t *testing.T) {
	registry := NewRegistry()

	collector1 := &mockCollector{
		name:   "collector1",
		events: []*models.ThreatEvent{},
	}

	collector2 := &mockCollector{
		name:   "collector2",
		events: []*models.ThreatEvent{},
	}

	registry.Register(collector1)
	registry.Register(collector2)

	ctx := context.Background()
	allEvents, err := registry.CollectAll(ctx)

	if err != nil {
		t.Fatalf("CollectAll failed: %v", err)
	}

	if len(allEvents) != 0 {
		t.Errorf("expected 0 events, got %d", len(allEvents))
	}
}

func TestRegistry_CollectAll_NoCollectors(t *testing.T) {
	registry := NewRegistry()

	ctx := context.Background()
	allEvents, err := registry.CollectAll(ctx)

	if err != nil {
		t.Fatalf("CollectAll failed: %v", err)
	}

	if len(allEvents) != 0 {
		t.Errorf("expected 0 events, got %d", len(allEvents))
	}
}
