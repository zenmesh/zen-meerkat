package normalizer

import (
	"context"
	"testing"
	"time"

	"github.com/kube-zen/zen-meerkat/internal/logging"
	"github.com/kube-zen/zen-meerkat/internal/models"
)

func TestNewNormalizer(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	if norm == nil {
		t.Fatal("NewNormalizer returned nil")
	}

	if norm.logger == nil {
		t.Error("logger is nil")
	}

	if norm.kevLookup == nil {
		t.Error("kevLookup is nil")
	}

	if norm.epssEnricher == nil {
		t.Error("epssEnricher is nil")
	}
}

func TestNormalizer_Normalize_EmptyEvents(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	ctx := context.Background()
	events := []*models.ThreatEvent{}

	normalized, err := norm.Normalize(ctx, events)
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	if len(normalized) != 0 {
		t.Errorf("expected empty normalized events, got %d", len(normalized))
	}
}

func TestNormalizer_Normalize_Deduplication(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	now := time.Now()
	events := []*models.ThreatEvent{
		{
			ID:       "CVE-2024-1234",
			Source:   "NVD",
			Type:     "CVE",
			Severity: "high",
			CVSS:     7.5,
			Checksum: "checksum1",
			Updated:  now,
		},
		{
			ID:       "CVE-2024-1234",
			Source:   "NVD",
			Type:     "CVE",
			Severity: "high",
			CVSS:     7.5,
			Checksum: "checksum1", // Same checksum = duplicate
			Updated:  now,
		},
		{
			ID:       "CVE-2024-5678",
			Source:   "NVD",
			Type:     "CVE",
			Severity: "critical",
			CVSS:     9.5,
			Checksum: "checksum2",
			Updated:  now,
		},
	}

	ctx := context.Background()
	normalized, err := norm.Normalize(ctx, events)
	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	if len(normalized) != 2 {
		t.Errorf("expected 2 normalized events after deduplication, got %d", len(normalized))
	}
}

func TestNormalizer_BuildKEVLookup(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	events := []*models.ThreatEvent{
		{
			ID:     "CVE-2024-1234",
			Source: "CISA_KEV",
		},
		{
			ID:     "CVE-2024-5678",
			Source: "NVD",
		},
		{
			ID:     "CVE-2024-1234", // Duplicate KEV
			Source: "CISA_KEV",
		},
	}

	norm.buildKEVLookup(events)

	if !norm.kevLookup["CVE-2024-1234"] {
		t.Error("expected CVE-2024-1234 to be in KEV lookup")
	}

	if norm.kevLookup["CVE-2024-5678"] {
		t.Error("expected CVE-2024-5678 to not be in KEV lookup")
	}
}

func TestNormalizer_EnrichEvent_KEV(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	// Build KEV lookup
	norm.kevLookup["CVE-2024-1234"] = true

	event := &models.ThreatEvent{
		ID:       "CVE-2024-1234",
		Source:   "NVD",
		Severity: "high",
		CVSS:     7.5,
		IsKEV:    false,
	}

	norm.enrichEvent(event)

	if !event.IsKEV {
		t.Error("expected event to be marked as KEV")
	}

	if event.Severity != "critical" {
		t.Errorf("expected severity to be upgraded to critical, got %s", event.Severity)
	}

	if event.RiskScore != 100.0 {
		t.Errorf("expected risk score to be 100.0, got %f", event.RiskScore)
	}
}

func TestNormalizer_EnrichEvent_SeverityNormalization(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	testCases := []struct {
		input    string
		expected string
	}{
		{"CRITICAL", "critical"},
		{"High", "high"},
		{"MEDIUM", "medium"},
		{"Low", "low"},
		{"unknown", "unknown"},
	}

	for _, tc := range testCases {
		event := &models.ThreatEvent{
			ID:       "CVE-2024-1234",
			Severity: tc.input,
		}

		norm.enrichEvent(event)

		if event.Severity != tc.expected {
			t.Errorf("expected severity %s, got %s", tc.expected, event.Severity)
		}
	}
}

func TestNormalizer_CalculateChecksum(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	now := time.Now()
	event := &models.ThreatEvent{
		ID:      "CVE-2024-1234",
		Source:  "NVD",
		Updated: now,
	}

	checksum1 := norm.calculateChecksum(event)
	checksum2 := norm.calculateChecksum(event)

	// Same input should produce same checksum
	if checksum1 != checksum2 {
		t.Error("expected same checksum for same input")
	}

	// Different input should produce different checksum
	event.Updated = now.Add(time.Hour)
	checksum3 := norm.calculateChecksum(event)

	if checksum1 == checksum3 {
		t.Error("expected different checksum for different input")
	}

	// Checksum should be hex string
	if len(checksum1) != 64 {
		t.Errorf("expected checksum length 64 (SHA256 hex), got %d", len(checksum1))
	}
}

func TestNormalizer_ExtractComponents(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	testCases := []struct {
		description string
		expected    []string
	}{
		{
			"Vulnerability in Kubernetes container runtime",
			[]string{"kubernetes"},
		},
		{
			"Security issue in Docker and containerd",
			[]string{"docker", "containerd"},
		},
		{
			"PostgreSQL and MySQL database vulnerability",
			[]string{"postgres", "mysql"},
		},
		{
			"Golang and Python library issue",
			[]string{"golang", "python"},
		},
		{
			"No known components mentioned",
			[]string{},
		},
		{
			"Kubernetes kubernetes kubernetes", // Duplicate
			[]string{"kubernetes"},             // Should deduplicate
		},
	}

	for _, tc := range testCases {
		components := norm.extractComponents(tc.description)

		if len(components) != len(tc.expected) {
			t.Errorf("expected %d components, got %d for: %s", len(tc.expected), len(components), tc.description)
			continue
		}

		componentMap := make(map[string]bool)
		for _, c := range components {
			componentMap[c] = true
		}

		for _, expected := range tc.expected {
			if !componentMap[expected] {
				t.Errorf("expected component %s not found in: %v", expected, components)
			}
		}
	}
}

func TestNormalizer_Deduplicate(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	now := time.Now()
	later := now.Add(time.Hour)

	events := []*models.ThreatEvent{
		{
			ID:      "CVE-2024-1234",
			Updated: now,
		},
		{
			ID:      "CVE-2024-1234",
			Updated: later, // More recent
		},
		{
			ID:      "CVE-2024-5678",
			Updated: now,
		},
	}

	deduplicated := norm.Deduplicate(events)

	if len(deduplicated) != 2 {
		t.Errorf("expected 2 deduplicated events, got %d", len(deduplicated))
	}

	// Should keep the more recent version
	for _, event := range deduplicated {
		if event.ID == "CVE-2024-1234" {
			if !event.Updated.Equal(later) {
				t.Errorf("expected CVE-2024-1234 to have later timestamp")
			}
		}
	}
}

func TestNormalizer_EnrichEvent_ChecksumGeneration(t *testing.T) {
	logger := logging.NewLogger("normalizer-test")
	norm := NewNormalizer(logger)

	event := &models.ThreatEvent{
		ID:       "CVE-2024-1234",
		Source:   "NVD",
		Updated:  time.Now(),
		Checksum: "", // Empty checksum
	}

	norm.enrichEvent(event)

	if event.Checksum == "" {
		t.Error("expected checksum to be generated")
	}
}
