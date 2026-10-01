//go:build integration
// +build integration

package normalizer

import (
	"context"
	"testing"
	"time"

	"github.com/kube-zen/zen-meerkat/internal/models"
	"go.uber.org/zap"
)

// TestNormalizer_Integration_EPSSEnrichment tests the full normalization pipeline with EPSS enrichment
func TestNormalizer_Integration_EPSSEnrichment(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	logger := zap.NewNop()
	norm := NewNormalizer(logger)

	events := []*models.ThreatEvent{
		{
			ID:        "CVE-2024-1234",
			Source:    "NVD",
			Type:      "CVE",
			Severity:  "high",
			CVSS:      7.5,
			Checksum:  "checksum1",
			Updated:   time.Now(),
			Published: time.Now(),
		},
		{
			ID:        "CVE-2024-5678",
			Source:    "NVD",
			Type:      "CVE",
			Severity:  "critical",
			CVSS:      9.5,
			Checksum:  "checksum2",
			Updated:   time.Now(),
			Published: time.Now(),
		},
	}

	ctx := context.Background()
	normalized, err := norm.Normalize(ctx, events)

	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	if len(normalized) != 2 {
		t.Errorf("expected 2 normalized events, got %d", len(normalized))
	}

	// EPSS scores may or may not be available (depends on API)
	// But the process should complete without error
	for _, event := range normalized {
		if event.ID == "" {
			t.Error("event ID should not be empty")
		}

		if event.Checksum == "" {
			t.Error("event checksum should be set")
		}
	}
}

// TestNormalizer_Integration_KEVEnrichment tests KEV enrichment across sources
func TestNormalizer_Integration_KEVEnrichment(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping integration test in short mode")
	}

	logger := zap.NewNop()
	norm := NewNormalizer(logger)

	now := time.Now()
	events := []*models.ThreatEvent{
		{
			ID:        "CVE-2024-1234",
			Source:    "CISA_KEV",
			Type:      "KEV",
			Severity:  "critical",
			CVSS:      9.0,
			IsKEV:     true,
			Checksum:  "kev-checksum",
			Updated:   now,
			Published: now,
		},
		{
			ID:        "CVE-2024-1234", // Same CVE from NVD
			Source:    "NVD",
			Type:      "CVE",
			Severity:  "high",
			CVSS:      7.5,
			IsKEV:     false,
			Checksum:  "nvd-checksum",
			Updated:   now,
			Published: now,
		},
	}

	ctx := context.Background()
	normalized, err := norm.Normalize(ctx, events)

	if err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	// Should deduplicate, but NVD event should be enriched with KEV status
	foundKEV := false
	for _, event := range normalized {
		if event.ID == "CVE-2024-1234" && event.IsKEV {
			foundKEV = true
			if event.Severity != "critical" {
				t.Error("KEV event should have critical severity")
			}
		}
	}

	if !foundKEV {
		t.Error("expected to find KEV-enriched event")
	}
}

