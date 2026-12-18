package enrichment

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/kev"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/policy"
	"github.com/zenmesh/zen-meerkat/internal/storage"
)

// mockEPSSEnricher is a mock implementation of EPSSEnricher for testing
type mockEPSSEnricher struct {
	enrichBatchFunc func(ctx context.Context, cveIDs []string) (map[string]float64, error)
}

func (m *mockEPSSEnricher) EnrichBatch(ctx context.Context, cveIDs []string) (map[string]float64, error) {
	if m.enrichBatchFunc != nil {
		return m.enrichBatchFunc(ctx, cveIDs)
	}
	return make(map[string]float64), nil
}

// mockKEVStore is a mock implementation of KEV Store for testing
type mockKEVStore struct {
	batchIsKEVFunc func(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord
}

func (m *mockKEVStore) CatalogStats() (int, string) {
	return 0, "none"
}

func (m *mockKEVStore) BatchIsKEV(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord {
	if m.batchIsKEVFunc != nil {
		return m.batchIsKEVFunc(ctx, cveIDs)
	}
	return make(map[string]*kev.KEVRecord)
}

func TestNewService(t *testing.T) {
	logger := logging.NewLogger("test")
	epssEnricher := &mockEPSSEnricher{}
	kevStore := &mockKEVStore{}
	var events storage.ThreatEventStore // nil for unit tests
	policyEngine := policy.NewEngine(logger)

	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)

	if service == nil {
		t.Fatal("NewService returned nil")
	}

	if service.logger == nil {
		t.Error("logger is nil")
	}

	if service.epssEnricher == nil {
		t.Error("epssEnricher is nil")
	}

	if service.kevStore == nil {
		t.Error("kevStore is nil")
	}

	if service.policyEngine == nil {
		t.Error("policyEngine is nil")
	}
}

func TestService_EnrichCVEs_EmptyList(t *testing.T) {
	logger := logging.NewLogger("test")
	epssEnricher := &mockEPSSEnricher{}
	kevStore := &mockKEVStore{}
	var events storage.ThreatEventStore // nil for unit tests
	policyEngine := policy.NewEngine(logger)

	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)
	ctx := context.Background()

	enriched, notFound, err := service.EnrichCVEs(ctx, []string{})
	if err != nil {
		t.Fatalf("EnrichCVEs failed: %v", err)
	}

	if enriched != nil {
		t.Errorf("Expected nil enriched, got %v", enriched)
	}

	if notFound != nil {
		t.Errorf("Expected nil notFound, got %v", notFound)
	}
}

func TestService_EnrichCVEs_Success(t *testing.T) {
	logger := logging.NewLogger("test")
	policyEngine := policy.NewEngine(logger)

	// Mock EPSS enricher
	epssEnricher := &mockEPSSEnricher{
		enrichBatchFunc: func(ctx context.Context, cveIDs []string) (map[string]float64, error) {
			result := make(map[string]float64)
			for _, cveID := range cveIDs {
				if cveID == "CVE-2024-1234" {
					result[cveID] = 0.75
				}
			}
			return result, nil
		},
	}

	// Mock KEV store
	kevStore := &mockKEVStore{
		batchIsKEVFunc: func(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord {
			result := make(map[string]*kev.KEVRecord)
			for _, cveID := range cveIDs {
				if cveID == "CVE-2024-5678" {
					result[cveID] = &kev.KEVRecord{
						CVE:         cveID,
						Vendor:      "Test Vendor",
						Product:     "Test Product",
						Description: "Test Description",
						DateAdded:   time.Now(),
					}
				}
			}
			return result
		},
	}

	var events storage.ThreatEventStore // nil — no stored metadata for this test
	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)
	ctx := context.Background()

	cveIDs := []string{"CVE-2024-1234", "CVE-2024-5678"}
	enriched, notFound, err := service.EnrichCVEs(ctx, cveIDs)

	if err != nil {
		t.Fatalf("EnrichCVEs failed: %v", err)
	}

	if len(enriched) != 2 {
		t.Errorf("Expected 2 enriched CVEs, got %d", len(enriched))
	}

	if len(notFound) != 0 {
		t.Errorf("Expected 0 not found, got %d", len(notFound))
	}

	// Check first CVE (has EPSS)
	foundCVE1 := false
	for _, cve := range enriched {
		if cve.CVE == "CVE-2024-1234" {
			foundCVE1 = true
			if cve.EPSS == nil || *cve.EPSS != 0.75 {
				t.Errorf("Expected EPSS 0.75, got %v", cve.EPSS)
			}
			if cve.IsKEV {
				t.Error("CVE-2024-1234 should not be KEV")
			}
		}
	}
	if !foundCVE1 {
		t.Error("CVE-2024-1234 not found in enriched results")
	}

	// Check second CVE (is KEV)
	foundCVE2 := false
	for _, cve := range enriched {
		if cve.CVE == "CVE-2024-5678" {
			foundCVE2 = true
			if !cve.IsKEV {
				t.Error("CVE-2024-5678 should be KEV")
			}
			if cve.KEVRecord == nil {
				t.Error("KEVRecord should not be nil for KEV CVE")
			}
			if cve.Severity != "critical" {
				t.Errorf("Expected severity 'critical' for KEV, got '%s'", cve.Severity)
			}
		}
	}
	if !foundCVE2 {
		t.Error("CVE-2024-5678 not found in enriched results")
	}
}

func TestService_EnrichCVEs_EPSSError(t *testing.T) {
	logger := logging.NewLogger("test")
	policyEngine := policy.NewEngine(logger)

	// Mock EPSS enricher that returns an error
	epssEnricher := &mockEPSSEnricher{
		enrichBatchFunc: func(ctx context.Context, cveIDs []string) (map[string]float64, error) {
			return nil, context.DeadlineExceeded
		},
	}

	kevStore := &mockKEVStore{}
	var events storage.ThreatEventStore // nil for unit tests
	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)
	ctx := context.Background()

	cveIDs := []string{"CVE-2024-1234"}
	enriched, notFound, err := service.EnrichCVEs(ctx, cveIDs)

	// Should not return error, but continue without EPSS
	if err != nil {
		t.Fatalf("EnrichCVEs should continue despite EPSS error, got: %v", err)
	}

	// Should still process CVEs without EPSS
	if len(enriched) == 0 && len(notFound) == 0 {
		t.Error("Expected some results even with EPSS error")
	}
}

// THE ABSENCE LAW ON THE WIRE (the 2026-12-18 fix): no EPSS observation
// marshals as null — never as a measured zero — so every consumer can
// tell "unobserved" from "0.0 observed".
func TestService_EnrichCVEs_AbsentEPSSMarshalsNull(t *testing.T) {
	logger := logging.NewLogger("test")
	policyEngine := policy.NewEngine(logger)

	epssEnricher := &mockEPSSEnricher{
		enrichBatchFunc: func(ctx context.Context, cveIDs []string) (map[string]float64, error) {
			return map[string]float64{}, nil // nothing observed
		},
	}
	kevStore := &mockKEVStore{
		batchIsKEVFunc: func(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord {
			result := make(map[string]*kev.KEVRecord)
			for _, cveID := range cveIDs {
				result[cveID] = &kev.KEVRecord{CVE: cveID, Vendor: "V", DateAdded: time.Now()}
			}
			return result
		},
	}
	var events storage.ThreatEventStore
	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)

	enriched, _, err := service.EnrichCVEs(context.Background(), []string{"CVE-2024-1234"})
	if err != nil {
		t.Fatalf("EnrichCVEs failed: %v", err)
	}
	if len(enriched) != 1 {
		t.Fatalf("KEV membership alone must enrich, got %d", len(enriched))
	}

	out, err := json.Marshal(enriched[0])
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}
	if !strings.Contains(string(out), `"epss":null`) {
		t.Errorf("absent EPSS must marshal as null, got %s", out)
	}
	if strings.Contains(string(out), `"epss":0`) {
		t.Errorf("absent EPSS must never present as a measured zero, got %s", out)
	}
}

func TestService_EnrichCVEs_NoData(t *testing.T) {
	logger := logging.NewLogger("test")
	policyEngine := policy.NewEngine(logger)

	// Mock enrichers that return no data
	epssEnricher := &mockEPSSEnricher{
		enrichBatchFunc: func(ctx context.Context, cveIDs []string) (map[string]float64, error) {
			return make(map[string]float64), nil
		},
	}

	kevStore := &mockKEVStore{
		batchIsKEVFunc: func(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord {
			return make(map[string]*kev.KEVRecord)
		},
	}

	var events storage.ThreatEventStore // nil for unit tests
	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)
	ctx := context.Background()

	cveIDs := []string{"CVE-2024-9999"}
	enriched, notFound, err := service.EnrichCVEs(ctx, cveIDs)

	if err != nil {
		t.Fatalf("EnrichCVEs failed: %v", err)
	}

	// CVE with no EPSS, KEV, or CVSS should be in notFound
	if len(enriched) != 0 {
		t.Errorf("Expected 0 enriched, got %d", len(enriched))
	}

	if len(notFound) != 1 {
		t.Errorf("Expected 1 not found, got %d", len(notFound))
	}

	if notFound[0] != "CVE-2024-9999" {
		t.Errorf("Expected 'CVE-2024-9999' in notFound, got '%s'", notFound[0])
	}
}

func TestService_EnrichCVEs_KEVUpgradesSeverity(t *testing.T) {
	logger := logging.NewLogger("test")
	policyEngine := policy.NewEngine(logger)

	epssEnricher := &mockEPSSEnricher{
		enrichBatchFunc: func(ctx context.Context, cveIDs []string) (map[string]float64, error) {
			return make(map[string]float64), nil
		},
	}

	// Mock KEV store with a CVE that has non-critical severity
	kevStore := &mockKEVStore{
		batchIsKEVFunc: func(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord {
			result := make(map[string]*kev.KEVRecord)
			for _, cveID := range cveIDs {
				if cveID == "CVE-2024-1234" {
					result[cveID] = &kev.KEVRecord{
						CVE: cveID,
					}
				}
			}
			return result
		},
	}

	var events storage.ThreatEventStore // nil for unit tests
	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)
	ctx := context.Background()

	// This test would need DB metadata to set severity, but we can test the KEV upgrade logic
	// For now, test that KEV CVEs are marked correctly
	cveIDs := []string{"CVE-2024-1234"}
	enriched, _, err := service.EnrichCVEs(ctx, cveIDs)

	if err != nil {
		t.Fatalf("EnrichCVEs failed: %v", err)
	}

	if len(enriched) == 0 {
		t.Fatal("Expected at least one enriched CVE")
	}

	found := false
	for _, cve := range enriched {
		if cve.CVE == "CVE-2024-1234" {
			found = true
			if !cve.IsKEV {
				t.Error("CVE should be marked as KEV")
			}
			// Note: Severity upgrade to critical happens only if we have metadata
			// Without DB, severity will be empty, but KEV flag should be set
		}
	}

	if !found {
		t.Error("CVE-2024-1234 not found in enriched results")
	}
}

func TestService_EnrichCVEs_RiskScoreCalculation(t *testing.T) {
	logger := logging.NewLogger("test")
	policyEngine := policy.NewEngine(logger)

	epssEnricher := &mockEPSSEnricher{
		enrichBatchFunc: func(ctx context.Context, cveIDs []string) (map[string]float64, error) {
			result := make(map[string]float64)
			for _, cveID := range cveIDs {
				if cveID == "CVE-2024-1234" {
					result[cveID] = 0.85 // High EPSS
				}
			}
			return result, nil
		},
	}

	kevStore := &mockKEVStore{}
	var events storage.ThreatEventStore // nil for unit tests
	service := NewService(logger, epssEnricher, kevStore, events, policyEngine)
	ctx := context.Background()

	cveIDs := []string{"CVE-2024-1234"}
	enriched, _, err := service.EnrichCVEs(ctx, cveIDs)

	if err != nil {
		t.Fatalf("EnrichCVEs failed: %v", err)
	}

	if len(enriched) == 0 {
		t.Fatal("Expected at least one enriched CVE")
	}

	// Risk score should be calculated by policy engine
	// Even without CVSS, EPSS should contribute to risk score
	for _, cve := range enriched {
		if cve.CVE == "CVE-2024-1234" {
			if cve.RiskScore == 0 {
				t.Error("Risk score should be calculated")
			}
		}
	}
}
