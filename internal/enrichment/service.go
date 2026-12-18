package enrichment

import (
	"context"
	"fmt"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/kev"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
	"github.com/zenmesh/zen-meerkat/internal/observability"
	"github.com/zenmesh/zen-meerkat/internal/policy"
	"github.com/zenmesh/zen-meerkat/internal/storage"
)

// EPSSEnricherInterface defines the interface for EPSS enrichment
type EPSSEnricherInterface interface {
	EnrichBatch(ctx context.Context, cveIDs []string) (map[string]float64, error)
}

// KEVStoreInterface defines the interface for KEV lookups
type KEVStoreInterface interface {
	BatchIsKEV(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord
	// CatalogStats exposes the catalog state: a zero count means the
	// KEV store never loaded — is_kev: false from an unloaded catalog is
	// "unknown", not "not in KEV" (the meerkat absence law).
	CatalogStats() (int, string)
}

// Service provides CVE enrichment with EPSS and KEV data
type Service struct {
	logger       *logging.Logger
	epssEnricher EPSSEnricherInterface
	kevStore     KEVStoreInterface
	events       storage.ThreatEventStore
	policyEngine *policy.Engine
}

// EnrichedCVE represents an enriched CVE with EPSS, KEV, and metadata.
// EPSS is a pointer on purpose: the meerkat absence law — no observation
// marshals as null, never as a measured zero (a real 0.0 observation
// marshals as 0; absence and zero stay distinguishable on the wire).
type EnrichedCVE struct {
	CVE            string                 `json:"cve"`
	EPSS           *float64               `json:"epss"`
	EPSSPercentile float64                `json:"epss_percentile,omitempty"`
	IsKEV          bool                   `json:"is_kev"`
	KEVRecord      *kev.KEVRecord         `json:"kev_record,omitempty"`
	CVSS           float64                `json:"cvss"`
	Severity       string                 `json:"severity"`
	RiskScore      float64                `json:"risk_score"`
	Title          string                 `json:"title,omitempty"`
	Description    string                 `json:"description,omitempty"`
	References     []string               `json:"references,omitempty"`
	Published      string                 `json:"published,omitempty"`
	Updated        string                 `json:"updated,omitempty"`
	Metadata       map[string]interface{} `json:"metadata,omitempty"`
}

// NewService creates a new enrichment service
func NewService(
	logger *logging.Logger,
	epssEnricher EPSSEnricherInterface,
	kevStore KEVStoreInterface,
	events storage.ThreatEventStore,
	policyEngine *policy.Engine,
) *Service {
	return &Service{
		logger:       logger,
		epssEnricher: epssEnricher,
		kevStore:     kevStore,
		events:       events,
		policyEngine: policyEngine,
	}
}

// EnrichCVEs enriches a batch of CVE IDs with EPSS and KEV data
func (s *Service) EnrichCVEs(ctx context.Context, cveIDs []string) ([]EnrichedCVE, []string, error) {
	if len(cveIDs) == 0 {
		return nil, nil, nil
	}

	s.logger.Info(ctx, "Enriching CVEs", logging.Op("enrich_cves"), logging.Int("count", len(cveIDs)))

	// Get EPSS scores
	epssScores, err := s.epssEnricher.EnrichBatch(ctx, cveIDs)
	if err != nil {
		observability.EnrichmentErrorsTotal.WithLabelValues("epss_fetch").Inc()
		s.logger.Warn(ctx, "Failed to enrich with EPSS", logging.Op("enrich_cves"), logging.String("error", err.Error()))
		// Continue without EPSS
	} else {
		observability.EnrichmentCacheHitsTotal.WithLabelValues("epss").Add(float64(len(epssScores)))
	}

	// Get KEV status
	kevRecords := s.kevStore.BatchIsKEV(ctx, cveIDs)

	// Get metadata from database
	metadataMap, err := s.getMetadataFromStore(ctx, cveIDs)
	if err != nil {
		observability.EnrichmentErrorsTotal.WithLabelValues("metadata_query").Inc()
		s.logger.Warn(ctx, "Failed to get metadata from database", logging.Op("enrich_cves"), logging.String("error", err.Error()))
		// Continue without metadata
	} else {
		observability.EnrichmentCacheHitsTotal.WithLabelValues("metadata").Add(float64(len(metadataMap)))
	}

	// Build enriched results
	enriched := make([]EnrichedCVE, 0, len(cveIDs))
	notFound := make([]string, 0)

	for _, cveID := range cveIDs {
		enrichedCVE := EnrichedCVE{
			CVE: cveID,
		}

		// EPSS score — absence stays nil (null on the wire)
		if epss, exists := epssScores[cveID]; exists {
			v := epss
			enrichedCVE.EPSS = &v
		}

		// KEV status
		if kevRecord, isKEV := kevRecords[cveID]; isKEV {
			enrichedCVE.IsKEV = true
			enrichedCVE.KEVRecord = kevRecord
		}

		// Metadata from database
		if meta, exists := metadataMap[cveID]; exists {
			enrichedCVE.CVSS = meta.CVSS
			enrichedCVE.Severity = meta.Severity
			enrichedCVE.Title = meta.Title
			enrichedCVE.Description = meta.Description
			enrichedCVE.References = meta.References
			if !meta.Published.IsZero() {
				enrichedCVE.Published = meta.Published.Format("2006-01-02")
			}
			if !meta.Updated.IsZero() {
				enrichedCVE.Updated = meta.Updated.Format("2006-01-02")
			}
		}

		// Calculate risk score using policy engine (an unobserved EPSS
		// scores as zero contribution — it never claims a measurement)
		var epssScore float64
		if enrichedCVE.EPSS != nil {
			epssScore = *enrichedCVE.EPSS
		}
		threatEvent := &models.ThreatEvent{
			ID:       cveID,
			CVSS:     enrichedCVE.CVSS,
			EPSS:     epssScore,
			IsKEV:    enrichedCVE.IsKEV,
			Severity: enrichedCVE.Severity,
		}
		s.policyEngine.ScoreEvent(threatEvent)
		enrichedCVE.RiskScore = threatEvent.RiskScore

		// Upgrade severity if KEV
		if enrichedCVE.IsKEV && enrichedCVE.Severity != "critical" {
			enrichedCVE.Severity = "critical"
		}

		// Only include if we have at least EPSS or KEV data
		if (enrichedCVE.EPSS != nil && *enrichedCVE.EPSS > 0) || enrichedCVE.IsKEV || enrichedCVE.CVSS > 0 {
			enriched = append(enriched, enrichedCVE)
		} else {
			notFound = append(notFound, cveID)
		}
	}

	s.logger.Info(ctx, "Enrichment complete",
		logging.Op("enrich_cves"),
		logging.Int("enriched", len(enriched)),
		logging.Int("not_found", len(notFound)))

	return enriched, notFound, nil
}

// KevCatalogStats exposes the KEV catalog state for the API response (the
// PG-244 honesty: the consumer checks the catalog before trusting the
// KEV verdicts).
func (s *Service) KevCatalogStats() (int, string) {
	return s.kevStore.CatalogStats()
}

// cveMetadata represents metadata from threat_events table
type cveMetadata struct {
	CVSS        float64
	Severity    string
	Title       string
	Description string
	References  []string
	Published   time.Time
	Updated     time.Time
}

// getMetadataFromStore retrieves stored CVE metadata for the batch in ONE
// store round-trip (the GetByIDs contract law — a per-id GetByID loop is
// a client-side N+1 that made a large enrich crawl). A missing id
// contributes no metadata.
func (s *Service) getMetadataFromStore(ctx context.Context, cveIDs []string) (map[string]*cveMetadata, error) {
	if len(cveIDs) == 0 || s.events == nil {
		return nil, nil
	}

	events, err := s.events.GetByIDs(ctx, cveIDs)
	if err != nil {
		return nil, fmt.Errorf("failed to query metadata: %w", err)
	}
	metadata := make(map[string]*cveMetadata, len(events))
	for cveID, ev := range events {
		metadata[cveID] = &cveMetadata{
			CVSS:        ev.CVSS,
			Severity:    ev.Severity,
			Title:       ev.Title,
			Description: ev.Description,
			References:  ev.References,
			Published:   ev.Published,
			Updated:     ev.Updated,
		}
	}
	return metadata, nil
}
