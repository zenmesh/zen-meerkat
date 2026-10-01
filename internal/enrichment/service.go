package enrichment

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kube-zen/zen-meerkat/internal/kev"
	"github.com/kube-zen/zen-meerkat/internal/logging"
	"github.com/kube-zen/zen-meerkat/internal/models"
	"github.com/kube-zen/zen-meerkat/internal/observability"
	"github.com/kube-zen/zen-meerkat/internal/policy"
)

// EPSSEnricherInterface defines the interface for EPSS enrichment
type EPSSEnricherInterface interface {
	EnrichBatch(ctx context.Context, cveIDs []string) (map[string]float64, error)
}

// KEVStoreInterface defines the interface for KEV lookups
type KEVStoreInterface interface {
	BatchIsKEV(ctx context.Context, cveIDs []string) map[string]*kev.KEVRecord
}

// Service provides CVE enrichment with EPSS and KEV data
type Service struct {
	logger       *logging.Logger
	epssEnricher EPSSEnricherInterface
	kevStore     KEVStoreInterface
	dbPool       *pgxpool.Pool
	policyEngine *policy.Engine
}

// EnrichedCVE represents an enriched CVE with EPSS, KEV, and metadata
type EnrichedCVE struct {
	CVE            string                 `json:"cve"`
	EPSS           float64                `json:"epss"`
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
	dbPool *pgxpool.Pool,
	policyEngine *policy.Engine,
) *Service {
	return &Service{
		logger:       logger,
		epssEnricher: epssEnricher,
		kevStore:     kevStore,
		dbPool:       dbPool,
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
	metadataMap, err := s.getMetadataFromDB(ctx, cveIDs)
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

		// EPSS score
		if epss, exists := epssScores[cveID]; exists {
			enrichedCVE.EPSS = epss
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

		// Calculate risk score using policy engine
		threatEvent := &models.ThreatEvent{
			ID:       cveID,
			CVSS:     enrichedCVE.CVSS,
			EPSS:     enrichedCVE.EPSS,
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
		if enrichedCVE.EPSS > 0 || enrichedCVE.IsKEV || enrichedCVE.CVSS > 0 {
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

// getMetadataFromDB retrieves CVE metadata from threat_events table
func (s *Service) getMetadataFromDB(ctx context.Context, cveIDs []string) (map[string]*cveMetadata, error) {
	if len(cveIDs) == 0 || s.dbPool == nil {
		return nil, nil
	}

	// Build query with IN clause
	query := `
		SELECT id, cvss, severity, title, description, references, published, updated
		FROM threat_events
		WHERE id = ANY($1)
	`

	rows, err := s.dbPool.Query(ctx, query, cveIDs)
	if err != nil {
		return nil, fmt.Errorf("failed to query metadata: %w", err)
	}
	defer rows.Close()

	metadata := make(map[string]*cveMetadata)
	for rows.Next() {
		var cveID, severity, title, description string
		var cvss float64
		var references []string
		var published, updated time.Time

		if err := rows.Scan(&cveID, &cvss, &severity, &title, &description, &references, &published, &updated); err != nil {
			s.logger.Warn(ctx, "Failed to scan metadata", logging.Op("get_metadata"), logging.String("error", err.Error()))
			continue
		}

		metadata[cveID] = &cveMetadata{
			CVSS:        cvss,
			Severity:    severity,
			Title:       title,
			Description: description,
			References:  references,
			Published:   published,
			Updated:     updated,
		}
	}

	return metadata, nil
}
