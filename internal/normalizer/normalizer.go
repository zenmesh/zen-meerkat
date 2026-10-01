package normalizer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/kube-zen/zen-meerkat/internal/enrichers"
	"github.com/kube-zen/zen-meerkat/internal/models"
	"github.com/kube-zen/shared/logging"
)

// Normalizer processes and enriches threat events
type Normalizer struct {
	logger      *logging.Logger
	kevLookup   map[string]bool // Cache of KEV IDs for quick lookup
	epssEnricher *enrichers.EPSSEnricher
}

// NewNormalizer creates a new normalizer
func NewNormalizer(logger *logging.Logger) *Normalizer {
	return &Normalizer{
		logger:       logger,
		kevLookup:    make(map[string]bool),
		epssEnricher: enrichers.NewEPSSEnricher(logger),
	}
}

// Normalize processes a batch of threat events
func (n *Normalizer) Normalize(ctx context.Context, events []*models.ThreatEvent) ([]*models.ThreatEvent, error) {
	n.logger.Info(ctx, "Starting normalization",
		logging.Op("normalize"),
		logging.Int("count", len(events)))
	
	// Build KEV lookup
	n.buildKEVLookup(events)
	
	// Collect CVE IDs for EPSS enrichment
	cveIDs := make([]string, 0, len(events))
	for _, event := range events {
		if event.Type == "CVE" && strings.HasPrefix(event.ID, "CVE-") {
			cveIDs = append(cveIDs, event.ID)
		}
	}
	
	// Enrich with EPSS scores
	epssScores, err := n.epssEnricher.EnrichBatch(ctx, cveIDs)
	if err != nil {
		n.logger.Warn(ctx, "Failed to enrich with EPSS scores",
			logging.Op("normalize"),
			logging.String("error", err.Error()),
			logging.Int("cve_count", len(cveIDs)))
	} else {
		n.logger.Info(ctx, "EPSS enrichment complete",
			logging.Op("normalize"),
			logging.Int("cves_enriched", len(epssScores)))
	}
	
	normalized := make([]*models.ThreatEvent, 0, len(events))
	checksumMap := make(map[string]bool)
	
	for _, event := range events {
		// Deduplicate by checksum
		if checksumMap[event.Checksum] {
			n.logger.Debug(ctx, "Duplicate detected",
				logging.Op("normalize"),
				logging.String("id", event.ID),
				logging.String("checksum", event.Checksum))
			continue
		}
		
		// Enrich with EPSS score if available
		if epssScore, exists := epssScores[event.ID]; exists {
			event.EPSS = epssScore
			n.logger.Debug(ctx, "EPSS score enriched",
				logging.Op("normalize"),
				logging.String("cve", event.ID),
				logging.Float64("epss", epssScore))
		}
		
		// Enrich event
		n.enrichEvent(event)
		
		// Extract components from description
		event.Components = n.extractComponents(event.Description)
		
		// Mark as processed
		checksumMap[event.Checksum] = true
		normalized = append(normalized, event)
	}
	
	n.logger.Info(ctx, "Normalization complete",
		logging.Op("normalize"),
		logging.Int("original", len(events)),
		logging.Int("deduplicated", len(normalized)))
	
	return normalized, nil
}

// buildKEVLookup creates a quick lookup map for KEV status
func (n *Normalizer) buildKEVLookup(events []*models.ThreatEvent) {
	for _, event := range events {
		if event.Source == "CISA_KEV" {
			n.kevLookup[event.ID] = true
		}
	}
}

// enrichEvent adds additional metadata to an event
func (n *Normalizer) enrichEvent(event *models.ThreatEvent) {
	// Check if this CVE is a KEV (if it came from NVD/GitHub)
	if event.Source != "CISA_KEV" && n.kevLookup[event.ID] {
		event.IsKEV = true
		// Upgrade severity for KEVs
		if event.Severity != "critical" {
			event.Severity = "critical"
			event.RiskScore = 100.0
		}
	}
	
	// Normalize severity
	event.Severity = strings.ToLower(event.Severity)
	
	// Calculate checksum if not set
	if event.Checksum == "" {
		event.Checksum = n.calculateChecksum(event)
	}
}

// calculateChecksum generates a unique checksum for deduplication
func (n *Normalizer) calculateChecksum(event *models.ThreatEvent) string {
	data := fmt.Sprintf("%s:%s:%s", event.ID, event.Source, event.Updated.Format(time.RFC3339))
	hash := sha256.Sum256([]byte(data))
	return hex.EncodeToString(hash[:])
}

// extractComponents extracts component names from description
func (n *Normalizer) extractComponents(description string) []string {
	components := make([]string, 0)
	
	// Common component keywords
	keywords := []string{
		"kubernetes", "docker", "containerd", "nginx", "apache",
		"postgres", "mysql", "redis", "mongodb", "elasticsearch",
		"openssl", "golang", "python", "nodejs", "java",
		"istio", "envoy", "traefik", "helm", "kustomize",
	}
	
	descLower := strings.ToLower(description)
	seen := make(map[string]bool)
	
	for _, keyword := range keywords {
		if strings.Contains(descLower, keyword) && !seen[keyword] {
			components = append(components, keyword)
			seen[keyword] = true
		}
	}
	
	return components
}

// Deduplicate removes duplicate events based on ID
func (n *Normalizer) Deduplicate(events []*models.ThreatEvent) []*models.ThreatEvent {
	seen := make(map[string]*models.ThreatEvent)
	
	for _, event := range events {
		existing, exists := seen[event.ID]
		
		if !exists {
			seen[event.ID] = event
			continue
		}
		
		// Keep the one with the most recent update
		if event.Updated.After(existing.Updated) {
			seen[event.ID] = event
		}
	}
	
	deduplicated := make([]*models.ThreatEvent, 0, len(seen))
	for _, event := range seen {
		deduplicated = append(deduplicated, event)
	}
	
	return deduplicated
}

