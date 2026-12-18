package collectors

import (
	"sync"

	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/httpclient"
	"github.com/zenmesh/zen-meerkat/internal/kev"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

var (
	CISAKEVAPIURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

// CISAKEVCollector collects Known Exploited Vulnerabilities from CISA
type CISAKEVCollector struct {
	logger     *logging.Logger
	httpClient *httpclient.HardenedHTTPClient
	// lastCatalog carries the FULL fetched catalog (all entries, before the
	// recent-additions filter) for the enrichment catalog: the KEV store's
	// authoritative source must see every KEV, not only the last 7 days.
	lastCatalog []kev.KEVRecord
	catalogMu   sync.RWMutex
}

// CatalogProvider is the optional capability of collectors that fetch a
// FULL enrichment catalog (all entries, before any event-surface filter):
// the runner hands it to the enrichment KEV store after each successful
// collection (the PG-244 wiring).
type CatalogProvider interface {
	FullCatalog() []kev.KEVRecord
}

// FullCatalog returns the complete last-fetched catalog as enrichment
// records (the optional CatalogProvider capability).
func (c *CISAKEVCollector) FullCatalog() []kev.KEVRecord {
	c.catalogMu.RLock()
	defer c.catalogMu.RUnlock()
	out := make([]kev.KEVRecord, len(c.lastCatalog))
	copy(out, c.lastCatalog)
	return out
}

// NewCISAKEVCollector creates a new CISA KEV collector
func NewCISAKEVCollector(logger *logging.Logger) *CISAKEVCollector {
	// Create hardened HTTP client with retry and logging
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 30 * time.Second
	httpConfig.RetryConfig.MaxAttempts = 3
	httpConfig.RetryConfig.BaseDelay = 500 * time.Millisecond

	return &CISAKEVCollector{
		logger:     logger,
		httpClient: httpclient.NewHardenedHTTPClient(httpConfig),
	}
}

// KEVCatalog represents the CISA KEV catalog
type KEVCatalog struct {
	Title           string `json:"title"`
	CatalogVersion  string `json:"catalogVersion"`
	DateReleased    string `json:"dateReleased"`
	Count           int    `json:"count"`
	Vulnerabilities []struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		RequiredAction    string `json:"requiredAction"`
		DueDate           string `json:"dueDate"`
		Notes             string `json:"notes"`
	} `json:"vulnerabilities"`
}

// Collect fetches KEV catalog from CISA
func (c *CISAKEVCollector) Collect(ctx context.Context) ([]*models.ThreatEvent, error) {
	c.logger.Info(ctx, "Starting KEV collection...", logging.Op("cisa_kev_collect"))

	req, err := http.NewRequestWithContext(ctx, "GET", CISAKEVAPIURL, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch KEV catalog: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, errBodyLimit))
		return nil, fmt.Errorf("CISA API returned %d: %s", resp.StatusCode, string(body))
	}

	var catalog KEVCatalog
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxFeedResponseBytes)).Decode(&catalog); err != nil {
		return nil, fmt.Errorf("failed to decode KEV catalog: %w", err)
	}

	c.logger.Info(ctx, "Fetched KEVs",
		logging.Op("cisa_kev_collect"),
		logging.Int("count", catalog.Count),
		logging.String("version", catalog.CatalogVersion))

	// the FULL catalog for the enrichment store: every entry, before the
	// recent-additions filter (the filter shapes the EVENT surface only —
	// the enrichment catalog must see all of KEV, PG-244)
	records := make([]kev.KEVRecord, 0, len(catalog.Vulnerabilities))
	for _, entry := range catalog.Vulnerabilities {
		dateAdded, perr := time.Parse("2006-01-02", entry.DateAdded)
		_ = perr
		records = append(records, kev.KEVRecord{
			CVE:            entry.CVEID,
			Vendor:         entry.VendorProject,
			Product:        entry.Product,
			Description:    entry.ShortDescription,
			DateAdded:      dateAdded,
			RequiredAction: entry.RequiredAction,
		})
	}
	c.catalogMu.Lock()
	c.lastCatalog = records
	c.catalogMu.Unlock()

	// Only return KEVs added in last 7 days (reduce noise — the EVENT
	// surface; the enrichment catalog keeps the full set above)
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	events := make([]*models.ThreatEvent, 0)

	for _, entry := range catalog.Vulnerabilities {
		dateAdded, err := time.Parse("2006-01-02", entry.DateAdded)
		if err != nil || dateAdded.Before(cutoff) {
			continue
		}

		event := c.convertToThreatEvent(entry, catalog.DateReleased)
		events = append(events, event)
	}

	c.logger.Info(ctx, "Filtered recent KEVs",
		logging.Op("cisa_kev_collect"),
		logging.Int("total", catalog.Count),
		logging.Int("recent", len(events)))

	return events, nil
}

func (c *CISAKEVCollector) convertToThreatEvent(kev struct {
	CVEID             string `json:"cveID"`
	VendorProject     string `json:"vendorProject"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerabilityName"`
	DateAdded         string `json:"dateAdded"`
	ShortDescription  string `json:"shortDescription"`
	RequiredAction    string `json:"requiredAction"`
	DueDate           string `json:"dueDate"`
	Notes             string `json:"notes"`
}, catalogDate string) *models.ThreatEvent {

	published, _ := time.Parse("2006-01-02", kev.DateAdded)

	// Marshal raw data
	rawData, _ := json.Marshal(kev)

	// KEVs are HIGH priority - force critical severity
	severity := "critical"
	cvss := 9.0 // KEVs are actively exploited, treat as critical

	return &models.ThreatEvent{
		ID:          kev.CVEID,
		Source:      "CISA_KEV",
		Type:        "KEV",
		Severity:    severity,
		CVSS:        cvss,
		EPSS:        1.0, // KEV = confirmed exploit, max EPSS
		IsKEV:       true,
		Title:       kev.VulnerabilityName,
		Description: fmt.Sprintf("%s - %s. Required Action: %s", kev.ShortDescription, kev.Notes, kev.RequiredAction),
		References:  []string{fmt.Sprintf("https://www.cve.org/CVERecord?id=%s", kev.CVEID)},
		Published:   published,
		Updated:     published,
		IngestedAt:  time.Now(),
		Components:  []string{kev.Product},
		Actions:     []string{"cache_purge", "brain_update", "ui_banner"}, // KEVs trigger all actions
		RiskScore:   100.0,                                                // KEV = maximum risk
		RawData:     string(rawData),
		Checksum:    fmt.Sprintf("kev:%s:%s", kev.CVEID, kev.DateAdded),
	}
}

// Name returns the collector name
func (c *CISAKEVCollector) Name() string {
	return "CISA_KEV"
}
