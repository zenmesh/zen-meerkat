package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

var (
	NVDAPIURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
)

// NVDCollector collects CVE data from NVD
type NVDCollector struct {
	logger     *logging.Logger
	httpClient *http.Client
	apiKey     string // Optional - rate limits increase with API key
}

// NewNVDCollector creates a new NVD collector
func NewNVDCollector(logger *logging.Logger, apiKey string) *NVDCollector {
	return &NVDCollector{
		logger: logger,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		apiKey: apiKey,
	}
}

// NVDCVE represents a CVE from NVD API (simplified)
type NVDCVE struct {
	CVE struct {
		ID           string `json:"id"`
		Published    string `json:"published"`
		LastModified string `json:"lastModified"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics struct {
			CvssMetricV31 []struct {
				CvssData struct {
					BaseScore float64 `json:"baseScore"`
				} `json:"cvssData"`
			} `json:"cvssMetricV31"`
		} `json:"metrics"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	} `json:"cve"`
}

// NVDResponse is the top-level NVD API response
type NVDResponse struct {
	ResultsPerPage  int      `json:"resultsPerPage"`
	TotalResults    int      `json:"totalResults"`
	Vulnerabilities []NVDCVE `json:"vulnerabilities"`
}

// Collect fetches recent CVEs from NVD with retry logic
func (c *NVDCollector) Collect(ctx context.Context) ([]*models.ThreatEvent, error) {
	c.logger.Info(ctx, "Starting CVE collection...", logging.Op("nvd_collect"))

	// Get CVEs modified in last 24 hours
	now := time.Now()
	startTime := now.Add(-24 * time.Hour)

	url := fmt.Sprintf("%s?lastModStartDate=%s&lastModEndDate=%s",
		NVDAPIURL,
		startTime.Format("2006-01-02T15:04:05.000Z"),
		now.Format("2006-01-02T15:04:05.000Z"))

	var resp *http.Response
	var err error

	// Retry logic for NVD API (can be rate-limited)
	maxRetries := 3
	for attempt := 0; attempt < maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(attempt) * 5 * time.Second
			c.logger.Info(ctx, "Retrying after backoff",
				logging.Op("nvd_collect"),
				logging.Int("attempt", attempt+1),
				logging.Duration("backoff", backoff))
			time.Sleep(backoff)
		}

		req, reqErr := http.NewRequestWithContext(ctx, "GET", url, nil)
		if reqErr != nil {
			return nil, fmt.Errorf("failed to create request: %w", reqErr)
		}

		if c.apiKey != "" {
			req.Header.Set("apiKey", c.apiKey)
		}
		req.Header.Set("User-Agent", "zen-meerkat/1.0")

		resp, err = c.httpClient.Do(req)
		if err != nil {
			c.logger.Warn(ctx, "Request failed",
				logging.Op("nvd_collect"),
				logging.Int("attempt", attempt+1),
				logging.String("error", err.Error()))
			if attempt == maxRetries-1 {
				return nil, fmt.Errorf("failed to fetch CVEs after %d attempts: %w", maxRetries, err)
			}
			continue
		}

		// Handle rate limiting (429) and server errors (5xx)
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			_ = resp.Body.Close()
			c.logger.Warn(ctx, "Rate limited or server error",
				logging.Op("nvd_collect"),
				logging.Int("status", resp.StatusCode),
				logging.Int("attempt", attempt+1))
			if attempt == maxRetries-1 {
				return nil, fmt.Errorf("NVD API returned %d after %d attempts", resp.StatusCode, maxRetries)
			}
			continue
		}

		if resp.StatusCode == http.StatusOK {
			break
		}

		// Non-retryable error
		_ = resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, errBodyLimit))
		return nil, fmt.Errorf("NVD API returned %d: %s", resp.StatusCode, string(body))
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, errBodyLimit))
		return nil, fmt.Errorf("NVD API returned %d: %s", resp.StatusCode, string(body))
	}

	var nvdResp NVDResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxFeedResponseBytes)).Decode(&nvdResp); err != nil {
		return nil, fmt.Errorf("failed to decode NVD response: %w", err)
	}

	c.logger.Info(ctx, "Fetched CVEs",
		logging.Op("nvd_collect"),
		logging.Int("count", len(nvdResp.Vulnerabilities)),
		logging.Int("total", nvdResp.TotalResults))

	// Convert to ThreatEvents
	events := make([]*models.ThreatEvent, 0, len(nvdResp.Vulnerabilities))
	for _, vuln := range nvdResp.Vulnerabilities {
		event := c.convertToThreatEvent(vuln)
		events = append(events, event)
	}

	return events, nil
}

func (c *NVDCollector) convertToThreatEvent(nvd NVDCVE) *models.ThreatEvent {
	cve := nvd.CVE

	// Get English description
	description := ""
	for _, desc := range cve.Descriptions {
		if desc.Lang == "en" {
			description = desc.Value
			break
		}
	}

	// Get CVSS score
	cvss := 0.0
	if len(cve.Metrics.CvssMetricV31) > 0 {
		cvss = cve.Metrics.CvssMetricV31[0].CvssData.BaseScore
	}

	// Determine severity
	severity := "low"
	if cvss >= 9.0 {
		severity = "critical"
	} else if cvss >= 7.0 {
		severity = "high"
	} else if cvss >= 4.0 {
		severity = "medium"
	}

	// Get references
	references := make([]string, 0, len(cve.References))
	for _, ref := range cve.References {
		references = append(references, ref.URL)
	}

	// Parse timestamps
	published, _ := time.Parse(time.RFC3339, cve.Published)
	updated, _ := time.Parse(time.RFC3339, cve.LastModified)

	// Marshal raw data
	rawData, _ := json.Marshal(nvd)

	return &models.ThreatEvent{
		ID:          cve.ID,
		Source:      "NVD",
		Type:        "CVE",
		Severity:    severity,
		CVSS:        cvss,
		EPSS:        0.0,   // Will be enriched later
		IsKEV:       false, // Will be checked against CISA KEV
		Title:       cve.ID,
		Description: description,
		References:  references,
		Published:   published,
		Updated:     updated,
		IngestedAt:  time.Now(),
		Components:  []string{}, // Will be extracted by normalizer
		Actions:     []string{}, // Will be determined by policy engine
		RiskScore:   cvss * 10,  // Simple initial scoring
		RawData:     string(rawData),
		Checksum:    fmt.Sprintf("nvd:%s:%s", cve.ID, cve.LastModified),
	}
}

// Name returns the collector name
func (c *NVDCollector) Name() string {
	return "NVD"
}
