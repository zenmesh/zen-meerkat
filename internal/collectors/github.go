package collectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/httpclient"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

var (
	GitHubAdvisoriesURL = "https://api.github.com/advisories"
)

// GitHubCollector collects security advisories from GitHub
type GitHubCollector struct {
	logger     *logging.Logger
	httpClient *httpclient.HardenedHTTPClient
	token      string // Optional GitHub token for higher rate limits
}

// NewGitHubCollector creates a new GitHub collector
func NewGitHubCollector(logger *logging.Logger, token string) *GitHubCollector {
	// Create hardened HTTP client with retry and logging
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 30 * time.Second
	httpConfig.RetryConfig.MaxAttempts = 3
	httpConfig.RetryConfig.BaseDelay = 500 * time.Millisecond
	// GitHub API rate limits: 60 requests/hour unauthenticated, 5000/hour authenticated
	if token != "" {
		httpConfig.RateLimitEnabled = true
		httpConfig.RateLimitRPS = 1.0 // Conservative rate limit
		httpConfig.RateLimitBurst = 5
	}

	return &GitHubCollector{
		logger:     logger,
		httpClient: httpclient.NewHardenedHTTPClient(httpConfig),
		token:      token,
	}
}

// GitHubAdvisory represents a GitHub Security Advisory (simplified)
type GitHubAdvisory struct {
	GHSAID      string   `json:"ghsa_id"`
	CVEID       string   `json:"cve_id"`
	Summary     string   `json:"summary"`
	Description string   `json:"description"`
	Severity    string   `json:"severity"` // critical, high, medium, low
	PublishedAt string   `json:"published_at"`
	UpdatedAt   string   `json:"updated_at"`
	References  []string `json:"references"`
	CVSS        struct {
		Score  float64 `json:"score"`
		Vector string  `json:"vector_string"`
	} `json:"cvss"`
}

// Collect fetches recent security advisories from GitHub
func (c *GitHubCollector) Collect(ctx context.Context) ([]*models.ThreatEvent, error) {
	c.logger.Info(ctx, "Starting advisory collection...", logging.Op("github_collect"))

	// Get advisories updated in last 24 hours
	now := time.Now()
	startTime := now.Add(-24 * time.Hour)

	url := fmt.Sprintf("%s?updated_after=%s&per_page=100",
		GitHubAdvisoriesURL,
		startTime.Format(time.RFC3339))

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Accept", "application/vnd.github+json")
	if c.token != "" {
		req.Header.Set("Authorization", fmt.Sprintf("Bearer %s", c.token))
	}

	// Use hardened HTTP client with retry and logging
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch advisories: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, errBodyLimit))
		return nil, fmt.Errorf("GitHub API returned %d: %s", resp.StatusCode, string(body))
	}

	var advisories []GitHubAdvisory
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxFeedResponseBytes)).Decode(&advisories); err != nil {
		return nil, fmt.Errorf("failed to decode GitHub response: %w", err)
	}

	c.logger.Info(ctx, "Fetched advisories",
		logging.Op("github_collect"),
		logging.Int("count", len(advisories)))

	// Convert to ThreatEvents
	events := make([]*models.ThreatEvent, 0, len(advisories))
	for _, advisory := range advisories {
		// Only include if it has a CVE ID
		if advisory.CVEID == "" {
			continue
		}

		event := c.convertToThreatEvent(advisory)
		events = append(events, event)
	}

	return events, nil
}

func (c *GitHubCollector) convertToThreatEvent(advisory GitHubAdvisory) *models.ThreatEvent {
	published, _ := time.Parse(time.RFC3339, advisory.PublishedAt)
	updated, _ := time.Parse(time.RFC3339, advisory.UpdatedAt)

	// Use CVE ID if available, otherwise GHSA ID
	id := advisory.CVEID
	if id == "" {
		id = advisory.GHSAID
	}

	// Marshal raw data
	rawData, _ := json.Marshal(advisory)

	return &models.ThreatEvent{
		ID:          id,
		Source:      "GITHUB_ADVISORY",
		Type:        "ADVISORY",
		Severity:    advisory.Severity,
		CVSS:        advisory.CVSS.Score,
		EPSS:        0.0,   // Will be enriched
		IsKEV:       false, // Will be checked
		Title:       advisory.Summary,
		Description: advisory.Description,
		References:  advisory.References,
		Published:   published,
		Updated:     updated,
		IngestedAt:  time.Now(),
		Components:  []string{}, // Will be extracted
		Actions:     []string{}, // Will be determined
		RiskScore:   advisory.CVSS.Score * 10,
		RawData:     string(rawData),
		Checksum:    fmt.Sprintf("github:%s:%s", id, advisory.UpdatedAt),
	}
}

// Name returns the collector name
func (c *GitHubCollector) Name() string {
	return "GITHUB"
}
