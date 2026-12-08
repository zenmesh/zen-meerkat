package collectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/httpclient"
	"github.com/zenmesh/zen-meerkat/internal/logging"
)

func TestNewGitHubCollector(t *testing.T) {
	logger := logging.NewLogger("github-test")

	collector := NewGitHubCollector(logger, "")
	if collector == nil {
		t.Fatal("NewGitHubCollector returned nil")
	}

	if collector.logger == nil {
		t.Error("logger is nil")
	}

	if collector.httpClient == nil {
		t.Error("httpClient is nil")
	}

	if collector.Name() != "GITHUB" {
		t.Errorf("expected name GITHUB, got %s", collector.Name())
	}
}

func TestNewGitHubCollector_WithToken(t *testing.T) {
	logger := logging.NewLogger("github-test")
	token := "ghp_test_token"

	collector := NewGitHubCollector(logger, token)

	if collector.token != token {
		t.Errorf("expected token %s, got %s", token, collector.token)
	}
}

func TestGitHubCollector_Collect_Success(t *testing.T) {
	logger := logging.NewLogger("github-test")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/vnd.github+json" {
			t.Error("expected Accept header")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[
			{
				"ghsa_id": "GHSA-1234-5678-9abc",
				"cve_id": "CVE-2024-1234",
				"summary": "Test Advisory",
				"description": "Test description",
				"severity": "critical",
				"published_at": "2024-01-01T00:00:00Z",
				"updated_at": "2024-01-02T00:00:00Z",
				"references": ["https://example.com/ref"],
				"cvss": {
					"score": 9.5,
					"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
				}
			},
			{
				"ghsa_id": "GHSA-9999-9999-9999",
				"cve_id": "",
				"summary": "No CVE Advisory",
				"description": "No CVE",
				"severity": "high",
				"published_at": "2024-01-01T00:00:00Z",
				"updated_at": "2024-01-01T00:00:00Z",
				"references": [],
				"cvss": {
					"score": 7.0,
					"vector_string": ""
				}
			}
		]`))
	}))
	defer server.Close()

	collector := NewGitHubCollector(logger, "")
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	collector.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	originalURL := GitHubAdvisoriesURL
	defer func() { GitHubAdvisoriesURL = originalURL }()
	GitHubAdvisoriesURL = server.URL

	ctx := context.Background()
	events, err := collector.Collect(ctx)

	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	// Should only include advisories with CVE IDs
	if len(events) != 1 {
		t.Errorf("expected 1 event (with CVE), got %d", len(events))
	}

	event := events[0]
	if event.ID != "CVE-2024-1234" {
		t.Errorf("expected ID CVE-2024-1234, got %s", event.ID)
	}

	if event.Source != "GITHUB_ADVISORY" {
		t.Errorf("expected Source GITHUB_ADVISORY, got %s", event.Source)
	}

	if event.Severity != "critical" {
		t.Errorf("expected Severity critical, got %s", event.Severity)
	}

	if event.CVSS != 9.5 {
		t.Errorf("expected CVSS 9.5, got %f", event.CVSS)
	}
}

func TestGitHubCollector_Collect_WithToken(t *testing.T) {
	logger := logging.NewLogger("github-test")
	token := "ghp_test_token"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		expectedAuth := "Bearer " + token
		if authHeader != expectedAuth {
			t.Errorf("expected Authorization header %s, got %s", expectedAuth, authHeader)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	collector := NewGitHubCollector(logger, token)
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	collector.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	originalURL := GitHubAdvisoriesURL
	defer func() { GitHubAdvisoriesURL = originalURL }()
	GitHubAdvisoriesURL = server.URL

	ctx := context.Background()
	_, err := collector.Collect(ctx)

	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
}

func TestGitHubCollector_ConvertToThreatEvent_WithCVE(t *testing.T) {
	logger := logging.NewLogger("github-test")
	collector := NewGitHubCollector(logger, "")

	advisory := GitHubAdvisory{
		GHSAID:      "GHSA-1234-5678",
		CVEID:       "CVE-2024-1234",
		Summary:     "Test Advisory",
		Description: "Test description",
		Severity:    "high",
		PublishedAt: "2024-01-01T00:00:00Z",
		UpdatedAt:   "2024-01-02T00:00:00Z",
		References:  []string{"https://example.com/ref"},
		CVSS: struct {
			Score  float64 `json:"score"`
			Vector string  `json:"vector_string"`
		}{
			Score:  7.5,
			Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		},
	}

	event := collector.convertToThreatEvent(advisory)

	if event.ID != "CVE-2024-1234" {
		t.Errorf("expected ID CVE-2024-1234, got %s", event.ID)
	}

	if event.Source != "GITHUB_ADVISORY" {
		t.Errorf("expected Source GITHUB_ADVISORY, got %s", event.Source)
	}

	if event.Type != "ADVISORY" {
		t.Errorf("expected Type ADVISORY, got %s", event.Type)
	}

	if event.CVSS != 7.5 {
		t.Errorf("expected CVSS 7.5, got %f", event.CVSS)
	}
}

func TestGitHubCollector_ConvertToThreatEvent_NoCVE(t *testing.T) {
	logger := logging.NewLogger("github-test")
	collector := NewGitHubCollector(logger, "")

	advisory := GitHubAdvisory{
		GHSAID:      "GHSA-9999-9999",
		CVEID:       "",
		Summary:     "No CVE Advisory",
		Description: "No CVE",
		Severity:    "medium",
		PublishedAt: "2024-01-01T00:00:00Z",
		UpdatedAt:   "2024-01-01T00:00:00Z",
		References:  []string{},
		CVSS: struct {
			Score  float64 `json:"score"`
			Vector string  `json:"vector_string"`
		}{
			Score:  5.0,
			Vector: "",
		},
	}

	event := collector.convertToThreatEvent(advisory)

	// Should use GHSA ID when CVE ID is empty
	if event.ID != "GHSA-9999-9999" {
		t.Errorf("expected ID GHSA-9999-9999, got %s", event.ID)
	}
}

func TestGitHubCollector_Collect_HTTPError(t *testing.T) {
	logger := logging.NewLogger("github-test")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message": "Bad credentials"}`))
	}))
	defer server.Close()

	collector := NewGitHubCollector(logger, "")
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	collector.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	originalURL := GitHubAdvisoriesURL
	defer func() { GitHubAdvisoriesURL = originalURL }()
	GitHubAdvisoriesURL = server.URL

	ctx := context.Background()
	_, err := collector.Collect(ctx)

	if err == nil {
		t.Error("expected error for HTTP 401")
	}
}

func TestGitHubCollector_Collect_InvalidJSON(t *testing.T) {
	logger := logging.NewLogger("github-test")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{invalid json}`))
	}))
	defer server.Close()

	collector := NewGitHubCollector(logger, "")
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	collector.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	originalURL := GitHubAdvisoriesURL
	defer func() { GitHubAdvisoriesURL = originalURL }()
	GitHubAdvisoriesURL = server.URL

	ctx := context.Background()
	_, err := collector.Collect(ctx)

	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}
