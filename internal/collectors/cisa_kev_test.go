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

func TestNewCISAKEVCollector(t *testing.T) {
	logger := logging.NewLogger("cisa-kev-test")

	collector := NewCISAKEVCollector(logger)

	if collector == nil {
		t.Fatal("NewCISAKEVCollector returned nil")
	}

	if collector.logger == nil {
		t.Error("logger is nil")
	}

	if collector.httpClient == nil {
		t.Error("httpClient is nil")
	}

	if collector.Name() != "CISA_KEV" {
		t.Errorf("expected name CISA_KEV, got %s", collector.Name())
	}
}

func TestCISAKEVCollector_Collect_Success(t *testing.T) {
	logger := logging.NewLogger("cisa-kev-test")

	// Calculate dates for test
	recentDate := time.Now().Add(-3 * 24 * time.Hour).Format("2006-01-02")
	oldDate := time.Now().Add(-10 * 24 * time.Hour).Format("2006-01-02")

	// Create mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		jsonResponse := `{
			"title": "Known Exploited Vulnerabilities Catalog",
			"catalogVersion": "2024.01.01",
			"dateReleased": "2024-01-15",
			"count": 2,
			"vulnerabilities": [
				{
					"cveID": "CVE-2024-1234",
					"vendorProject": "Test Vendor",
					"product": "Test Product",
					"vulnerabilityName": "Test Vulnerability",
					"dateAdded": "` + recentDate + `",
					"shortDescription": "Test description",
					"requiredAction": "Apply updates",
					"dueDate": "2024-01-20",
					"notes": "Test notes"
				},
				{
					"cveID": "CVE-2024-5678",
					"vendorProject": "Old Vendor",
					"product": "Old Product",
					"vulnerabilityName": "Old Vulnerability",
					"dateAdded": "` + oldDate + `",
					"shortDescription": "Old description",
					"requiredAction": "Apply updates",
					"dueDate": "2023-12-10",
					"notes": "Old notes"
				}
			]
		}`
		_, _ = w.Write([]byte(jsonResponse))
	}))
	defer server.Close()

	collector := NewCISAKEVCollector(logger)
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	collector.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	// Override API URL for testing
	originalURL := CISAKEVAPIURL
	defer func() { CISAKEVAPIURL = originalURL }()
	CISAKEVAPIURL = server.URL

	ctx := context.Background()
	events, err := collector.Collect(ctx)

	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	// Should only return recent KEVs (within 7 days)
	// CVE-2024-1234 is recent, CVE-2024-5678 is old
	if len(events) != 1 {
		t.Errorf("expected 1 recent event, got %d", len(events))
	}

	event := events[0]
	if event.ID != "CVE-2024-1234" {
		t.Errorf("expected ID CVE-2024-1234, got %s", event.ID)
	}

	if event.Source != "CISA_KEV" {
		t.Errorf("expected Source CISA_KEV, got %s", event.Source)
	}

	if !event.IsKEV {
		t.Error("expected IsKEV to be true")
	}

	if event.Severity != "critical" {
		t.Errorf("expected Severity critical, got %s", event.Severity)
	}

	if event.CVSS != 9.0 {
		t.Errorf("expected CVSS 9.0, got %f", event.CVSS)
	}

	if event.EPSS != 1.0 {
		t.Errorf("expected EPSS 1.0, got %f", event.EPSS)
	}

	if event.RiskScore != 100.0 {
		t.Errorf("expected RiskScore 100.0, got %f", event.RiskScore)
	}
}

func TestCISAKEVCollector_Collect_HTTPError(t *testing.T) {
	logger := logging.NewLogger("cisa-kev-test")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("Internal Server Error"))
	}))
	defer server.Close()

	collector := NewCISAKEVCollector(logger)
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	collector.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	originalURL := CISAKEVAPIURL
	defer func() { CISAKEVAPIURL = originalURL }()
	CISAKEVAPIURL = server.URL

	ctx := context.Background()
	_, err := collector.Collect(ctx)

	if err == nil {
		t.Error("expected error for HTTP 500")
	}
}

func TestCISAKEVCollector_ConvertToThreatEvent(t *testing.T) {
	logger := logging.NewLogger("cisa-kev-test")
	collector := NewCISAKEVCollector(logger)

	kev := struct {
		CVEID             string `json:"cveID"`
		VendorProject     string `json:"vendorProject"`
		Product           string `json:"product"`
		VulnerabilityName string `json:"vulnerabilityName"`
		DateAdded         string `json:"dateAdded"`
		ShortDescription  string `json:"shortDescription"`
		RequiredAction    string `json:"requiredAction"`
		DueDate           string `json:"dueDate"`
		Notes             string `json:"notes"`
	}{
		CVEID:             "CVE-2024-1234",
		VendorProject:     "Test Vendor",
		Product:           "Test Product",
		VulnerabilityName: "Test Vulnerability",
		DateAdded:         "2024-01-10",
		ShortDescription:  "Short description",
		RequiredAction:    "Apply updates immediately",
		DueDate:           "2024-01-20",
		Notes:             "Additional notes",
	}

	event := collector.convertToThreatEvent(kev, "2024-01-15")

	if event.ID != "CVE-2024-1234" {
		t.Errorf("expected ID CVE-2024-1234, got %s", event.ID)
	}

	if event.Source != "CISA_KEV" {
		t.Errorf("expected Source CISA_KEV, got %s", event.Source)
	}

	if event.Type != "KEV" {
		t.Errorf("expected Type KEV, got %s", event.Type)
	}

	if !event.IsKEV {
		t.Error("expected IsKEV to be true")
	}

	if event.Severity != "critical" {
		t.Errorf("expected Severity critical, got %s", event.Severity)
	}

	if event.CVSS != 9.0 {
		t.Errorf("expected CVSS 9.0, got %f", event.CVSS)
	}

	if event.EPSS != 1.0 {
		t.Errorf("expected EPSS 1.0, got %f", event.EPSS)
	}

	if event.RiskScore != 100.0 {
		t.Errorf("expected RiskScore 100.0, got %f", event.RiskScore)
	}

	if len(event.Components) != 1 || event.Components[0] != "Test Product" {
		t.Errorf("expected Components [Test Product], got %v", event.Components)
	}

	// Check that actions include all KEV actions
	actionMap := make(map[string]bool)
	for _, action := range event.Actions {
		actionMap[action] = true
	}

	expectedActions := []string{"cache_purge", "brain_update", "ui_banner"}
	for _, expected := range expectedActions {
		if !actionMap[expected] {
			t.Errorf("expected action %s not found", expected)
		}
	}
}

func TestCISAKEVCollector_Collect_FiltersOldKEVs(t *testing.T) {
	logger := logging.NewLogger("cisa-kev-test")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"title": "Known Exploited Vulnerabilities Catalog",
			"catalogVersion": "2024.01.01",
			"dateReleased": "2024-01-15",
			"count": 1,
			"vulnerabilities": [
				{
					"cveID": "CVE-2023-OLD",
					"vendorProject": "Old Vendor",
					"product": "Old Product",
					"vulnerabilityName": "Old Vulnerability",
					"dateAdded": "2023-01-01",
					"shortDescription": "Old description",
					"requiredAction": "Apply updates",
					"dueDate": "2023-01-10",
					"notes": "Old notes"
				}
			]
		}`))
	}))
	defer server.Close()

	collector := NewCISAKEVCollector(logger)
	httpConfig := httpclient.DefaultHTTPClientConfig()
	httpConfig.Logger = logger
	httpConfig.Timeout = 5 * time.Second
	collector.httpClient = httpclient.NewHardenedHTTPClient(httpConfig)

	originalURL := CISAKEVAPIURL
	defer func() { CISAKEVAPIURL = originalURL }()
	CISAKEVAPIURL = server.URL

	ctx := context.Background()
	events, err := collector.Collect(ctx)

	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	// Should filter out old KEVs (>7 days)
	if len(events) != 0 {
		t.Errorf("expected 0 events (old KEV filtered), got %d", len(events))
	}
}
