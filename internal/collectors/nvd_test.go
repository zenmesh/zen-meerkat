package collectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zenmesh/zen-meerkat/internal/logging"
)

func TestNewNVDCollector(t *testing.T) {
	logger := logging.NewLogger("nvd-test")

	collector := NewNVDCollector(logger, "")
	if collector == nil {
		t.Fatal("NewNVDCollector returned nil")
	}

	if collector.logger == nil {
		t.Error("logger is nil")
	}

	if collector.httpClient == nil {
		t.Error("httpClient is nil")
	}

	if collector.Name() != "NVD" {
		t.Errorf("expected name NVD, got %s", collector.Name())
	}
}

func TestNewNVDCollector_WithAPIKey(t *testing.T) {
	logger := logging.NewLogger("nvd-test")
	apiKey := "test-api-key"

	collector := NewNVDCollector(logger, apiKey)

	if collector.apiKey != apiKey {
		t.Errorf("expected apiKey %s, got %s", apiKey, collector.apiKey)
	}
}

func TestNVDCollector_Collect_Success(t *testing.T) {
	logger := logging.NewLogger("nvd-test")

	// Create mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("lastModStartDate") == "" {
			t.Error("expected lastModStartDate parameter")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"resultsPerPage": 1,
			"totalResults": 1,
			"vulnerabilities": [
				{
					"cve": {
						"id": "CVE-2024-1234",
						"published": "2024-01-01T00:00:00.000Z",
						"lastModified": "2024-01-02T00:00:00.000Z",
						"descriptions": [
							{
								"lang": "en",
								"value": "Test vulnerability description"
							}
						],
						"metrics": {
							"cvssMetricV31": [
								{
									"cvssData": {
										"baseScore": 9.5
									}
								}
							]
						},
						"references": [
							{"url": "https://example.com/cve-2024-1234"}
						]
					}
				}
			]
		}`))
	}))
	defer server.Close()

	collector := NewNVDCollector(logger, "")
	collector.httpClient = &http.Client{Timeout: 5 * time.Second}

	// Override API URL for testing
	originalURL := NVDAPIURL
	defer func() { NVDAPIURL = originalURL }()
	NVDAPIURL = server.URL

	ctx := context.Background()
	events, err := collector.Collect(ctx)

	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	if len(events) != 1 {
		t.Errorf("expected 1 event, got %d", len(events))
	}

	event := events[0]
	if event.ID != "CVE-2024-1234" {
		t.Errorf("expected ID CVE-2024-1234, got %s", event.ID)
	}

	if event.Source != "NVD" {
		t.Errorf("expected Source NVD, got %s", event.Source)
	}

	if event.Severity != "critical" {
		t.Errorf("expected Severity critical, got %s", event.Severity)
	}

	if event.CVSS != 9.5 {
		t.Errorf("expected CVSS 9.5, got %f", event.CVSS)
	}
}

func TestNVDCollector_Collect_HTTPError(t *testing.T) {
	logger := logging.NewLogger("nvd-test")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("Internal Server Error"))
	}))
	defer server.Close()

	collector := NewNVDCollector(logger, "")
	collector.httpClient = &http.Client{Timeout: 5 * time.Second}

	originalURL := NVDAPIURL
	defer func() { NVDAPIURL = originalURL }()
	NVDAPIURL = server.URL

	ctx := context.Background()
	_, err := collector.Collect(ctx)

	if err == nil {
		t.Error("expected error for HTTP 500")
	}
}

func TestNVDCollector_Collect_InvalidJSON(t *testing.T) {
	logger := logging.NewLogger("nvd-test")

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{invalid json}`))
	}))
	defer server.Close()

	collector := NewNVDCollector(logger, "")
	collector.httpClient = &http.Client{Timeout: 5 * time.Second}

	originalURL := NVDAPIURL
	defer func() { NVDAPIURL = originalURL }()
	NVDAPIURL = server.URL

	ctx := context.Background()
	_, err := collector.Collect(ctx)

	if err == nil {
		t.Error("expected error for invalid JSON")
	}
}

func TestNVDCollector_ConvertToThreatEvent(t *testing.T) {
	logger := logging.NewLogger("nvd-test")
	collector := NewNVDCollector(logger, "")

	nvd := NVDCVE{
		CVE: struct {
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
		}{
			ID:           "CVE-2024-1234",
			Published:    "2024-01-01T00:00:00.000Z",
			LastModified: "2024-01-02T00:00:00.000Z",
			Descriptions: []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			}{
				{Lang: "en", Value: "English description"},
				{Lang: "es", Value: "Descripción en español"},
			},
			Metrics: struct {
				CvssMetricV31 []struct {
					CvssData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
			}{
				CvssMetricV31: []struct {
					CvssData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				}{
					{CvssData: struct {
						BaseScore float64 `json:"baseScore"`
					}{BaseScore: 7.5}},
				},
			},
			References: []struct {
				URL string `json:"url"`
			}{
				{URL: "https://example.com/ref1"},
				{URL: "https://example.com/ref2"},
			},
		},
	}

	event := collector.convertToThreatEvent(nvd)

	if event.ID != "CVE-2024-1234" {
		t.Errorf("expected ID CVE-2024-1234, got %s", event.ID)
	}

	if event.Description != "English description" {
		t.Errorf("expected English description, got %s", event.Description)
	}

	if event.CVSS != 7.5 {
		t.Errorf("expected CVSS 7.5, got %f", event.CVSS)
	}

	if event.Severity != "high" {
		t.Errorf("expected Severity high, got %s", event.Severity)
	}

	if len(event.References) != 2 {
		t.Errorf("expected 2 references, got %d", len(event.References))
	}
}

func TestNVDCollector_ConvertToThreatEvent_SeverityLevels(t *testing.T) {
	logger := logging.NewLogger("nvd-test")
	collector := NewNVDCollector(logger, "")

	testCases := []struct {
		cvss     float64
		expected string
		name     string
	}{
		{9.5, "critical", "critical CVSS"},
		{7.5, "high", "high CVSS"},
		{5.0, "medium", "medium CVSS"},
		{2.0, "low", "low CVSS"},
		{0.0, "low", "zero CVSS"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			nvd := NVDCVE{
				CVE: struct {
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
				}{
					ID:           "CVE-2024-TEST",
					Published:    "2024-01-01T00:00:00.000Z",
					LastModified: "2024-01-01T00:00:00.000Z",
					Descriptions: []struct {
						Lang  string `json:"lang"`
						Value string `json:"value"`
					}{{Lang: "en", Value: "Test"}},
					Metrics: struct {
						CvssMetricV31 []struct {
							CvssData struct {
								BaseScore float64 `json:"baseScore"`
							} `json:"cvssData"`
						} `json:"cvssMetricV31"`
					}{
						CvssMetricV31: []struct {
							CvssData struct {
								BaseScore float64 `json:"baseScore"`
							} `json:"cvssData"`
						}{{CvssData: struct {
							BaseScore float64 `json:"baseScore"`
						}{BaseScore: tc.cvss}}},
					},
					References: []struct {
						URL string `json:"url"`
					}{},
				},
			}

			event := collector.convertToThreatEvent(nvd)

			if event.Severity != tc.expected {
				t.Errorf("expected severity %s for CVSS %f, got %s", tc.expected, tc.cvss, event.Severity)
			}
		})
	}
}

func TestNVDCollector_Collect_WithAPIKey(t *testing.T) {
	logger := logging.NewLogger("nvd-test")
	apiKey := "test-api-key"

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") != apiKey {
			t.Error("expected apiKey header")
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"resultsPerPage": 0,
			"totalResults": 0,
			"vulnerabilities": []
		}`))
	}))
	defer server.Close()

	collector := NewNVDCollector(logger, apiKey)
	collector.httpClient = &http.Client{Timeout: 5 * time.Second}

	originalURL := NVDAPIURL
	defer func() { NVDAPIURL = originalURL }()
	NVDAPIURL = server.URL

	ctx := context.Background()
	events, err := collector.Collect(ctx)

	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}

	if len(events) != 0 {
		t.Errorf("expected 0 events, got %d", len(events))
	}
}

func TestNVDCollector_ConvertToThreatEvent_NoCVSS(t *testing.T) {
	logger := logging.NewLogger("nvd-test")
	collector := NewNVDCollector(logger, "")

	nvd := NVDCVE{
		CVE: struct {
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
		}{
			ID:           "CVE-2024-1234",
			Published:    "2024-01-01T00:00:00.000Z",
			LastModified: "2024-01-01T00:00:00.000Z",
			Descriptions: []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			}{{Lang: "en", Value: "Test"}},
			Metrics: struct {
				CvssMetricV31 []struct {
					CvssData struct {
						BaseScore float64 `json:"baseScore"`
					} `json:"cvssData"`
				} `json:"cvssMetricV31"`
			}{}, // No CVSS metrics
			References: []struct {
				URL string `json:"url"`
			}{},
		},
	}

	event := collector.convertToThreatEvent(nvd)

	if event.CVSS != 0.0 {
		t.Errorf("expected CVSS 0.0 when no metrics, got %f", event.CVSS)
	}

	if event.Severity != "low" {
		t.Errorf("expected Severity low when CVSS is 0, got %s", event.Severity)
	}
}
