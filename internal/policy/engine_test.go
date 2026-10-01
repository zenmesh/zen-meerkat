package policy

import (
	"testing"

	"github.com/kube-zen/zen-meerkat/internal/logging"
	"github.com/kube-zen/zen-meerkat/internal/models"
)

func TestNewEngine(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	if engine == nil {
		t.Fatal("NewEngine returned nil")
	}

	if engine.logger == nil {
		t.Error("logger is nil")
	}

	if len(engine.rules) == 0 {
		t.Error("expected default rules to be loaded")
	}
}

func TestEngine_ScoreEvent_CVSS(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	testCases := []struct {
		cvss     float64
		expected float64
		name     string
	}{
		{0.0, 0.0, "zero CVSS"},
		{5.0, 50.0, "medium CVSS"},
		{7.5, 75.0, "high CVSS"},
		{9.5, 95.0, "critical CVSS"},
		{10.0, 100.0, "maximum CVSS"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			event := &models.ThreatEvent{
				CVSS:  tc.cvss,
				IsKEV: false,
				EPSS:  0.0,
			}

			score := engine.ScoreEvent(event)

			if score != tc.expected {
				t.Errorf("expected score %f, got %f", tc.expected, score)
			}

			if event.RiskScore != score {
				t.Error("expected RiskScore to be set on event")
			}
		})
	}
}

func TestEngine_ScoreEvent_KEV(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	event := &models.ThreatEvent{
		CVSS:  5.0, // Low CVSS
		IsKEV: true,
		EPSS:  0.0,
	}

	score := engine.ScoreEvent(event)

	if score != 100.0 {
		t.Errorf("expected KEV to score 100.0, got %f", score)
	}
}

func TestEngine_ScoreEvent_EPSS(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	testCases := []struct {
		cvss     float64
		epss     float64
		expected float64
		name     string
	}{
		{5.0, 0.0, 50.0, "no EPSS"},
		{5.0, 0.05, 50.25, "low EPSS"},                     // 50 + (0.05 * 5) = 50.25
		{5.0, 0.15, 52.25, "medium EPSS"},                  // 50 + (0.15 * 15) = 52.25
		{5.0, 0.75, 72.5, "high EPSS"},                     // 50 + (0.75 * 30) = 72.5
		{9.0, 0.75, 100.0, "high CVSS + high EPSS capped"}, // 90 + 22.5 = 112.5 -> capped at 100
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			event := &models.ThreatEvent{
				CVSS:  tc.cvss,
				IsKEV: false,
				EPSS:  tc.epss,
			}

			score := engine.ScoreEvent(event)

			if score != tc.expected {
				t.Errorf("expected score %f, got %f", tc.expected, score)
			}
		})
	}
}

func TestEngine_ScoreEvent_KEVOverridesEPSS(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	event := &models.ThreatEvent{
		CVSS:  5.0,
		IsKEV: true,
		EPSS:  0.75, // High EPSS, but KEV should override
	}

	score := engine.ScoreEvent(event)

	if score != 100.0 {
		t.Errorf("expected KEV to override EPSS and score 100.0, got %f", score)
	}
}

func TestEngine_DetermineActions_KEV(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	event := &models.ThreatEvent{
		ID:    "CVE-2024-1234",
		IsKEV: true,
		CVSS:  5.0, // Low CVSS, but KEV should trigger actions
	}

	actions := engine.DetermineActions(event)

	if len(actions) == 0 {
		t.Error("expected actions for KEV event")
	}

	actionMap := make(map[string]bool)
	for _, action := range actions {
		actionMap[action] = true
	}

	expectedActions := []string{"cache_purge", "brain_update", "ui_banner"}
	for _, expected := range expectedActions {
		if !actionMap[expected] {
			t.Errorf("expected action %s not found in %v", expected, actions)
		}
	}
}

func TestEngine_DetermineActions_CriticalCVSS(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	event := &models.ThreatEvent{
		ID:    "CVE-2024-1234",
		CVSS:  9.5,
		IsKEV: false,
	}

	actions := engine.DetermineActions(event)

	if len(actions) == 0 {
		t.Error("expected actions for critical CVSS event")
	}

	actionMap := make(map[string]bool)
	for _, action := range actions {
		actionMap[action] = true
	}

	if !actionMap["cache_purge"] {
		t.Error("expected cache_purge action for critical CVSS")
	}

	if !actionMap["brain_update"] {
		t.Error("expected brain_update action for critical CVSS")
	}

	if !actionMap["ui_banner"] {
		t.Error("expected ui_banner action for critical CVSS")
	}
}

func TestEngine_DetermineActions_HighCVSS(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	event := &models.ThreatEvent{
		ID:    "CVE-2024-1234",
		CVSS:  7.5,
		IsKEV: false,
	}

	actions := engine.DetermineActions(event)

	actionMap := make(map[string]bool)
	for _, action := range actions {
		actionMap[action] = true
	}

	if actionMap["cache_purge"] {
		t.Error("high CVSS should not trigger cache_purge")
	}

	if !actionMap["brain_update"] {
		t.Error("expected brain_update action for high CVSS")
	}

	if !actionMap["ui_banner"] {
		t.Error("expected ui_banner action for high CVSS")
	}
}

func TestEngine_DetermineActions_MediumCVSS(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	event := &models.ThreatEvent{
		ID:    "CVE-2024-1234",
		CVSS:  5.0,
		IsKEV: false,
	}

	actions := engine.DetermineActions(event)

	actionMap := make(map[string]bool)
	for _, action := range actions {
		actionMap[action] = true
	}

	if actionMap["cache_purge"] {
		t.Error("medium CVSS should not trigger cache_purge")
	}

	if actionMap["ui_banner"] {
		t.Error("medium CVSS should not trigger ui_banner")
	}

	if !actionMap["brain_update"] {
		t.Error("expected brain_update action for medium CVSS")
	}
}

func TestEngine_DetermineActions_LowCVSS(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	event := &models.ThreatEvent{
		ID:    "CVE-2024-1234",
		CVSS:  2.0,
		IsKEV: false,
	}

	actions := engine.DetermineActions(event)

	if len(actions) != 0 {
		t.Errorf("expected no actions for low CVSS, got %v", actions)
	}
}

func TestEngine_EvaluateCondition(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	testCases := []struct {
		condition string
		event     *models.ThreatEvent
		expected  bool
		name      string
	}{
		{"is_kev == true", &models.ThreatEvent{IsKEV: true}, true, "KEV true"},
		{"is_kev == true", &models.ThreatEvent{IsKEV: false}, false, "KEV false"},
		{"cvss >= 9.0", &models.ThreatEvent{CVSS: 9.5}, true, "CVSS >= 9.0 true"},
		{"cvss >= 9.0", &models.ThreatEvent{CVSS: 8.5}, false, "CVSS >= 9.0 false"},
		{"cvss >= 7.0", &models.ThreatEvent{CVSS: 7.5}, true, "CVSS >= 7.0 true"},
		{"cvss >= 7.0", &models.ThreatEvent{CVSS: 6.5}, false, "CVSS >= 7.0 false"},
		{"cvss >= 4.0", &models.ThreatEvent{CVSS: 5.0}, true, "CVSS >= 4.0 true"},
		{"cvss >= 4.0", &models.ThreatEvent{CVSS: 3.5}, false, "CVSS >= 4.0 false"},
		{"unknown_condition", &models.ThreatEvent{}, false, "unknown condition"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := engine.evaluateCondition(tc.condition, tc.event)
			if result != tc.expected {
				t.Errorf("expected %v, got %v for condition %s", tc.expected, result, tc.condition)
			}
		})
	}
}

func TestEngine_ProcessBatch(t *testing.T) {
	logger := logging.NewLogger("policy-test")
	engine := NewEngine(logger)

	events := []*models.ThreatEvent{
		{
			ID:    "CVE-2024-1234",
			CVSS:  9.5,
			IsKEV: false,
			EPSS:  0.0,
		},
		{
			ID:    "CVE-2024-5678",
			CVSS:  5.0,
			IsKEV: true,
			EPSS:  0.0,
		},
		{
			ID:    "CVE-2024-9999",
			CVSS:  3.0,
			IsKEV: false,
			EPSS:  0.0,
		},
	}

	engine.ProcessBatch(events)

	// Verify scores were calculated
	if events[0].RiskScore == 0.0 {
		t.Error("expected RiskScore to be set for event 0")
	}

	if events[1].RiskScore != 100.0 {
		t.Error("expected KEV event to have RiskScore 100.0")
	}

	// Verify actions were determined
	if len(events[0].Actions) == 0 {
		t.Error("expected actions for critical CVSS event")
	}

	if len(events[1].Actions) == 0 {
		t.Error("expected actions for KEV event")
	}
}
