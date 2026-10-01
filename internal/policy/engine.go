package policy

import (
	"context"
	"fmt"

	"github.com/kube-zen/zen-meerkat/internal/logging"
	"github.com/kube-zen/zen-meerkat/internal/models"
)

// Engine determines actions for threat events based on policy rules
type Engine struct {
	logger *logging.Logger
	rules  []*models.PolicyRule
}

// NewEngine creates a new policy engine
func NewEngine(logger *logging.Logger) *Engine {
	return &Engine{
		logger: logger,
		rules:  defaultRules(),
	}
}

// defaultRules returns the default policy rules
func defaultRules() []*models.PolicyRule {
	return []*models.PolicyRule{
		{
			ID:        "kev-critical",
			Name:      "KEV Critical Action",
			Condition: "is_kev == true",
			Actions:   []string{"cache_purge", "brain_update", "ui_banner"},
			Priority:  100,
		},
		{
			ID:        "critical-cvss",
			Name:      "Critical CVSS Action",
			Condition: "cvss >= 9.0",
			Actions:   []string{"cache_purge", "brain_update", "ui_banner"},
			Priority:  90,
		},
		{
			ID:        "high-cvss",
			Name:      "High CVSS Action",
			Condition: "cvss >= 7.0",
			Actions:   []string{"brain_update", "ui_banner"},
			Priority:  70,
		},
		{
			ID:        "medium-cvss",
			Name:      "Medium CVSS Action",
			Condition: "cvss >= 4.0",
			Actions:   []string{"brain_update"},
			Priority:  40,
		},
	}
}

// DetermineActions evaluates rules and determines actions for an event
func (e *Engine) DetermineActions(event *models.ThreatEvent) []string {
	ctx := context.Background()
	actions := make(map[string]bool)

	for _, rule := range e.rules {
		if e.evaluateCondition(rule.Condition, event) {
			for _, action := range rule.Actions {
				actions[action] = true
			}

			e.logger.Debug(ctx, "Rule matched",
				logging.Op("determine_actions"),
				logging.String("event", event.ID),
				logging.String("rule", rule.Name),
				logging.String("actions", fmt.Sprintf("%v", rule.Actions)))
		}
	}

	// Convert map to slice
	actionList := make([]string, 0, len(actions))
	for action := range actions {
		actionList = append(actionList, action)
	}

	event.Actions = actionList

	return actionList
}

// evaluateCondition evaluates a policy condition (simplified)
func (e *Engine) evaluateCondition(condition string, event *models.ThreatEvent) bool {
	// Simplified condition evaluation
	// In production, use a proper expression evaluator

	switch condition {
	case "is_kev == true":
		return event.IsKEV
	case "cvss >= 9.0":
		return event.CVSS >= 9.0
	case "cvss >= 7.0":
		return event.CVSS >= 7.0
	case "cvss >= 4.0":
		return event.CVSS >= 4.0
	default:
		return false
	}
}

// ScoreEvent calculates a risk score for an event
func (e *Engine) ScoreEvent(event *models.ThreatEvent) float64 {
	// Base score from CVSS (0-100)
	score := event.CVSS * 10

	// KEV multiplier (actively exploited = maximum risk)
	if event.IsKEV {
		score = 100.0
	} else {
		// EPSS multiplier (exploit probability)
		// EPSS ranges from 0.0-1.0, representing probability of exploitation
		// High EPSS (>0.5) significantly increases risk
		if event.EPSS > 0.5 {
			// High exploit probability: add up to 30 points
			score += event.EPSS * 30
		} else if event.EPSS > 0.1 {
			// Medium exploit probability: add up to 15 points
			score += event.EPSS * 15
		} else if event.EPSS > 0.0 {
			// Low exploit probability: add up to 5 points
			score += event.EPSS * 5
		}
	}

	// Cap at 100
	if score > 100 {
		score = 100
	}

	event.RiskScore = score

	return score
}

// ProcessBatch processes a batch of events
func (e *Engine) ProcessBatch(events []*models.ThreatEvent) {
	ctx := context.Background()
	e.logger.Info(ctx, "Processing batch",
		logging.Op("process_batch"),
		logging.Int("count", len(events)))

	for _, event := range events {
		e.ScoreEvent(event)
		e.DetermineActions(event)
	}

	e.logger.Info(ctx, "Batch processed",
		logging.Op("process_batch"),
		logging.Int("count", len(events)))
}
