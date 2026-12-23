package models

import "time"

// ThreatEvent represents a normalized threat/CVE event
type ThreatEvent struct {
	ID          string    `json:"id" db:"id"`                   // CVE-2024-12345 or internal ID
	Source      string    `json:"source" db:"source"`           // NVD, CISA_KEV, GITHUB_ADVISORY
	Type        string    `json:"type" db:"type"`               // CVE, KEV, ADVISORY
	Severity    string    `json:"severity" db:"severity"`       // critical, high, medium, low
	CVSS        float64   `json:"cvss" db:"cvss"`               // 0.0-10.0
	EPSS        float64   `json:"epss" db:"epss"`               // 0.0-1.0 (exploit prediction)
	IsKEV       bool      `json:"is_kev" db:"is_kev"`           // CISA Known Exploited Vulnerability
	Title       string    `json:"title" db:"title"`             // Short description
	Description string    `json:"description" db:"description"` // Full description
	References  []string  `json:"references" db:"references"`   // URLs
	Published   time.Time `json:"published" db:"published"`     // Original publication date
	Updated     time.Time `json:"updated" db:"updated"`         // Last update date
	IngestedAt  time.Time `json:"ingested_at" db:"ingested_at"` // When we ingested it

	// Component mapping
	Components []string `json:"components" db:"components"` // [kubernetes, docker, nginx, etc.]

	// Actions determined by policy engine
	Actions []string `json:"actions" db:"actions"` // [cache_purge, brain_update, ui_banner]

	// Scoring
	RiskScore float64 `json:"risk_score" db:"risk_score"` // 0.0-100.0

	// Metadata
	RawData  string `json:"raw_data,omitempty" db:"raw_data"` // Original JSON
	Checksum string `json:"checksum" db:"checksum"`           // For deduplication
}

// ThreatEventSummary for UI display
type ThreatEventSummary struct {
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	Severity  string    `json:"severity"`
	CVSS      float64   `json:"cvss"`
	EPSS      float64   `json:"epss,omitempty"`
	IsKEV     bool      `json:"is_kev"`
	RiskScore float64   `json:"riskScore,omitempty"` // the composite risk score (the enrichment output) — the ranking key for the agent-facing ranked views
	Published time.Time `json:"published"`
	Actions   []string  `json:"actions"`
}

// CacheInvalidationRequest for Redis operations
type CacheInvalidationRequest struct {
	Namespaces []string  `json:"namespaces"` // [ai:retrieval:*, ai:answers:*, ui:prefetch:*]
	Mode       string    `json:"mode"`       // hard_purge, ttl_cut, background_refresh
	Reason     string    `json:"reason"`     // CVE-2024-12345
	Timestamp  time.Time `json:"timestamp"`
}

// KnowledgeUpdate carries the payload shape for downstream
// knowledge-update consumers (the brain_update action label).
type BrainKnowledgeUpdate struct {
	CVEID      string    `json:"cve_id"`
	Mitigation string    `json:"mitigation"` // AI-readable mitigation text
	TTL        int       `json:"ttl"`        // Hours (typically 72)
	Priority   string    `json:"priority"`   // critical, high, medium, low
	UpdatedAt  time.Time `json:"updated_at"`
}

// PolicyRule for scoring and action determination
type PolicyRule struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Condition string   `json:"condition"` // cvss >= 9.0 && is_kev == true
	Actions   []string `json:"actions"`   // [cache_purge, brain_update, ui_banner]
	Priority  int      `json:"priority"`  // Higher number = higher priority
}

// HealthStatus for service health
type HealthStatus struct {
	Status     string    `json:"status"` // healthy, degraded, unhealthy
	Collectors []string  `json:"collectors"`
	LastPoll   time.Time `json:"last_poll"`
	EventCount int64     `json:"event_count"`
	Timestamp  time.Time `json:"timestamp"`
}

// CollectorRun is one collection-cycle receipt (per-collector row).
type CollectorRun struct {
	CollectorName   string    `json:"collector_name"`
	Status          string    `json:"status"`
	EventsCollected int       `json:"events_collected"`
	EventsStored    int       `json:"events_stored"`
	DurationMs      int       `json:"duration_ms"`
	ErrorMessage    string    `json:"error_message,omitempty"`
	Timestamp       time.Time `json:"timestamp"`
}
