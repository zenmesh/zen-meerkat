// Copyright 2026 Zen Mesh. All rights reserved.

// Package v1alpha1 defines the zen-meerkat Kubernetes storage API.
//
// STORAGE LAW: durable state is stored as Kubernetes custom resources
// (the project's durable CRD persistence precedent) — not as rows in an
// external database. Threat events are
// `ThreatEvent` resources; collection runs are `CollectorRun` receipts.
// Deduplication is idempotent upsert by resource name (the event ID).
package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

var (
	// SchemeBuilder registers the storage types with a runtime scheme.
	SchemeBuilder = runtime.NewSchemeBuilder(addKnownTypes)
	// AddToScheme is exposed for clients (the API server gets the CRD yaml
	// from the chart; this registration is for in-process clients).
	AddToScheme = SchemeBuilder.AddToScheme
)

func addKnownTypes(scheme *runtime.Scheme) error {
	scheme.AddKnownTypes(GroupVersion,
		&ThreatEvent{}, &ThreatEventList{},
		&CollectorRun{}, &CollectorRunList{},
	)
	metav1.AddToGroupVersion(scheme, GroupVersion)
	return nil
}

var GroupVersion = schema.GroupVersion{Group: "meerkat.zen-mesh.io", Version: "v1alpha1"}

const (

	// ThreatEventKind / CollectorRunKind are the storage kinds.
	ThreatEventKind  = "ThreatEvent"
	CollectorRunKind = "CollectorRun"

	// Label keys used for queryable indexing (kubectl/helm-visible).
	LabelSeverity = "meerkat.zen-mesh.io/severity"
	LabelSource   = "meerkat.zen-mesh.io/source"
	LabelKEV      = "meerkat.zen-mesh.io/kev"
	LabelType     = "meerkat.zen-mesh.io/type"
	// LabelTTL marks seconds-since-creation retention hints for TTL
	// cleanup policies (zen-cleaner compatible).
	LabelTTL = "meerkat.zen-mesh.io/ttl-seconds"

	// AnnotationLastSeenAt stamps the RFC3339 time the collector last
	// stored the event (refreshed on every upsert). ThreatEvents are
	// idempotent upserts per advisory ID, so metadata.creationTimestamp is
	// FIRST-SEEN, not last-seen — retention that must let still-fed
	// advisories live (and age out only once the feed stops carrying them)
	// keys off this annotation, never off creation age.
	AnnotationLastSeenAt = "meerkat.zen-mesh.io/last-seen-at"
)

// ThreatEventSpec is the durable content of one collected threat event.
type ThreatEventSpec struct {
	// ID is the original event identifier (e.g. CVE-2026-12345, GHSA-xxxx).
	// The resource name is its DNS-safe slug; this field preserves the ID
	// exactly as collected.
	ID          string   `json:"id"`
	Source      string   `json:"source"`
	Type        string   `json:"type"`
	Severity    string   `json:"severity"`
	CVSS        float64  `json:"cvss"`
	EPSS        float64  `json:"epss"`
	IsKEV       bool     `json:"isKev"`
	Title       string   `json:"title"`
	Description string   `json:"description,omitempty"`
	References  []string `json:"references,omitempty"`
	Published   string   `json:"published,omitempty"` // RFC3339
	Updated     string   `json:"updated,omitempty"`   // RFC3339
	Components  []string `json:"components,omitempty"`
	Actions     []string `json:"actions,omitempty"`
	RiskScore   float64  `json:"riskScore"`
	// RawData is the original feed payload, bounded at ingest (32 KiB cap).
	RawData  string `json:"rawData,omitempty"`
	Checksum string `json:"checksum"`
}

// ThreatEvent is one collected and enriched threat-intelligence event.
// +kubebuilder:resource:scope=Namespaced,shortName=tev
// +kubebuilder:printcolumn:name="SEVERITY",type=string,JSONPath=`.spec.severity`
// +kubebuilder:printcolumn:name="CVSS",type=number,JSONPath=`.spec.cvss`
// +kubebuilder:printcolumn:name="EPSS",type=number,JSONPath=`.spec.epss`
// +kubebuilder:printcolumn:name="KEV",type=boolean,JSONPath=`.spec.isKev`
// +kubebuilder:printcolumn:name="SOURCE",type=string,JSONPath=`.spec.source`
// +kubebuilder:printcolumn:name="PUBLISHED",type=date,JSONPath=`.spec.published`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`
type ThreatEvent struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec ThreatEventSpec `json:"spec"`
}

// ThreatEventList is a list of ThreatEvent resources.
// +kubebuilder:object:root=true
type ThreatEventList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []ThreatEvent `json:"items"`
}

// CollectorRunSpec is the durable receipt of one collection cycle.
type CollectorRunSpec struct {
	CollectorName   string `json:"collectorName"`
	Status          string `json:"status"` // success | partial | failed
	EventsCollected int    `json:"eventsCollected"`
	EventsStored    int    `json:"eventsStored"`
	DurationMs      int    `json:"durationMs"`
	ErrorMessage    string `json:"errorMessage,omitempty"`
}

// CollectorRun is one collection-cycle receipt (append-only history).
// +kubebuilder:resource:scope=Namespaced,shortName=crun
// +kubebuilder:printcolumn:name="COLLECTOR",type=string,JSONPath=`.spec.collectorName`
// +kubebuilder:printcolumn:name="STATUS",type=string,JSONPath=`.spec.status`
// +kubebuilder:printcolumn:name="COLLECTED",type=integer,JSONPath=`.spec.eventsCollected`
// +kubebuilder:printcolumn:name="STORED",type=integer,JSONPath=`.spec.eventsStored`
// +kubebuilder:printcolumn:name="AGE",type=date,JSONPath=`.metadata.creationTimestamp`
type CollectorRun struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec CollectorRunSpec `json:"spec"`
}

// CollectorRunList is a list of CollectorRun resources.
// +kubebuilder:object:root=true
type CollectorRunList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []CollectorRun `json:"items"`
}
