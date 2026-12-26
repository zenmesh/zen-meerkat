// Copyright 2026 Zen Mesh
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package correlate is the OPTIONAL correlation module: it watches scanner
// report CRDs, joins them against the meerkat threat store, and serves the
// three action queues (KEV ranked, --no-fix, --fixable) over an API for the
// dashboard's table panels.
//
// Boundaries (stated everywhere the data appears):
//   - fix-state is scanner-sourced; meerkat's enrichment never carries it;
//   - no per-CVE or per-image metrics exist (label cardinality) — the
//     metrics here are bounded by construction and tested so;
//   - the module is off by default: without it the core install gains zero
//     behavior, zero RBAC, and the dashboard's queues are honestly empty.
//
// Scanner adapters load as dynamic libraries (the owner's direction: Trivy,
// Grype, Kubescape support grows without growing the core binary). The
// loader verifies the adapter library's digest and version BEFORE load and
// fails closed, visibly, on any mismatch — a bad adapter never produces
// silently degraded queues.
package correlate

import (
	"fmt"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

// AdapterAPIVersion is the version of the contract between the loader and
// the dynamically loaded scanner adapters. Bump on any interface change:
// an adapter compiled against a different version refuses to load (fail
// closed) instead of mis-parsing reports.
const AdapterAPIVersion = "v1"

// Observation is one scan finding as the adapter surfaces it. It is the
// adapter-side projection of a scanner report row; the queue join enriches
// it with the meerkat threat store.
type Observation struct {
	CVE       string
	Image     string // the scanned artifact reference
	Workload  string // kind/name[/container] as the scanner attributed it
	Namespace string
	FixedIn   []string // the fixed versions the scanner reported (scanner-sourced)
	Severity  string
	CVSS      float64
}

// ScannerAdapter is the contract a scanner adapter library must expose.
// The adapter library exports a symbol named `ScannerAdapter` implementing
// this interface; the loader checks APIVersion() before trusting it.
type ScannerAdapter interface {
	// APIVersion returns the adapter API version this library speaks.
	APIVersion() string
	// ScannerName returns the scanner identity ("trivy", "grype", ...).
	ScannerName() string
	// ReportGVR returns the resource the loader should watch.
	ReportGVR() GVR
	// ParseReport converts one report CR into observations. Parse errors
	// are typed and reported by the engine, never silently dropped.
	ParseReport(report *unstructured.Unstructured) ([]Observation, error)
}

// GVR identifies the watched resource (mirrored from the SDK's
// dynamicinformer shape — see internal/k8s/dynamicinformer/README.md for
// the pin record).
type GVR struct {
	Group    string
	Version  string
	Resource string
}

// LoadError is the fail-closed refusal: the loader refuses to load an
// adapter whose digest, signature, or API version does not verify. The
// engine surfaces it on the module state endpoint — queues are never
// silently degraded.
type LoadError struct {
	Path    string
	Reason  string
	Wrapped error
}

func (e *LoadError) Error() string {
	if e.Wrapped != nil {
		return fmt.Sprintf("adapter %s refused: %s: %v", e.Path, e.Reason, e.Wrapped)
	}
	return fmt.Sprintf("adapter %s refused: %s", e.Path, e.Reason)
}

func (e *LoadError) Unwrap() error { return e.Wrapped }
