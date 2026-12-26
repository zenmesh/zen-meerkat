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

// The Trivy scanner adapter as a dynamically loaded plugin
// (-buildmode=plugin). ALL parse logic lives in internal/correlate/trivy.go
// — one implementation serves the plugin, the differential tests, and any
// in-process use; this file is the delivery wrapper.
//
// The release job builds it with the SAME toolchain and dependency set as
// the correlate binary (the Go plugin requirement), pins the SHA-256
// digest, signs it with cosign, and attaches the SBOM — the loader refuses
// to load anything that does not match its pinned digest.
//
// The plugin builds ONLY via: go build -tags correlateplugin -buildmode=plugin
// (the normal repo builds skip this file - a plugin main has no func main).
//
//go:build correlateplugin

package main

import "github.com/zenmesh/zen-meerkat/internal/correlate"

// ScannerAdapter is the symbol the loader looks up. The type assertion to
// correlate.ScannerAdapter plus the APIVersion check happen in the loader.
//
//go:generate go build -buildmode=plugin -o trivy-adapter.so .
var ScannerAdapter correlate.ScannerAdapter = correlate.TrivyAdapter{}
