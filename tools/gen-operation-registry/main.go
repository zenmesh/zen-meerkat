// Copyright 2026 Zen Mesh. Scout quality ownership (UNKNOWN-ZERO / Q2).
//
// gen-operation-registry: ENGINE-EMITTED four-surface parity registry.
// docs/operation-registry.json is GENERATED from the live
// internal/qualify.Operations — never hand-typed; regenerate with
//
//	go run ./tools/gen-operation-registry
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/kube-zen/zen-meerkat/internal/qualify"
)

func main() {
	ops := make([]map[string]any, 0, len(qualify.Operations))
	for _, o := range qualify.Operations {
		surfaces := map[string]bool{
			"api":         o.Path != "",
			"mcp":         o.MCPTool != "",
			"cli":         o.CLI != "" && o.CLI != "-",
			"ui":          false, // applicable-and-DEFERRED per AUTHORITY.md (recorded decision) — never N/A, never invented
			"declarative": false, // no declarative operations surface exists — never invented
		}
		cls := "READ_ONLY"
		if o.Mutable {
			cls = "REVERSIBLE_MUTATION" // re-ingest recomputes meerkat's OWN store; no estate effects, no irreversible ops
		}
		idem := "IDEMPOTENT"
		if o.Mutable {
			idem = "NON_IDEMPOTENT" // conservative: no stated dedup law on run/enrich
		}
		noun, verb := o.Name, ""
		if i := strings.Index(o.Name, "."); i > 0 {
			noun, verb = o.Name[:i], o.Name[i+1:]
		}
		ops = append(ops, map[string]any{
			"operation_id":      o.Name,
			"version":           "1", // no per-op version law yet — first registry version, stated as such
			"noun":              noun,
			"verb":              verb,
			"description":       fmt.Sprintf("%s %s", o.Method, o.Path),
			"consequence_class": cls,
			"permission":        "in-cluster service trust (no per-call auth in this slice); mutating ops are API-only and HTTP-verb-bounded",
			"tenancy":           "estate-level threat intelligence (singleton service; no tenant dimension)",
			"idempotency":       idem,
			"occ":               "not carried in this slice — no external authority binding; qualify.OperationDigest binds the surface identity instead",
			"destructive_ceremony": map[string]any{
				"required": false,
				"law":      "no irreversible operations exist; collection/enrichment are ingest of meerkat's own store, never estate effects (AUTHORITY.md)",
			},
			"surface_availability": surfaces,
			"api_binding":          map[string]string{"method": o.Method, "route": o.Path},
			"mcp_tool":             o.MCPTool,
			"cli_binding":          o.CLI,
			"parity_receipt":       "internal/qualify battery (the registry digest rides the qualification receipt; the MCP table and the API mux are generated from THIS table)",
		})
	}
	doc := map[string]any{
		"schema":           "zen-remediator-style/operation-registry/v1",
		"schema_id":        "kube-zen/meerkat-operation-registry/v1",
		"product":          "zen-meerkat",
		"owner":            "scout (quality ownership per the 2026-10-05 mega-tranche; product lane: meerkat)",
		"generated":        true,
		"generator":        "tools/gen-operation-registry (engine-emitted from internal/qualify.Operations — never hand-typed)",
		"generation":       qualify.Generation(),
		"registry_digest":  qualify.OperationDigest(),
		"registry_law":     "one table drives the API mux, the MCP tool table, the CLI verbs and the semantic digest; MCP stays read-only until demand is proven (recorded law); mutating ops touch ONLY meerkat's own store",
		"surface_note":     "ui is applicable-and-DEFERRED (AUTHORITY.md decision recorded at d30c03c: threat-event semantics ARE Meerkat-owned operator semantics — the next product slice on the same API; Mon dashboards do not substitute); declarative does not exist — never invented",
		"source_law":       "zen-mgmt/registries/architecture/four-surface-parity-law.yaml + internal/qualify (Program 1 pattern)",
		"operations_total": len(ops),
		"operations":       ops,
	}
	b, _ := json.MarshalIndent(doc, "", " ")
	if err := os.WriteFile("docs/operation-registry.json", append(b, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("docs/operation-registry.json emitted: %d operations (digest %s)\n", len(ops), qualify.OperationDigest()[:22])
}
