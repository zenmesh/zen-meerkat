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

// The Grafana backend datasource plugin binary. Grafana launches it as
// gpx_zenmesh-zenmeerkat-datasource; it serves the canonical queue
// schema over the SDK's gRPC transport. Read-only: it GETs the correlate
// module's /v1 API and nothing else.
package main

import (
	"os"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/datasource"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"

	"github.com/zenmesh/zen-meerkat/internal/grafanads"
)

func main() {
	if err := datasource.Manage("zenmesh-zenmeerkat-datasource", grafanads.NewDatasource, datasource.ManageOpts{}); err != nil {
		log.DefaultLogger.Error(err.Error())
		backend.Logger.Error("the datasource plugin could not start", "err", err)
		os.Exit(1)
	}
}
