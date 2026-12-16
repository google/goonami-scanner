/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package inputs_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/entrypoint"
	"github.com/google/goonami-scanner/core/log"

	// Register Goonami's HTTP client and public scanner plugins for config initialization tests.
	_ "github.com/google/goonami-scanner/e2e/runner"
)

func TestInputConfigAndOverrides(t *testing.T) {
	tests := []struct {
		name      string
		baseText  string
		overrides []string
		wantErr   bool
	}{
		{
			name: "when_production_like_textproto_config_and_override_are_loaded_initializes_all_modules",
			baseText: `
globalcfg: {
  ports_to_scan: [80, 443]
  performance: {
    max_concurrency: 2
    timeout_per_request_seconds: 5
  }
  http: {
    max_requests_per_second: 100
  }
}
workflowcfg: {
  portscan: "ps/httpscan"
  fingerprinters: {
    require: ["fp/sslsupport", "fp/iswebservice", "fp/webidentity"]
  }
  detectors: {
    require: ["dt/tpl/.*", "dt/wktpl/.*", "dt/wk/.*"]
    ignore: ["dt/tpl/ExampleTemplated"]
  }
}
`,
			overrides: []string{
				"ports=8080",
				"globalcfg.performance.max_concurrency=4",
			},
			wantErr: false,
		},
		{
			name: "when_unknown_port_scanner_is_configured_entrypoint_returns_error",
			baseText: `
workflowcfg: {
  portscan: "ps/does_not_exist"
}
`,
			wantErr: true,
		},
		{
			name: "when_unknown_fingerprinter_pattern_is_required_entrypoint_returns_error",
			baseText: `
globalcfg: {
  ports_to_scan: [80]
}
workflowcfg: {
  portscan: "ps/noop"
  fingerprinters: {
    require: ["fp/does_not_exist"]
  }
}
`,
			wantErr: true,
		},
		{
			name: "when_unknown_detector_pattern_is_required_entrypoint_returns_error",
			baseText: `
globalcfg: {
  ports_to_scan: [80]
}
workflowcfg: {
  portscan: "ps/noop"
  detectors: {
    require: ["dt/does_not_exist/.*"]
  }
}
`,
			wantErr: true,
		},
		{
			name: "when_webidentity_uses_nonexistent_signatures_directory_entrypoint_returns_error",
			baseText: `
globalcfg: {
  ports_to_scan: [80]
}
workflowcfg: {
  portscan: "ps/noop"
  fingerprinters: {
    require: ["fp/webidentity"]
  }
}
plugins: {
  webidentity: {
    signatures_directory: "/nonexistent/goonami/webidentity/signatures"
  }
}
`,
			wantErr: true,
		},
		{
			name: "when_noop_portscanner_configured_without_ports_to_scan_entrypoint_returns_error",
			baseText: `
workflowcfg: {
  portscan: "ps/noop"
}
`,
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			basePath := filepath.Join(dir, "config.textproto")
			if err := os.WriteFile(basePath, []byte(tc.baseText), 0644); err != nil {
				t.Fatalf("os.WriteFile(%q) failed: %v", basePath, err)
			}

			cfg, err := config.FromFile(basePath)
			if err != nil {
				t.Fatalf("config.FromFile(%q) failed: %v", basePath, err)
			}

			if len(tc.overrides) > 0 {
				if err := cfg.ApplyOverrides(t.Context(), tc.overrides); err != nil {
					t.Fatalf("cfg.ApplyOverrides(%v) failed: %v", tc.overrides, err)
				}
				if got := cfg.GlobalConfig().GetPerformance().GetMaxConcurrency(); got != 4 {
					t.Errorf("MaxConcurrency after override = %d, want 4", got)
				}
				if gotPorts := cfg.GlobalConfig().GetPortsToScan(); len(gotPorts) != 1 || gotPorts[0] != 8080 {
					t.Errorf("PortsToScan after override = %v, want [8080]", gotPorts)
				}
			}

			workDir := t.TempDir()
			if err := cfg.CreateDirectories(workDir); err != nil {
				t.Fatalf("CreateDirectories() failed: %v", err)
			}
			defer func() {
				_ = cfg.Close(context.Background())
			}()

			_, err = entrypoint.New(t.Context(), &entrypoint.Options{
				Config: cfg,
				Logger: &log.DefaultLogger{VerboseLevel: 0},
			})
			if (err != nil) != tc.wantErr {
				t.Fatalf("entrypoint.New() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}
