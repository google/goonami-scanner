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

package pipeline_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	ncpb "github.com/google/goonami-scanner/common/clients/nmap/nmap_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	smpb "github.com/google/goonami-scanner/core/metrics/scan_metrics_go_proto"
	wfpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
	cbpb "github.com/google/goonami-scanner/tools/callbackserver/callbackserver_config_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestEndToEndPipeline(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "when_vulnerable_pinot_scanned_with_httpscan_and_templated_detector_reports_verified_finding",
			run: func(t *testing.T) {
				srv := httptest.NewServer(servers.ApachePinotHandler())
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				sigDir := runner.WriteCustomWebIdentitySignatures(t)

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/sslsupport", "fp/iswebservice", "fp/webidentity"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/tpl/ApachePinot_ExposedUI"},
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory: proto.String(sigDir),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED (msg: %s)", res.Results.GetScanStatus(), res.Results.GetStatusMessage())
				}
				if !res.Results.GetTargetAlive() {
					t.Errorf("TargetAlive = false, want true")
				}

				findings := res.Results.GetScanFindings()
				if len(findings) != 1 {
					t.Fatalf("len(ScanFindings) = %d, want 1", len(findings))
				}
				if got := findings[0].GetVulnerability().GetMainId().GetValue(); got != "ApachePinot_ExposedUI" {
					t.Errorf("Vulnerability.MainId.Value = %q, want %q", got, "ApachePinot_ExposedUI")
				}
				reports := res.Results.GetFullDetectionReports().GetDetectionReports()
				if len(reports) != 1 || reports[0].GetDetectionStatus() != dpb.DetectionStatus_VULNERABILITY_VERIFIED {
					t.Errorf("FullDetectionReports = %v, want 1 VULNERABILITY_VERIFIED report", reports)
				}

				// Verify phase telemetry metrics across all 3 phases.
				if got := runner.MetricSum(res.Collector, metrics.ServicesDiscovered, nil); got != 1 {
					t.Errorf("services/discovered = %d, want 1", got)
				}
				if got := runner.MetricSum(res.Collector, metrics.Findings, map[metrics.LabelKey]string{metrics.LabelModule: "dt/tpl/ApachePinot_ExposedUI"}); got != 1 {
					t.Errorf("findings{module=dt/tpl/ApachePinot_ExposedUI} = %d, want 1", got)
				}
				for _, dist := range []*metrics.Distribution{
					metrics.ScanDuration,
					metrics.PortScanDuration,
					metrics.FingerprintDuration,
					metrics.DetectDuration,
				} {
					if stats, ok := res.Collector.Stats(t.Context(), dist); !ok || stats.Count != 1 {
						t.Errorf("distribution %s: ok=%t, count=%d, want ok=true, count=1", dist.Name(), ok, stats.Count)
					}
				}

				// Verify results.textproto and metrics.textproto serialization round-trip cleanly.
				resultsText, err := prototext.Marshal(res.Results)
				if err != nil {
					t.Fatalf("prototext.Marshal(ScanResults) failed: %v", err)
				}
				parsedResults := &srpb.ScanResults{}
				if err := prototext.Unmarshal(resultsText, parsedResults); err != nil {
					t.Fatalf("prototext.Unmarshal(ScanResults) failed: %v", err)
				}

				metricsText, err := prototext.Marshal(res.Collector.Export())
				if err != nil {
					t.Fatalf("prototext.Marshal(ScanMetrics) failed: %v", err)
				}
				parsedMetrics := &smpb.ScanMetrics{}
				if err := prototext.Unmarshal(metricsText, parsedMetrics); err != nil {
					t.Fatalf("prototext.Unmarshal(ScanMetrics) failed: %v", err)
				}
				if len(parsedMetrics.GetSeries()) == 0 {
					t.Errorf("ScanMetrics.Series is empty")
				}
			},
		},
		{
			name: "when_vulnerable_grafana_scanned_with_weak_credentials_detector_reports_verified_finding",
			run: func(t *testing.T) {
				var logins atomic.Int32
				srv := httptest.NewServer(servers.GrafanaWeakCredsHandler(true, &logins))
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				sigDir := runner.WriteCustomWebIdentitySignatures(t)

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice", "fp/webidentity"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/wktpl/GrafanaTemplatedWeakCredentials"},
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory: proto.String(sigDir),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED (msg: %s)", res.Results.GetScanStatus(), res.Results.GetStatusMessage())
				}

				findings := res.Results.GetScanFindings()
				if len(findings) != 1 {
					t.Fatalf("len(ScanFindings) = %d, want 1", len(findings))
				}
				if got := findings[0].GetVulnerability().GetMainId().GetValue(); got != "WEAK_CREDENTIALS_FOR_GRAFANA" {
					t.Errorf("Vulnerability.MainId.Value = %q, want %q", got, "WEAK_CREDENTIALS_FOR_GRAFANA")
				}
				if got := logins.Load(); got != 1 {
					t.Errorf("login attempts = %d, want 1", got)
				}
				if got := runner.MetricSum(res.Collector, metrics.HTTPRequests, nil); got == 0 {
					t.Errorf("http/requests metric = 0, want > 0")
				}
			},
		},
		{
			name: "when_oob_vulnerable_nodered_scanned_with_callback_server_verifies_interaction_and_runs_cleanup",
			run: func(t *testing.T) {
				pollURI, recordURI := runner.StartLocalCallbackServer(t)

				var cleanupCalled atomic.Bool
				srv := httptest.NewServer(servers.NodeREDHandler(&cleanupCalled))
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/tpl/NodeRED_ExposedUI"},
						}.Build(),
					}.Build(),
					Clients: cpb.ClientsConfig_builder{
						CallbackServer: cbpb.CallbackserverConfig_builder{
							HttpPollConfig: cbpb.EndpointConfig_builder{
								Mode:      cbpb.CallbackEndpointMode_MODE_USE_REMOTE_SERVER.Enum(),
								PublicUri: proto.String(pollURI),
							}.Build(),
							HttpRecordConfig: cbpb.EndpointConfig_builder{
								Mode:      cbpb.CallbackEndpointMode_MODE_USE_REMOTE_SERVER.Enum(),
								PublicUri: proto.String(recordURI),
							}.Build(),
							DnsRecordConfig: cbpb.EndpointConfig_builder{
								Mode:      cbpb.CallbackEndpointMode_MODE_USE_REMOTE_SERVER.Enum(),
								PublicUri: proto.String("cb.localhost.lan"),
							}.Build(),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED (msg: %s)", res.Results.GetScanStatus(), res.Results.GetStatusMessage())
				}

				findings := res.Results.GetScanFindings()
				if len(findings) != 1 {
					t.Fatalf("len(ScanFindings) = %d, want 1", len(findings))
				}
				if got := findings[0].GetVulnerability().GetMainId().GetValue(); got != "NODERED_EXPOSED_UI" {
					t.Errorf("Vulnerability.MainId.Value = %q, want %q", got, "NODERED_EXPOSED_UI")
				}
				if !cleanupCalled.Load() {
					t.Errorf("cleanup action restore_flows was not executed against target")
				}
			},
		},
		{
			name: "when_scanned_with_nmap_portscanner_discovers_ports_and_detects_vulnerability",
			run: func(t *testing.T) {
				srv := httptest.NewServer(servers.ApachePinotHandler())
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				fakeNmapPath := runner.WriteFakeNmapScript(t, host, "ipv4", []uint32{port})

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/nmap"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/tpl/ApachePinot_ExposedUI"},
						}.Build(),
					}.Build(),
					Clients: cpb.ClientsConfig_builder{
						Nmap: ncpb.NmapClientConfig_builder{
							BinaryPath: proto.String(fakeNmapPath),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED (msg: %s)", res.Results.GetScanStatus(), res.Results.GetStatusMessage())
				}
				if !res.Results.GetTargetAlive() {
					t.Errorf("TargetAlive = false, want true")
				}
				if len(res.Results.GetScanFindings()) != 1 {
					t.Errorf("len(ScanFindings) = %d, want 1", len(res.Results.GetScanFindings()))
				}
			},
		},
		{
			name: "when_scanned_with_noop_portscanner_marks_configured_port_open_without_portscan_probes_and_detects_vulnerability",
			run: func(t *testing.T) {
				var rootGetRequests atomic.Int32
				baseHandler := servers.ApachePinotHandler()
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodGet && r.URL.Path == "/" {
						rootGetRequests.Add(1)
					}
					baseHandler.ServeHTTP(w, r)
				}))
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/noop"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/tpl/ApachePinot_ExposedUI"},
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}
				if !res.Results.GetTargetAlive() {
					t.Errorf("TargetAlive = false, want true")
				}
				if len(res.Results.GetScanFindings()) != 1 {
					t.Errorf("len(ScanFindings) = %d, want 1", len(res.Results.GetScanFindings()))
				}
				// ps/noop emits the configured port without probing it, so GET / is only sent by
				// fp/iswebservice (1) and dt/tpl/ApachePinot_ExposedUI (1), totaling 2 requests.
				if got := rootGetRequests.Load(); got != 2 {
					t.Errorf("target received %d GET / requests with ps/noop, want 2 (0 from portscan)", got)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t)
		})
	}
}
