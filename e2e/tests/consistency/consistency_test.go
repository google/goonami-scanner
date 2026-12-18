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

package consistency_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/common/testfakes/fakemodule"
	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	ncpb "github.com/google/goonami-scanner/common/clients/nmap/nmap_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	wfpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

var (
	consistencyModulesOnce sync.Once
	failPortNumber         atomic.Uint32
)

func TestOutputConsistencyAndEdgeCases(t *testing.T) {
	const (
		failingDetectorName = "dt/e2e/failing_detector"
		failingFPName       = "fp/e2e/fail_on_target_port"
		mixedDetectorName   = "dt/e2e/mixed_statuses"
	)

	failPortNumber.Store(0)
	t.Cleanup(func() { failPortNumber.Store(0) })

	consistencyModulesOnce.Do(func() {
		module.RegisterDetector(failingDetectorName, fakemodule.InitFakeVulnDetector(
			failingDetectorName,
			nil,
			func(ctx context.Context, service *netservice.NetworkService) (*dpb.DetectionReportList, error) {
				return nil, errors.New("synthetic detector failure")
			},
		))

		module.RegisterFingerprinter(failingFPName, fakemodule.InitFakeFingerprinter(
			failingFPName,
			nil,
			func(ctx context.Context, service *netservice.NetworkService) ([]*netservice.NetworkService, error) {
				if service.Proto().GetNetworkEndpoint().GetPort().GetPortNumber() == failPortNumber.Load() {
					return nil, errors.New("synthetic fingerprinter failure on port")
				}
				return []*netservice.NetworkService{service}, nil
			},
		))

		module.RegisterDetector(mixedDetectorName, fakemodule.InitFakeVulnDetector(
			mixedDetectorName,
			nil,
			func(ctx context.Context, service *netservice.NetworkService) (*dpb.DetectionReportList, error) {
				makeReport := func(id string, status dpb.DetectionStatus) *dpb.DetectionReport {
					return dpb.DetectionReport_builder{
						NetworkService:  service.Proto(),
						DetectionStatus: status,
						Vulnerability: vpb.Vulnerability_builder{
							MainId: vpb.VulnerabilityId_builder{
								Publisher: "GOOGLE",
								Value:     id,
							}.Build(),
						}.Build(),
					}.Build()
				}
				return dpb.DetectionReportList_builder{
					DetectionReports: []*dpb.DetectionReport{
						makeReport("VERIFIED_VULN", dpb.DetectionStatus_VULNERABILITY_VERIFIED),
						makeReport("PRESENT_VULN", dpb.DetectionStatus_VULNERABILITY_PRESENT),
						makeReport("SAFE_CHECK", dpb.DetectionStatus_SAFE),
					},
				}.Build(), nil
			},
		))
	})

	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "when_target_has_no_open_ports_returns_succeeded_with_target_not_alive",
			run: func(t *testing.T) {
				closedPort := servers.ClosedLoopbackPort(t)

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{closedPort},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(2),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/tpl/ApachePinot_ExposedUI"},
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, "127.0.0.1")
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}
				if res.Results.GetTargetAlive() {
					t.Errorf("TargetAlive = true, want false for closed port")
				}
				if len(res.Results.GetScanFindings()) != 0 {
					t.Errorf("len(ScanFindings) = %d, want 0", len(res.Results.GetScanFindings()))
				}
				if len(res.Results.GetReconnaissanceReport().GetNetworkServices()) != 0 {
					t.Errorf("len(NetworkServices) = %d, want 0", len(res.Results.GetReconnaissanceReport().GetNetworkServices()))
				}
			},
		},
		{
			name: "when_port_serves_non_http_tcp_banner_fingerprints_as_non_web_and_skips_web_detectors",
			run: func(t *testing.T) {
				host, port := servers.StartTCPBannerServer(t, []byte("SSH-2.0-OpenSSH_9.0\r\n"))
				fakeNmapPath := runner.WriteFakeNmapScript(t, host, "ipv4", []uint32{port})
				sigDir := runner.WriteCustomWebIdentitySignatures(t)

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(2),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/nmap"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/sslsupport", "fp/iswebservice", "fp/webidentity"},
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
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory: proto.String(sigDir),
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
				services := res.Results.GetReconnaissanceReport().GetNetworkServices()
				if len(services) != 1 {
					t.Fatalf("len(NetworkServices) = %d, want 1", len(services))
				}
				if len(services[0].GetSupportedHttpMethods()) != 0 {
					t.Errorf("SupportedHttpMethods = %v, want empty for non-HTTP TCP service", services[0].GetSupportedHttpMethods())
				}
				if len(res.Results.GetScanFindings()) != 0 {
					t.Errorf("len(ScanFindings) = %d, want 0", len(res.Results.GetScanFindings()))
				}
				if got := runner.MetricSum(res.Collector, metrics.HTTPRequests, nil); got != 1 {
					t.Errorf("runner.MetricSum(metrics.HTTPRequests) = %d, want 1 (only the fp/iswebservice probe)", got)
				}
			},
		},
		{
			name: "when_one_detector_fails_scan_status_is_partially_succeeded_and_other_findings_are_preserved",
			run: func(t *testing.T) {
				srv := httptest.NewServer(servers.ApachePinotHandler())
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
							Require: []string{failingDetectorName, "dt/tpl/ApachePinot_ExposedUI"},
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_PARTIALLY_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want PARTIALLY_SUCCEEDED", res.Results.GetScanStatus())
				}
				if len(res.Results.GetScanFindings()) != 1 {
					t.Fatalf("len(ScanFindings) = %d, want 1 surviving finding", len(res.Results.GetScanFindings()))
				}
				if got := runner.MetricSum(res.Collector, metrics.ModuleErrors, map[metrics.LabelKey]string{
					metrics.LabelModule: failingDetectorName,
				}); got != 1 {
					t.Errorf("module/errors for %s = %d, want 1", failingDetectorName, got)
				}
			},
		},
		{
			name: "when_fingerprinter_fails_on_one_port_scan_status_is_partially_succeeded_and_other_port_is_scanned",
			run: func(t *testing.T) {
				srvA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				}))
				defer srvA.Close()

				srvB := httptest.NewServer(servers.ApachePinotHandler())
				defer srvB.Close()

				host, portA := servers.ServerEndpoint(t, srvA)
				_, portB := servers.ServerEndpoint(t, srvB)
				failPortNumber.Store(portA)

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{portA, portB},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{failingFPName, "fp/iswebservice"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/tpl/ApachePinot_ExposedUI"},
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_PARTIALLY_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want PARTIALLY_SUCCEEDED", res.Results.GetScanStatus())
				}
				if len(res.Results.GetScanFindings()) != 1 {
					t.Fatalf("len(ScanFindings) = %d, want 1 finding from surviving port B", len(res.Results.GetScanFindings()))
				}
				gotPort := res.Results.GetScanFindings()[0].GetNetworkService().GetNetworkEndpoint().GetPort().GetPortNumber()
				if gotPort != portB {
					t.Errorf("finding port = %d, want %d", gotPort, portB)
				}
				if got := runner.MetricSum(res.Collector, metrics.ModuleErrors, map[metrics.LabelKey]string{
					metrics.LabelModule: failingFPName,
				}); got != 1 {
					t.Errorf("module/errors for %s = %d, want 1", failingFPName, got)
				}
			},
		},
		{
			name: "when_detectors_return_mixed_detection_statuses_only_vulnerable_statuses_appear_in_scan_findings",
			run: func(t *testing.T) {
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusOK)
				}))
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
							Require: []string{mixedDetectorName},
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}

				if got := len(res.Results.GetScanFindings()); got != 2 {
					t.Fatalf("len(ScanFindings) = %d, want 2 (VULNERABILITY_VERIFIED and VULNERABILITY_PRESENT)", got)
				}
				if got := len(res.Results.GetFullDetectionReports().GetDetectionReports()); got != 3 {
					t.Fatalf("len(FullDetectionReports) = %d, want 3 (including SAFE)", got)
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

func TestConcurrentMultiPortDeterminism(t *testing.T) {
	tests := []struct {
		name string
		runs int
	}{
		{
			name: "when_multiple_ports_scanned_concurrently_across_repeated_runs_produces_identical_normalized_results",
			runs: 5,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srvPinot1 := httptest.NewServer(servers.ApachePinotHandler())
			defer srvPinot1.Close()

			srvGrafana := httptest.NewServer(servers.GrafanaWeakCredsHandler(true, nil))
			defer srvGrafana.Close()

			srvSafe := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/html")
				_, _ = fmt.Fprintln(w, `<html><body>Safe Service</body></html>`)
			}))
			defer srvSafe.Close()

			srvPinot2 := httptest.NewServer(servers.ApachePinotHandler())
			defer srvPinot2.Close()

			host, port1 := servers.ServerEndpoint(t, srvPinot1)
			_, port2 := servers.ServerEndpoint(t, srvGrafana)
			_, port3 := servers.ServerEndpoint(t, srvSafe)
			_, port4 := servers.ServerEndpoint(t, srvPinot2)

			sigDir := runner.WriteCustomWebIdentitySignatures(t)

			cfgProto := cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					PortsToScan: []uint32{port1, port2, port3, port4},
					Performance: cpb.GlobalConfig_Performance_builder{
						MaxConcurrency:           proto.Int32(4),
						TimeoutPerRequestSeconds: proto.Int32(5),
					}.Build(),
				}.Build(),
				Workflowcfg: cpb.WorkflowConfiguration_builder{
					Portscan: proto.String("ps/httpscan"),
					Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
						Require: []string{"fp/sslsupport", "fp/iswebservice", "fp/webidentity"},
					}.Build(),
					Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
						Require: []string{
							"dt/tpl/ApachePinot_ExposedUI",
							"dt/wktpl/GrafanaTemplatedWeakCredentials",
						},
					}.Build(),
				}.Build(),
				Plugins: cpb.PluginsConfig_builder{
					Webidentity: wfpb.WebIdentityFpConfig_builder{
						SignaturesDirectory: proto.String(sigDir),
					}.Build(),
				}.Build(),
			}.Build()

			var baseline *srpb.ScanResults
			opts := []cmp.Option{
				protocmp.Transform(),
				protocmp.IgnoreFields(&srpb.ScanResults{}, "scan_start_timestamp", "scan_duration"),
				protocmp.IgnoreFields(&dpb.DetectionReport{}, "detection_timestamp"),
				protocmp.SortRepeatedFields((*nspb.WebServiceContext)(nil), "crawl_results"),
				protocmp.SortRepeated(func(a, b *nspb.NetworkService) bool {
					return a.GetNetworkEndpoint().GetPort().GetPortNumber() < b.GetNetworkEndpoint().GetPort().GetPortNumber()
				}),
				protocmp.SortRepeated(func(a, b *srpb.ScanFinding) bool {
					pa := a.GetNetworkService().GetNetworkEndpoint().GetPort().GetPortNumber()
					pb := b.GetNetworkService().GetNetworkEndpoint().GetPort().GetPortNumber()
					if pa != pb {
						return pa < pb
					}
					return a.GetVulnerability().GetMainId().GetValue() < b.GetVulnerability().GetMainId().GetValue()
				}),
				protocmp.SortRepeated(func(a, b *dpb.DetectionReport) bool {
					pa := a.GetNetworkService().GetNetworkEndpoint().GetPort().GetPortNumber()
					pb := b.GetNetworkService().GetNetworkEndpoint().GetPort().GetPortNumber()
					if pa != pb {
						return pa < pb
					}
					return a.GetVulnerability().GetMainId().GetValue() < b.GetVulnerability().GetMainId().GetValue()
				}),
			}

			for i := 0; i < tc.runs; i++ {
				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("run %d: ScanStatus = %v, want SUCCEEDED", i, res.Results.GetScanStatus())
				}
				if got := len(res.Results.GetScanFindings()); got != 3 {
					t.Fatalf("run %d: len(ScanFindings) = %d, want 3 (2 Pinot + 1 Grafana)", i, got)
				}
				if got := len(res.Results.GetReconnaissanceReport().GetNetworkServices()); got != 4 {
					t.Fatalf("run %d: len(NetworkServices) = %d, want 4", i, got)
				}
				if i == 0 {
					baseline = res.Results
					continue
				}
				if diff := cmp.Diff(baseline, res.Results, opts...); diff != "" {
					t.Fatalf("run %d produced non-deterministic ScanResults diff (-baseline +got):\n%s", i, diff)
				}
			}
		})
	}
}
