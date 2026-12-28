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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/google/goonami-scanner/common/testfakes/fakemodule"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report"
	"github.com/google/goonami-scanner/core/report/finding"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"github.com/google/goonami-scanner/plugins/fingerprint/webidentity/hash"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	fpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/fingerprint_go_proto"
	wfpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
)

var (
	contractInspectorOnce sync.Once
	splitFinderOnce       sync.Once
	capturedMu            sync.Mutex
	capturedServices      []*netservice.NetworkService
)

func TestCrossPhaseNetworkServiceContracts(t *testing.T) {
	const inspectorName = "dt/e2e/contract_inspector"
	contractInspectorOnce.Do(func() {
		module.RegisterDetector(inspectorName, fakemodule.InitFakeVulnDetector(
			inspectorName,
			nil,
			func(ctx context.Context, service *netservice.NetworkService) error {
				capturedMu.Lock()
				capturedServices = append(capturedServices, service.Clone())
				capturedMu.Unlock()
				return nil
			},
		))
	})

	// Helper to compute exact webidentity content hash for a response body with text/html Content-Type.
	computeHTMLHash := func(t *testing.T, body string) string {
		t.Helper()
		resp := &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/html"}},
		}
		h, err := hash.FromResponse(resp, []byte(body))
		if err != nil {
			t.Fatalf("hash.FromResponse() failed: %v", err)
		}
		return h.Hex()
	}

	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "when_http_service_is_fingerprinted_populates_methods_crawl_results_and_software_identity",
			run: func(t *testing.T) {
				capturedMu.Lock()
				capturedServices = nil
				capturedMu.Unlock()

				indexBody := `<html><body>Welcome <a href="/version">ver</a></body></html>` + "\n"
				versionBody := `<html><body>Version 2.0</body></html>` + "\n"
				indexHash := computeHTMLHash(t, indexBody)
				versionHash := computeHTMLHash(t, versionBody)

				sigDir := runner.WriteCustomWebIdentitySignatures(t, fpb.WebFingerprint_builder{
					Info: fpb.FingerprintInfo_builder{
						Name:     "TestCMS",
						Software: "test-cms",
					}.Build(),
					Steps: []*fpb.Step{
						fpb.Step_builder{
							Name: "index",
							Path: proto.String("/"),
							Response: fpb.HttpResponse_builder{
								StatusCodes: []int32{http.StatusOK},
								ExpectAll: fpb.HttpResponse_ExpectAll_builder{
									Conditions: []*fpb.HttpResponse_Expectation{
										fpb.HttpResponse_Expectation_builder{
											Hash: fpb.HttpResponse_Hash_builder{
												Murmur3Hashes: []string{indexHash},
											}.Build(),
										}.Build(),
									},
								}.Build(),
							}.Build(),
						}.Build(),
						fpb.Step_builder{
							Name: "version",
							Path: proto.String("/version"),
							Response: fpb.HttpResponse_builder{
								StatusCodes: []int32{http.StatusOK},
								ExpectAll: fpb.HttpResponse_ExpectAll_builder{
									Conditions: []*fpb.HttpResponse_Expectation{
										fpb.HttpResponse_Expectation_builder{
											Hash: fpb.HttpResponse_Hash_builder{
												Murmur3Hashes: []string{versionHash},
											}.Build(),
										}.Build(),
									},
								}.Build(),
								VersionExtractors: []*fpb.VersionExtractor{
									fpb.VersionExtractor_builder{
										Murmur3Hash:    versionHash,
										StaticVersions: []string{"2.0"},
									}.Build(),
								},
							}.Build(),
						}.Build(),
					},
					Workflows: []*fpb.Workflow{
						fpb.Workflow_builder{
							Steps: []string{"index", "version"},
						}.Build(),
					},
				}.Build())

				mux := http.NewServeMux()
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(indexBody))
				})
				mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(versionBody))
				})
				srv := httptest.NewServer(mux)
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
						Portscan: proto.String("ps/noop"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/sslsupport", "fp/iswebservice", "fp/webidentity"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{inspectorName},
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory: proto.String(sigDir),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.Status() != report.ScanStatusSucceeded {
					t.Fatalf("Status = %v, want SUCCEEDED", res.Results.Status())
				}

				capturedMu.Lock()
				gotServices := append([]*netservice.NetworkService(nil), capturedServices...)
				capturedMu.Unlock()

				if len(gotServices) != 1 {
					t.Fatalf("detector received %d services, want 1", len(gotServices))
				}
				svc := gotServices[0]
				if len(svc.SupportedHTTPMethods()) == 0 {
					t.Errorf("SupportedHTTPMethods is empty, want populated by fp/iswebservice")
				}
				if got := svc.WebSoftwareName(); got != "test-cms" {
					t.Errorf("WebSoftwareName = %q, want %q", got, "test-cms")
				}
				versions := svc.WebVersions()
				if len(versions) != 1 || versions[0] != "2.0" {
					t.Errorf("WebVersions = %v, want [2.0]", versions)
				}
				if len(svc.CrawlResults()) != 2 {
					t.Errorf("len(CrawlResults) = %d, want 2 (/ and /version)", len(svc.CrawlResults()))
				}
			},
		},
		{
			name: "when_https_service_is_fingerprinted_sslsupport_enables_https_webroot_and_detection",
			run: func(t *testing.T) {
				srv := httptest.NewTLSServer(servers.ApachePinotHandler())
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
						Portscan: proto.String("ps/noop"),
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
				if res.Results.Status() != report.ScanStatusSucceeded {
					t.Fatalf("Status = %v, want SUCCEEDED", res.Results.Status())
				}
				services := res.Results.Services()
				if len(services) != 1 {
					t.Fatalf("len(Services) = %d, want 1", len(services))
				}
				if len(services[0].SupportedSSLVersions()) == 0 {
					t.Errorf("SupportedSSLVersions is empty on HTTPS service, want populated by fp/sslsupport")
				}
				crawls := services[0].CrawlResults()
				if len(crawls) == 0 || !strings.HasPrefix(crawls[0].URL(), "https://") {
					t.Errorf("CrawlResults = %v, want https:// URL", crawls)
				}
				if len(res.Results.Findings()) != 1 {
					t.Errorf("len(Findings) = %d, want 1 on HTTPS service", len(res.Results.Findings()))
				}
			},
		},
		{
			name: "when_single_port_hosts_multiple_web_apps_webidentity_splits_into_multiple_services",
			run: func(t *testing.T) {
				capturedMu.Lock()
				capturedServices = nil
				capturedMu.Unlock()

				rootBody := `<html><body><a href="/app1/version">1</a><a href="/app2/version">2</a></body></html>` + "\n"
				app1Body := `<html><body>App 1.0</body></html>` + "\n"
				app2Body := `<html><body>App 2.0</body></html>` + "\n"
				app1Hash := computeHTMLHash(t, app1Body)
				app2Hash := computeHTMLHash(t, app2Body)

				sigDir := runner.WriteCustomWebIdentitySignatures(t, fpb.WebFingerprint_builder{
					Info: fpb.FingerprintInfo_builder{
						Name:     "MultiApp",
						Software: "multi-app",
					}.Build(),
					Steps: []*fpb.Step{
						fpb.Step_builder{
							Name:       "version_page",
							PathSuffix: proto.String("/version"),
							Response: fpb.HttpResponse_builder{
								StatusCodes: []int32{http.StatusOK},
								ExpectAll: fpb.HttpResponse_ExpectAll_builder{
									Conditions: []*fpb.HttpResponse_Expectation{
										fpb.HttpResponse_Expectation_builder{
											Hash: fpb.HttpResponse_Hash_builder{
												Murmur3Hashes: []string{app1Hash, app2Hash},
											}.Build(),
										}.Build(),
									},
								}.Build(),
								VersionExtractors: []*fpb.VersionExtractor{
									fpb.VersionExtractor_builder{
										Murmur3Hash:    app1Hash,
										StaticVersions: []string{"1.0"},
									}.Build(),
									fpb.VersionExtractor_builder{
										Murmur3Hash:    app2Hash,
										StaticVersions: []string{"2.0"},
									}.Build(),
								},
							}.Build(),
						}.Build(),
					},
					Workflows: []*fpb.Workflow{
						fpb.Workflow_builder{
							Steps: []string{"version_page"},
						}.Build(),
					},
				}.Build())

				mux := http.NewServeMux()
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(rootBody))
				})
				mux.HandleFunc("/app1/version", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(app1Body))
				})
				mux.HandleFunc("/app2/version", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(app2Body))
				})
				srv := httptest.NewServer(mux)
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
							Require: []string{"fp/iswebservice", "fp/webidentity"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{inspectorName},
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory: proto.String(sigDir),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.Status() != report.ScanStatusSucceeded {
					t.Fatalf("Status = %v, want SUCCEEDED", res.Results.Status())
				}

				capturedMu.Lock()
				gotServices := append([]*netservice.NetworkService(nil), capturedServices...)
				capturedMu.Unlock()

				// Expect 3 services: /app1, /app2, and the unidentified root crawl (/).
				if len(gotServices) != 3 {
					t.Fatalf("detector received %d services after webidentity split, want 3", len(gotServices))
				}

				roots := make(map[string]bool)
				for _, s := range gotServices {
					roots[s.ApplicationRoot()] = true
				}
				if !roots["/app1"] || !roots["/app2"] {
					t.Errorf("ApplicationRoots = %v, want %q and %q present", roots, "/app1", "/app2")
				}
			},
		},
		{
			name: "when_single_port_hosts_multiple_web_apps_deduplicates_identical_findings_to_one",
			run: func(t *testing.T) {
				const splitFinderName = "dt/e2e/web_split_finder"
				splitFinderOnce.Do(func() {
					module.RegisterDetector(splitFinderName, fakemodule.InitFakeVulnDetector(
						splitFinderName,
						nil,
						func(ctx context.Context, service *netservice.NetworkService) error {
							service.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
								MainID: finding.ID{Publisher: "FAKE", Value: "SPLIT_WEB_VULN"},
								Title:  "Web Split Vulnerability",
							}), finding.VulnTypeVerified)
							return nil
						},
					))
				})

				rootBody := `<html><body><a href="/app1/version">1</a><a href="/app2/version">2</a></body></html>` + "\n"
				app1Body := `<html><body>App 1.0</body></html>` + "\n"
				app2Body := `<html><body>App 2.0</body></html>` + "\n"
				app1Hash := computeHTMLHash(t, app1Body)
				app2Hash := computeHTMLHash(t, app2Body)

				sigDir := runner.WriteCustomWebIdentitySignatures(t, fpb.WebFingerprint_builder{
					Info: fpb.FingerprintInfo_builder{
						Name:     "MultiAppDedup",
						Software: "multi-app",
					}.Build(),
					Steps: []*fpb.Step{
						fpb.Step_builder{
							Name:       "version_page",
							PathSuffix: proto.String("/version"),
							Response: fpb.HttpResponse_builder{
								StatusCodes: []int32{http.StatusOK},
								ExpectAll: fpb.HttpResponse_ExpectAll_builder{
									Conditions: []*fpb.HttpResponse_Expectation{
										fpb.HttpResponse_Expectation_builder{
											Hash: fpb.HttpResponse_Hash_builder{
												Murmur3Hashes: []string{app1Hash, app2Hash},
											}.Build(),
										}.Build(),
									},
								}.Build(),
								VersionExtractors: []*fpb.VersionExtractor{
									fpb.VersionExtractor_builder{
										Murmur3Hash:    app1Hash,
										StaticVersions: []string{"1.0"},
									}.Build(),
									fpb.VersionExtractor_builder{
										Murmur3Hash:    app2Hash,
										StaticVersions: []string{"2.0"},
									}.Build(),
								},
							}.Build(),
						}.Build(),
					},
					Workflows: []*fpb.Workflow{
						fpb.Workflow_builder{
							Steps: []string{"version_page"},
						}.Build(),
					},
				}.Build())

				mux := http.NewServeMux()
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(rootBody))
				})
				mux.HandleFunc("/app1/version", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(app1Body))
				})
				mux.HandleFunc("/app2/version", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(app2Body))
				})
				srv := httptest.NewServer(mux)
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
							Require: []string{"fp/iswebservice", "fp/webidentity"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{splitFinderName},
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory: proto.String(sigDir),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.Status() != report.ScanStatusSucceeded {
					t.Fatalf("Status = %v, want SUCCEEDED", res.Results.Status())
				}
				if got := len(res.Results.Detections()); got != 3 {
					t.Errorf("len(Detections()) = %d, want 3 raw detections across splits", got)
				}
				if got := len(res.Results.Findings()); got != 1 {
					t.Errorf("len(Findings()) = %d, want 1 deduplicated finding", got)
				}
				if got := len(res.Results.ToProto().GetScanFindings()); got != 1 {
					t.Errorf("len(ToProto().ScanFindings) = %d, want 1 deduplicated scan finding", got)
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
