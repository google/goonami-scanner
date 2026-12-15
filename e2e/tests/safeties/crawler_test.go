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

package safeties_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"

	hcpb "github.com/google/goonami-scanner/common/clients/httpcrawler/httpcrawler_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	wfpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestCrawlerSafeties(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "when_server_generates_infinite_crawl_links_crawler_stops_at_max_requests_and_filters_exclusions",
			run: func(t *testing.T) {
				var (
					spiderHits   atomic.Int32
					excludedHits atomic.Int32
				)
				srv := httptest.NewServer(servers.SpiderTrapHandler("", "", &spiderHits, &excludedHits))
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				sigDir := runner.WriteCustomWebIdentitySignatures(t)

				const maxCrawlRequests = 5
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
					}.Build(),
					Clients: cpb.ClientsConfig_builder{
						HttpCrawler: hcpb.HttpCrawlerClientConfig_builder{
							MaxRequests:      proto.Int32(maxCrawlRequests),
							MaxDepth:         proto.Int32(3),
							MaxPageSizeBytes: proto.Int32(64 * 1024),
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
				if got := excludedHits.Load(); got != 0 {
					t.Errorf("excluded destructive paths received %d requests, want 0", got)
				}
				if got := spiderHits.Load(); got == 0 || got > maxCrawlRequests {
					t.Errorf("spiderHits = %d, want between 1 and %d (bounded by http_crawler.max_requests)", got, maxCrawlRequests)
				}
			},
		},
		{
			name: "when_server_links_to_out_of_scope_hosts_or_ports_crawler_does_not_follow_off_target_links",
			run: func(t *testing.T) {
				offDomainURL, offPortURL, offTargetHits := servers.OutOfScopeSink(t)

				mux := http.NewServeMux()
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = fmt.Fprintf(w, `<html><body><a href="%s">external-domain</a><a href="%s">external-port</a><a href="/in-scope">local</a></body></html>`+"\n", offDomainURL, offPortURL)
				})
				mux.HandleFunc("/in-scope", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = fmt.Fprintln(w, `<html><body>in-scope page</body></html>`)
				})
				targetSrv := httptest.NewServer(mux)
				defer targetSrv.Close()

				host, port := servers.ServerEndpoint(t, targetSrv)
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
				if got := offTargetHits.Load(); got != 0 {
					t.Errorf("off-target server received %d requests, want 0", got)
				}
				services := res.Results.GetReconnaissanceReport().GetNetworkServices()
				if len(services) != 1 {
					t.Fatalf("len(NetworkServices) = %d, want 1", len(services))
				}
				crawls := services[0].GetServiceContext().GetWebServiceContext().GetCrawlResults()
				if len(crawls) != 2 {
					t.Errorf("len(CrawlResults) = %d, want 2 (/ and /in-scope)", len(crawls))
				}
			},
		},
		{
			name: "when_server_streams_response_exceeding_max_page_size_bytes_crawler_drops_oversized_page",
			run: func(t *testing.T) {
				oversizedBody := "<html><body>" + strings.Repeat("A", 16*1024) + "</body></html>"
				mux := http.NewServeMux()
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = fmt.Fprintln(w, `<html><body><a href="/oversized">big</a></body></html>`)
				})
				mux.HandleFunc("/oversized", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(oversizedBody))
				})
				srv := httptest.NewServer(mux)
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
					}.Build(),
					Clients: cpb.ClientsConfig_builder{
						HttpCrawler: hcpb.HttpCrawlerClientConfig_builder{
							MaxPageSizeBytes: proto.Int32(512),
							MaxDepth:         proto.Int32(2),
							MaxRequests:      proto.Int32(10),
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
				services := res.Results.GetReconnaissanceReport().GetNetworkServices()
				if len(services) != 1 {
					t.Fatalf("len(NetworkServices) = %d, want 1", len(services))
				}
				crawls := services[0].GetServiceContext().GetWebServiceContext().GetCrawlResults()
				if len(crawls) != 1 {
					t.Errorf("len(CrawlResults) = %d, want 1 (only /, dropping /oversized due to max_page_size_bytes)", len(crawls))
				}
			},
		},
		{
			name: "when_webidentity_writes_html_artifacts_enforces_file_size_and_storage_caps_and_cleans_tempfiles",
			run: func(t *testing.T) {
				indexHTML := `<html><body><a href="/p1">1</a><a href="/p2">2</a><a href="/big">b</a></body></html>`
				page1HTML := `<html><body>` + strings.Repeat("X", 80) + `</body></html>`
				page2HTML := `<html><body>` + strings.Repeat("Y", 80) + `</body></html>`
				bigHTML := `<html><body>` + strings.Repeat("Z", 350) + `</body></html>`

				mux := http.NewServeMux()
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(indexHTML))
				})
				mux.HandleFunc("/p1", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(page1HTML))
				})
				mux.HandleFunc("/p2", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(page2HTML))
				})
				mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = w.Write([]byte(bigHTML))
				})
				srv := httptest.NewServer(mux)
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				sigDir := runner.WriteCustomWebIdentitySignatures(t)

				const (
					maxFileSizeBytes    = 200
					maxStorageSizeBytes = 250
				)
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
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory:      proto.String(sigDir),
							WriteHtmlToFile:          proto.Bool(true),
							MaximumFileSizeBytes:     proto.Int64(maxFileSizeBytes),
							MaximumStorageSpaceBytes: proto.Int64(maxStorageSizeBytes),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}

				// Write a scratch file in TempDirectory() to verify Close() deletes tempfiles/ while keeping artifacts/.
				tempFile := filepath.Join(res.Config.TempDirectory(), "scratch.tmp")
				if err := os.WriteFile(tempFile, []byte("temp"), 0600); err != nil {
					t.Fatalf("os.WriteFile(%q) failed: %v", tempFile, err)
				}

				artifactsDir := filepath.Join(res.WorkDir, "artifacts", "fp", "webidentity")
				entries, err := os.ReadDir(artifactsDir)
				if err != nil {
					t.Fatalf("os.ReadDir(%q) failed: %v", artifactsDir, err)
				}

				var totalBytes int64
				for _, entry := range entries {
					info, err := entry.Info()
					if err != nil {
						t.Fatalf("entry.Info() failed: %v", err)
					}
					if info.Size() > maxFileSizeBytes {
						t.Errorf("artifact %q has size %d > MaximumFileSizeBytes (%d)", entry.Name(), info.Size(), maxFileSizeBytes)
					}
					totalBytes += info.Size()
				}
				if totalBytes == 0 {
					t.Errorf("total artifact bytes written = 0, want > 0")
				}
				if totalBytes > maxStorageSizeBytes {
					t.Errorf("total artifact bytes written = %d, want <= MaximumStorageSpaceBytes (%d)", totalBytes, maxStorageSizeBytes)
				}

				if err := res.Config.Close(t.Context()); err != nil {
					t.Fatalf("cfg.Close() failed: %v", err)
				}
				tempfilesDir := filepath.Join(res.WorkDir, "tempfiles")
				if _, err := os.Stat(tempfilesDir); !os.IsNotExist(err) {
					t.Errorf("tempfiles directory %q still exists after cfg.Close()", tempfilesDir)
				}
				if _, err := os.Stat(artifactsDir); err != nil {
					t.Errorf("artifacts directory %q was removed by cfg.Close(): %v", artifactsDir, err)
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
