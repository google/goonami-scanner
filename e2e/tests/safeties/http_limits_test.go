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
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/e2e/limits"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"

	hcpb "github.com/google/goonami-scanner/common/clients/httpcrawler/httpcrawler_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	wfpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestHTTPLimitSafeties(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "when_server_causes_infinite_redirect_loop_client_aborts_at_max_redirects_and_records_budget_metric",
			run: func(t *testing.T) {
				srv := httptest.NewServer(servers.RedirectLoopHandler(nil))
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
						Performance: cpb.GlobalConfig_Performance_builder{
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
						Http: cpb.GlobalConfig_Http_builder{
							MaxRedirects: proto.Int32(3),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}
				if got := runner.MetricSum(res.Collector, metrics.BudgetExhausted, map[metrics.LabelKey]string{
					metrics.LabelLimitName: string(metrics.LimitMaxHTTPRedirects),
				}); got == 0 {
					t.Errorf("budget/exhausted{limit_name=max_http_redirects} = 0, want > 0")
				}
			},
		},
		{
			name: "when_server_returns_429_with_retry_after_exceeding_cap_aborts_immediately_without_sleeping",
			run: func(t *testing.T) {
				var tableAttempts atomic.Int32
				mux := http.NewServeMux()
				mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "text/html")
					_, _ = fmt.Fprintln(w, `<html><head><meta name="description" content="Pinot Controller UI"></head></html>`)
				})
				mux.HandleFunc("/tables", func(w http.ResponseWriter, r *http.Request) {
					tableAttempts.Add(1)
					w.Header().Set("Retry-After", "3600")
					w.WriteHeader(http.StatusTooManyRequests)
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
						Http: cpb.GlobalConfig_Http_builder{
							MaxAttemptsWhenRatelimit: proto.Int32(3),
							MaxRetryAfterSeconds:     proto.Int32(1),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
					}.Build(),
				}.Build()

				var (
					detectErrMu sync.Mutex
					detectErr   error
				)
				detector := newRogueFuncDetector("dt/test_retry_after", func(ctx context.Context, svc *nspb.NetworkService) (*dpb.DetectionReportList, error) {
					if !netservice.IsWebService(svc) {
						return nil, nil
					}
					webroot, err := netservice.BuildWebRoot(svc)
					if err != nil {
						return nil, err
					}
					opts := goohttp.DefaultClientOptions()
					opts.RetryOnRateLimit = true
					client, err := goohttp.NewClient(config.FromProto(cfgProto), opts)
					if err != nil {
						return nil, err
					}
					req, err := http.NewRequestWithContext(ctx, http.MethodGet, webroot+"/tables", nil)
					if err != nil {
						return nil, err
					}
					resp, err := client.Do(req)
					if resp != nil {
						_ = resp.Body.Close()
					}
					detectErrMu.Lock()
					detectErr = err
					detectErrMu.Unlock()
					return nil, nil
				})

				start := time.Now()
				res := runner.RunWatched(t, cfgProto, host, limits.WatchdogConfig{
					MaxScanDuration: 10 * time.Second,
					ExtraDetectors:  []module.VulnDetector{detector},
				})
				elapsed := time.Since(start)

				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}
				if elapsed > 5*time.Second {
					t.Errorf("scan took %v, expected fast abort under 5s when Retry-After exceeds max_http_retry_after_seconds", elapsed)
				}
				if got := tableAttempts.Load(); got != 1 {
					t.Errorf("/tables attempts = %d, want 1 (aborted before retry sleep)", got)
				}
				detectErrMu.Lock()
				gotErr := detectErr
				detectErrMu.Unlock()
				if !errors.Is(gotErr, goohttp.ErrRateLimited) {
					t.Errorf("client.Do(/tables) error = %v, want errors.Is(_, ErrRateLimited)", gotErr)
				}
				if len(res.Results.GetScanFindings()) != 0 {
					t.Errorf("len(ScanFindings) = %d, want 0", len(res.Results.GetScanFindings()))
				}
			},
		},
		{
			name: "when_max_http_requests_per_second_is_configured_throttles_requests_per_service",
			run: func(t *testing.T) {
				const (
					serviceCount = 3
					linksPerPage = 60
					maxQPS       = 25
				)
				var indexBuilder strings.Builder
				indexBuilder.WriteString("<html><body>")
				for i := range linksPerPage {
					fmt.Fprintf(&indexBuilder, `<a href="/p/%d">p%d</a>`, i, i)
				}
				indexBuilder.WriteString("</body></html>")
				indexBytes := []byte(indexBuilder.String())
				pageBytes := []byte("<html><body>ok</body></html>")

				type serviceStats struct {
					port     uint32
					mu       sync.Mutex
					hits     int64
					firstHit time.Time
					lastHit  time.Time
				}
				stats := make([]*serviceStats, serviceCount)
				ports := make([]uint32, serviceCount)
				fleet := servers.NewFleet(t)
				for i := range serviceCount {
					st := &serviceStats{}
					mux := http.NewServeMux()
					mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
						if r.URL.Path != "/" {
							http.NotFound(w, r)
							return
						}
						w.Header().Set("Content-Type", "text/html")
						_, _ = w.Write(indexBytes)
					})
					mux.HandleFunc("/p/", func(w http.ResponseWriter, r *http.Request) {
						now := time.Now()
						st.mu.Lock()
						st.hits++
						if st.firstHit.IsZero() || now.Before(st.firstHit) {
							st.firstHit = now
						}
						if now.After(st.lastHit) {
							st.lastHit = now
						}
						st.mu.Unlock()
						w.Header().Set("Content-Type", "text/html")
						_, _ = w.Write(pageBytes)
					})
					st.port = fleet.AddHTTP(mux)
					stats[i] = st
					ports[i] = st.port
				}

				sigDir := runner.WriteCustomWebIdentitySignatures(t)
				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: ports,
						Performance: cpb.GlobalConfig_Performance_builder{
							MaxConcurrency:           proto.Int32(serviceCount),
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
						Http: cpb.GlobalConfig_Http_builder{
							MaxRequestsPerSecond: proto.Int32(maxQPS),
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
							MaxConcurrency: proto.Int32(3),
							MaxDepth:       proto.Int32(1),
							MaxRequests:    proto.Int32(linksPerPage + 5),
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Webidentity: wfpb.WebIdentityFpConfig_builder{
							SignaturesDirectory: proto.String(sigDir),
						}.Build(),
					}.Build(),
				}.Build()

				start := time.Now()
				res := runner.Run(t, cfgProto, "127.0.0.1")
				elapsed := time.Since(start)

				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}

				// Each service's crawler client uses a token bucket of rate=maxQPS and burst=maxQPS;
				// sustained per-service throughput after deducting the burst cannot exceed maxQPS
				// (+25% scheduling tolerance).
				maxAllowedQPS := float64(maxQPS) * 1.25
				var totalCrawlHits int64
				for _, st := range stats {
					st.mu.Lock()
					hits := st.hits
					window := st.lastHit.Sub(st.firstHit)
					st.mu.Unlock()

					totalCrawlHits += hits
					t.Logf("QPS safety test port %d: %d /p/ requests in %v (per-service limit=%d qps)",
						st.port, hits, window.Round(time.Millisecond), maxQPS)
					if hits < maxQPS*2 {
						t.Fatalf("port %d /p/ requests = %d, want >= %d to exercise sustained per-service QPS throttling",
							st.port, hits, maxQPS*2)
					}
					if window <= 0 {
						t.Fatalf("port %d request window = %v, want > 0", st.port, window)
					}
					sustainedQPS := float64(hits-maxQPS) / window.Seconds()
					if sustainedQPS > maxAllowedQPS {
						t.Errorf("port %d sustained HTTP QPS = %.1f req/s (%d requests in %v), want <= %.1f req/s (max_http_requests_per_second=%d)",
							st.port, sustainedQPS, hits, window, maxAllowedQPS, maxQPS)
					}
				}
				t.Logf("QPS safety test total: %d /p/ requests across %d services in %v",
					totalCrawlHits, serviceCount, elapsed.Round(time.Millisecond))
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.run(t)
		})
	}
}
