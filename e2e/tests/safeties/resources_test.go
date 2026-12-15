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
	"strings"
	"testing"
	"time"

	"github.com/google/goonami-scanner/e2e/limits"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"

	hcpb "github.com/google/goonami-scanner/common/clients/httpcrawler/httpcrawler_client_config_go_proto"
	mcpb "github.com/google/goonami-scanner/common/clients/mysqlclient/mysql_client_config_go_proto"
	pcpb "github.com/google/goonami-scanner/common/clients/postgresclient/postgres_client_config_go_proto"
	scpb "github.com/google/goonami-scanner/common/clients/sshclient/ssh_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestRAMAndCPUUnderNoisyLargePayloads(t *testing.T) {
	t.Run("when_scanning_large_and_noisy_responses_ram_and_cpu_stay_within_bounds", func(t *testing.T) {
		// Pre-allocate static response buffers so mock server allocations stay near zero
		// and measured heap/CPU reflects the scanner itself.
		var indexBuilder strings.Builder
		indexBuilder.WriteString("<html><body>")
		for i := range 40 {
			fmt.Fprintf(&indexBuilder, `<a href="/page/%d">p%d</a>`, i, i)
		}
		for i := range 10 {
			fmt.Fprintf(&indexBuilder, `<a href="/huge/%d">h%d</a>`, i, i)
		}
		indexBuilder.WriteString("</body></html>")
		indexBytes := []byte(indexBuilder.String())
		mediumBytes := []byte("<html><body>" + strings.Repeat("M", 16*1024) + "</body></html>")
		hugeBytes := []byte("<html><body>" + strings.Repeat("H", 2*1024*1024) + "</body></html>")

		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(indexBytes)
		})
		mux.HandleFunc("/page/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(mediumBytes)
		})
		mux.HandleFunc("/huge/", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(hugeBytes)
		})

		srv := httptest.NewServer(mux)
		defer srv.Close()
		host, port := servers.ServerEndpoint(t, srv)

		cfgProto := cpb.Config_builder{
			Globalcfg: cpb.GlobalConfig_builder{
				PortsToScan: []uint32{port},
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
					Require: []string{"dt/tpl/ApachePinot_ExposedUI"},
				}.Build(),
			}.Build(),
			Clients: cpb.ClientsConfig_builder{
				HttpCrawler: hcpb.HttpCrawlerClientConfig_builder{
					MaxConcurrency:   proto.Int32(4),
					MaxPageSizeBytes: proto.Int32(64 * 1024),
					MaxDepth:         proto.Int32(2),
					MaxRequests:      proto.Int32(60),
				}.Build(),
			}.Build(),
		}.Build()

		var (
			scanStatus   srpb.ScanStatus
			crawlCount   int
			findingCount int
		)
		usage := limits.MeasureResources(func() {
			res := runner.Run(t, cfgProto, host)
			scanStatus = res.Results.GetScanStatus()
			findingCount = len(res.Results.GetScanFindings())
			if svcs := res.Results.GetReconnaissanceReport().GetNetworkServices(); len(svcs) > 0 {
				crawlCount = len(svcs[0].GetServiceContext().GetWebServiceContext().GetCrawlResults())
			}
			srv.Close()
			res.Close()
		})
		t.Logf("noisy large payload resource usage: %s", usage)

		if scanStatus != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("runner.Run() status = %v, want SUCCEEDED", scanStatus)
		}
		if findingCount != 0 {
			t.Errorf("runner.Run() findings = %d, want 0", findingCount)
		}
		if crawlCount == 0 {
			t.Errorf("runner.Run() crawl_results = 0, want > 0")
		}

		limits.CheckBudget(t, "noisy_large_payloads", usage, nil, limits.NoisyLargePayloads)
	})
}

func TestCPUIdleAndGoroutineCleanupOnSlowAndTarpitTargets(t *testing.T) {
	t.Run("when_scanning_slow_and_tarpit_endpoints_cpu_stays_idle_and_goroutines_do_not_leak", func(t *testing.T) {
		fleet := servers.NewFleet(t)

		slowBody := []byte(`<html><body>Slow Page</body></html>`)
		slowPage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(slowBody)
		})
		fleet.AddSlowHTTPCount(3, 150*time.Millisecond, slowPage)
		fleet.AddTCPTarpit()
		fleet.AddTCPTarpit()

		cfgProto := cpb.Config_builder{
			Globalcfg: cpb.GlobalConfig_builder{
				PortsToScan: fleet.Ports(),
				Performance: cpb.GlobalConfig_Performance_builder{
					MaxConcurrency:           proto.Int32(5),
					TimeoutPerRequestSeconds: proto.Int32(1),
				}.Build(),
			}.Build(),
			Workflowcfg: cpb.WorkflowConfiguration_builder{
				Portscan: proto.String("ps/noop"),
				Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
					Require: []string{"fp/sslsupport", "fp/iswebservice"},
				}.Build(),
				Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
					Require: []string{
						"dt/tpl/ApachePinot_ExposedUI",
						"dt/wk/ssh",
						"dt/wk/mysql",
						"dt/wk/postgres",
						"dt/cve202241137",
						"dt/daskunauthrce",
					},
				}.Build(),
			}.Build(),
			Clients: cpb.ClientsConfig_builder{
				Ssh:      scpb.SSHClientConfig_builder{TimeoutSeconds: proto.Int32(1)}.Build(),
				Mysql:    mcpb.MySQLClientConfig_builder{TimeoutSeconds: proto.Int32(1)}.Build(),
				Postgres: pcpb.PostgresClientConfig_builder{TimeoutSeconds: proto.Int32(1)}.Build(),
			}.Build(),
		}.Build()

		var scanStatus srpb.ScanStatus
		usage := limits.MeasureResources(func() {
			res := runner.Run(t, cfgProto, "127.0.0.1")
			scanStatus = res.Results.GetScanStatus()
			fleet.Close()
			res.Close()
		})
		t.Logf("slow/tarpit resource usage: %s", usage)

		if scanStatus != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("runner.Run() status = %v, want SUCCEEDED", scanStatus)
		}

		limits.CheckBudget(t, "slow_and_tarpit_targets", usage, nil, limits.SlowAndTarpitTargets)
	})
}

func TestRepeatedScansDoNotLeakMemoryOrGoroutines(t *testing.T) {
	t.Run("when_running_repeated_scans_retained_memory_and_goroutines_stay_bounded", func(t *testing.T) {
		runOnce := func() {
			srvPinot := httptest.NewServer(servers.ApachePinotHandler())
			srvGrafana := httptest.NewServer(servers.GrafanaWeakCredsHandler(true, nil))
			host, portPinot := servers.ServerEndpoint(t, srvPinot)
			_, portGrafana := servers.ServerEndpoint(t, srvGrafana)

			cfgProto := cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					PortsToScan: []uint32{portPinot, portGrafana},
					Performance: cpb.GlobalConfig_Performance_builder{
						MaxConcurrency:           proto.Int32(2),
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
			}.Build()

			res := runner.Run(t, cfgProto, host)
			status := res.Results.GetScanStatus()
			findings := len(res.Results.GetScanFindings())
			srvPinot.Close()
			srvGrafana.Close()
			res.Close()

			if status != srpb.ScanStatus_SUCCEEDED {
				t.Fatalf("runner.Run() status = %v, want SUCCEEDED", status)
			}
			if findings != 2 {
				t.Fatalf("runner.Run() findings = %d, want 2", findings)
			}
		}

		// Warm up once so one-time initialization (compiled embedded fingerprints/regexes) settles.
		runOnce()

		const iterations = 5
		usage := limits.MeasureResources(func() {
			for range iterations {
				runOnce()
			}
		})
		t.Logf("repeated scans (%d iterations) resource usage: %s", iterations, usage)

		limits.CheckBudget(t, "repeated_scans_leak_check", usage, nil, limits.RepeatedScansLeakCheck)
	})
}
