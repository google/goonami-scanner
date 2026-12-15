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
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/e2e/limits"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"

	bfpb "github.com/google/goonami-scanner/common/bruteforce/bruteforce_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestBruteForceSafeties(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{
			name: "when_weak_credentials_detector_hits_attempt_cap_aborts_and_records_budget_metric",
			run: func(t *testing.T) {
				var loginAttempts atomic.Int32
				srv := httptest.NewServer(servers.GrafanaWeakCredsHandler(false, &loginAttempts))
				defer srv.Close()

				host, port := servers.ServerEndpoint(t, srv)
				const maxAttempts = 3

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
							Require: []string{"dt/wktpl/GrafanaTemplatedWeakCredentials"},
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Bruteforce: bfpb.BruteForceConfig_builder{
							MaxAttemptsPerService: proto.Int32(maxAttempts),
						}.Build(),
					}.Build(),
				}.Build()

				res := runner.Run(t, cfgProto, host)
				if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED", res.Results.GetScanStatus())
				}
				if got := loginAttempts.Load(); got != maxAttempts {
					t.Errorf("loginAttempts = %d, want %d (capped by max_attempts_per_service)", got, maxAttempts)
				}
				if got := runner.MetricSum(res.Collector, metrics.BudgetExhausted, map[metrics.LabelKey]string{
					metrics.LabelLimitName: string(metrics.LimitMaxAttemptsPerService),
				}); got != 1 {
					t.Errorf("budget/exhausted{limit_name=max_attempts_per_service} = %d, want 1", got)
				}
			},
		},
		{
			name: "when_bruteforce_timeout_seconds_expires_aborts_bruteforce_across_multiple_services",
			run: func(t *testing.T) {
				var loginAttempts atomic.Int32
				const serviceCount = 4
				const maxAttemptsPerService = 20

				fleet := servers.NewFleet(t)
				ports := fleet.AddHTTPCount(serviceCount, servers.SlowLoginGrafanaHandler(250*time.Millisecond, false, &loginAttempts))

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: ports,
						Performance: cpb.GlobalConfig_Performance_builder{
							MaxConcurrency:           proto.Int32(2),
							TimeoutPerRequestSeconds: proto.Int32(5),
						}.Build(),
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/httpscan"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
						Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"dt/wktpl/GrafanaTemplatedWeakCredentials"},
						}.Build(),
					}.Build(),
					Plugins: cpb.PluginsConfig_builder{
						Bruteforce: bfpb.BruteForceConfig_builder{
							MaxAttemptsPerService: proto.Int32(maxAttemptsPerService),
							MaxConcurrency:        proto.Int32(1),
							MaxRequestsPerSecond:  proto.Int32(100),
							TimeoutSeconds:        proto.Int32(1),
						}.Build(),
					}.Build(),
				}.Build()

				start := time.Now()
				res := runner.Run(t, cfgProto, "127.0.0.1")
				elapsed := time.Since(start)

				if status := res.Results.GetScanStatus(); status != srpb.ScanStatus_SUCCEEDED && status != srpb.ScanStatus_PARTIALLY_SUCCEEDED {
					t.Fatalf("ScanStatus = %v, want SUCCEEDED or PARTIALLY_SUCCEEDED", status)
				}
				// Unbudgeted runtime would be ~4 * 20 * 250ms / 2 = 10s (80 attempts).
				// With TimeoutSeconds=1, active brute-forcing must abort after ~1s.
				if elapsed > 6*time.Second {
					t.Errorf("scan took %v, want <= 6s when bruteforce.timeout_seconds=1", elapsed)
				}
				if got := loginAttempts.Load(); got == 0 || got >= serviceCount*maxAttemptsPerService/2 {
					t.Errorf("loginAttempts = %d, want between 1 and %d (aborted by bruteforce.timeout_seconds)", got, serviceCount*maxAttemptsPerService/2-1)
				}
				tel := limits.CollectScanTelemetry(res.Collector)
				if tel.TotalDroppedSeries != 0 {
					t.Errorf("CollectScanTelemetry() dropped series = %d, want 0", tel.TotalDroppedSeries)
				}
				if tel.Phases.Scan <= 0 {
					t.Errorf("CollectScanTelemetry() Phases.Scan = %v, want > 0", tel.Phases.Scan)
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
