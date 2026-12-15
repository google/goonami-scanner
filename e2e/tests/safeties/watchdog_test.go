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
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/e2e/limits"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

type rogueFuncDetector struct {
	*module.BaseModule
	detect func(context.Context, *nspb.NetworkService) (*dpb.DetectionReportList, error)
}

func newRogueFuncDetector(name string, detect func(context.Context, *nspb.NetworkService) (*dpb.DetectionReportList, error)) *rogueFuncDetector {
	return &rogueFuncDetector{
		BaseModule: module.NewBaseModule(name),
		detect:     detect,
	}
}

func (d *rogueFuncDetector) Advisories() []*vulnpb.Vulnerability { return nil }

func (d *rogueFuncDetector) Detect(ctx context.Context, svc *nspb.NetworkService) (*dpb.DetectionReportList, error) {
	return d.detect(ctx, svc)
}

func TestWatchdogCatchesRogueModules(t *testing.T) {
	tests := []struct {
		name       string
		moduleName string
		wantKind   limits.WatchdogViolationKind
		run        func(t *testing.T, moduleName string) (uint32, *limits.WatchdogError, time.Duration)
	}{
		{
			name:       "when_http_detector_ignores_timeouts_on_body_tarpit_watchdog_aborts_and_names_module",
			moduleName: "dt/test_rogue_http",
			wantKind:   limits.WatchdogViolationHungModule,
			run: func(t *testing.T, moduleName string) (uint32, *limits.WatchdogError, time.Duration) {
				fleet := servers.NewFleet(t)
				port := fleet.AddHTTPBodyTarpit()

				rogue := newRogueFuncDetector(moduleName, func(_ context.Context, svc *nspb.NetworkService) (*dpb.DetectionReportList, error) {
					if !netservice.IsWebService(svc) {
						return nil, nil
					}
					webroot, err := netservice.BuildWebRoot(svc)
					if err != nil {
						return nil, err
					}
					// Intentionally ignores ctx and configures no client timeout.
					client := &http.Client{}
					resp, err := client.Get(webroot)
					if err != nil {
						return nil, err
					}
					defer resp.Body.Close()
					_, _ = io.ReadAll(resp.Body)
					return nil, nil
				})

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/noop"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
					}.Build(),
				}.Build()

				start := time.Now()
				_, wdErr := runner.TryRunWatched(t, cfgProto, "127.0.0.1", limits.WatchdogConfig{
					MaxScanDuration:           5 * time.Second,
					MaxSingleDetectorDuration: 500 * time.Millisecond,
					PollInterval:              25 * time.Millisecond,
					OnAbort:                   fleet.Close,
					ExtraDetectors:            []module.VulnDetector{rogue},
				})
				return port, wdErr, time.Since(start)
			},
		},
		{
			name:       "when_tcp_detector_ignores_deadlines_on_silent_tarpit_watchdog_aborts_and_names_module",
			moduleName: "dt/test_rogue_tcp",
			wantKind:   limits.WatchdogViolationHungModule,
			run: func(t *testing.T, moduleName string) (uint32, *limits.WatchdogError, time.Duration) {
				fleet := servers.NewFleet(t)
				port := fleet.AddTCPTarpit()

				rogue := newRogueFuncDetector(moduleName, func(_ context.Context, svc *nspb.NetworkService) (*dpb.DetectionReportList, error) {
					addr, err := netendpoint.ToURIAuthority(svc.GetNetworkEndpoint())
					if err != nil {
						return nil, err
					}
					// Intentionally ignores ctx and sets no read deadline.
					conn, err := net.Dial("tcp", addr)
					if err != nil {
						return nil, err
					}
					defer conn.Close()
					_, _ = io.ReadAll(conn)
					return nil, nil
				})

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/noop"),
					}.Build(),
				}.Build()

				start := time.Now()
				_, wdErr := runner.TryRunWatched(t, cfgProto, "127.0.0.1", limits.WatchdogConfig{
					MaxScanDuration:           5 * time.Second,
					MaxSingleDetectorDuration: 500 * time.Millisecond,
					PollInterval:              25 * time.Millisecond,
					OnAbort:                   fleet.Close,
					ExtraDetectors:            []module.VulnDetector{rogue},
				})
				return port, wdErr, time.Since(start)
			},
		},
		{
			name:       "when_http_detector_reads_infinite_stream_unboundedly_watchdog_trips_heap_breaker_and_names_module",
			moduleName: "dt/test_rogue_http_stream",
			wantKind:   limits.WatchdogViolationHeapSpike,
			run: func(t *testing.T, moduleName string) (uint32, *limits.WatchdogError, time.Duration) {
				fleet := servers.NewFleet(t)
				port := fleet.AddHTTPInfiniteStream()

				rogue := newRogueFuncDetector(moduleName, func(_ context.Context, svc *nspb.NetworkService) (*dpb.DetectionReportList, error) {
					if !netservice.IsWebService(svc) {
						return nil, nil
					}
					webroot, err := netservice.BuildWebRoot(svc)
					if err != nil {
						return nil, err
					}
					client := &http.Client{}
					resp, err := client.Get(webroot)
					if err != nil {
						return nil, err
					}
					defer resp.Body.Close()
					_, _ = io.ReadAll(resp.Body)
					return nil, nil
				})

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/noop"),
						Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
							Require: []string{"fp/iswebservice"},
						}.Build(),
					}.Build(),
				}.Build()

				start := time.Now()
				_, wdErr := runner.TryRunWatched(t, cfgProto, "127.0.0.1", limits.WatchdogConfig{
					MaxScanDuration:           10 * time.Second,
					MaxSingleDetectorDuration: 5 * time.Second,
					MaxLiveHeapDeltaBytes:     32 * limits.MiB,
					PollInterval:              25 * time.Millisecond,
					OnAbort:                   fleet.Close,
					ExtraDetectors:            []module.VulnDetector{rogue},
				})
				return port, wdErr, time.Since(start)
			},
		},
		{
			name:       "when_tcp_detector_reads_infinite_stream_unboundedly_watchdog_trips_heap_breaker_and_names_module",
			moduleName: "dt/test_rogue_tcp_stream",
			wantKind:   limits.WatchdogViolationHeapSpike,
			run: func(t *testing.T, moduleName string) (uint32, *limits.WatchdogError, time.Duration) {
				fleet := servers.NewFleet(t)
				port := fleet.AddTCPInfiniteStream()

				rogue := newRogueFuncDetector(moduleName, func(_ context.Context, svc *nspb.NetworkService) (*dpb.DetectionReportList, error) {
					addr, err := netendpoint.ToURIAuthority(svc.GetNetworkEndpoint())
					if err != nil {
						return nil, err
					}
					conn, err := net.Dial("tcp", addr)
					if err != nil {
						return nil, err
					}
					defer conn.Close()
					_, _ = io.ReadAll(conn)
					return nil, nil
				})

				cfgProto := cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						PortsToScan: []uint32{port},
					}.Build(),
					Workflowcfg: cpb.WorkflowConfiguration_builder{
						Portscan: proto.String("ps/noop"),
					}.Build(),
				}.Build()

				start := time.Now()
				_, wdErr := runner.TryRunWatched(t, cfgProto, "127.0.0.1", limits.WatchdogConfig{
					MaxScanDuration:           10 * time.Second,
					MaxSingleDetectorDuration: 5 * time.Second,
					MaxLiveHeapDeltaBytes:     32 * limits.MiB,
					PollInterval:              25 * time.Millisecond,
					OnAbort:                   fleet.Close,
					ExtraDetectors:            []module.VulnDetector{rogue},
				})
				return port, wdErr, time.Since(start)
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port, wdErr, elapsed := tc.run(t, tc.moduleName)
			if wdErr == nil {
				t.Fatalf("runner.TryRunWatched() returned nil error, want %s violation naming %q", tc.wantKind, tc.moduleName)
			}
			t.Logf("watchdog caught rogue module in %v: %v", elapsed.Round(time.Millisecond), wdErr)
			if wdErr.Kind != tc.wantKind {
				t.Errorf("WatchdogError.Kind = %q, want %q (err: %v)", wdErr.Kind, tc.wantKind, wdErr)
			}
			if !wdErr.MentionsModule(tc.moduleName) {
				t.Errorf("WatchdogError did not identify offending module %q: %v", tc.moduleName, wdErr)
			}
			if !strings.Contains(wdErr.Error(), tc.moduleName) {
				t.Errorf("WatchdogError.Error() = %q, want substring %q", wdErr.Error(), tc.moduleName)
			}
			wantPortStr := fmt.Sprintf(":%d", port)
			if !strings.Contains(wdErr.Error(), wantPortStr) {
				t.Errorf("WatchdogError.Error() = %q, want target port %q", wdErr.Error(), wantPortStr)
			}
			if elapsed > 5*time.Second {
				t.Errorf("watchdog took %v to abort rogue module, want <= 5s", elapsed)
			}
		})
	}
}
