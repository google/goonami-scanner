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
	"net"
	"net/http/httptest"
	"testing"

	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/report"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
)

func TestTargetFormatAssumptions(t *testing.T) {
	tests := []struct {
		name              string
		listenNetwork     string
		listenAddr        string
		target            string
		wantEndpointType  netendpoint.EndpointType
		wantAddressFamily netendpoint.AddressFamily
		wantHostname      string
	}{
		{
			name:              "when_target_is_ipv4_address_scans_and_builds_ip_port_endpoint",
			listenNetwork:     "tcp4",
			listenAddr:        "127.0.0.1:0",
			target:            "127.0.0.1",
			wantEndpointType:  netendpoint.EndpointTypeIPPort,
			wantAddressFamily: netendpoint.AddressFamilyIPv4,
		},
		{
			name:             "when_target_is_hostname_scans_and_builds_hostname_port_endpoint",
			listenNetwork:    "tcp",
			listenAddr:       "localhost:0",
			target:           "localhost",
			wantEndpointType: netendpoint.EndpointTypeHostnamePort,
			wantHostname:     "localhost",
		},
		{
			name:              "when_target_is_ipv6_loopback_scans_and_builds_ipv6_endpoint",
			listenNetwork:     "tcp6",
			listenAddr:        "[::1]:0",
			target:            "::1",
			wantEndpointType:  netendpoint.EndpointTypeIPPort,
			wantAddressFamily: netendpoint.AddressFamilyIPv6,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen(tc.listenNetwork, tc.listenAddr)
			if err != nil {
				if tc.listenNetwork == "tcp6" {
					t.Skipf("IPv6 loopback not available in test environment: %v", err)
				}
				t.Fatalf("net.Listen(%q, %q) failed: %v", tc.listenNetwork, tc.listenAddr, err)
			}
			srv := httptest.NewUnstartedServer(servers.ApachePinotHandler())
			_ = srv.Listener.Close()
			srv.Listener = ln
			srv.Start()
			defer srv.Close()

			_, port := servers.ServerEndpoint(t, srv)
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
						Require: []string{"dt/tpl/ApachePinot_ExposedUI"},
					}.Build(),
				}.Build(),
			}.Build()

			res := runner.Run(t, cfgProto, tc.target)
			if res.Results.Status() != report.ScanStatusSucceeded {
				t.Fatalf("Status = %v, want SUCCEEDED (msg: %s)", res.Results.Status(), res.Results.StatusMessage())
			}
			if !res.Results.TargetAlive() {
				t.Fatalf("TargetAlive = false, want true")
			}

			services := res.Results.Services()
			if len(services) != 1 {
				t.Fatalf("len(Services) = %d, want 1", len(services))
			}

			ep := services[0].Endpoint()
			if ep.Type() != tc.wantEndpointType {
				t.Errorf("Endpoint.Type = %v, want %v", ep.Type(), tc.wantEndpointType)
			}
			if tc.wantAddressFamily != netendpoint.AddressFamilyUnspecified {
				if got := ep.AddressFamily(); got != tc.wantAddressFamily {
					t.Errorf("Endpoint.AddressFamily = %v, want %v", got, tc.wantAddressFamily)
				}
			}
			if tc.wantHostname != "" {
				if got := ep.Hostname(); got != tc.wantHostname {
					t.Errorf("Endpoint.Hostname = %q, want %q", got, tc.wantHostname)
				}
			}
			if len(res.Results.Findings()) != 1 {
				t.Errorf("len(Findings) = %d, want 1", len(res.Results.Findings()))
			}
		})
	}
}
