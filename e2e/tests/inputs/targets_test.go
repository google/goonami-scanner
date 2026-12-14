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

	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestTargetFormatAssumptions(t *testing.T) {
	tests := []struct {
		name              string
		listenNetwork     string
		listenAddr        string
		target            string
		wantEndpointType  npb.NetworkEndpoint_Type
		wantAddressFamily npb.AddressFamily
		wantHostname      string
	}{
		{
			name:              "when_target_is_ipv4_address_scans_and_builds_ip_port_endpoint",
			listenNetwork:     "tcp4",
			listenAddr:        "127.0.0.1:0",
			target:            "127.0.0.1",
			wantEndpointType:  npb.NetworkEndpoint_IP_PORT,
			wantAddressFamily: npb.AddressFamily_IPV4,
		},
		{
			name:             "when_target_is_hostname_scans_and_builds_hostname_port_endpoint",
			listenNetwork:    "tcp",
			listenAddr:       "localhost:0",
			target:           "localhost",
			wantEndpointType: npb.NetworkEndpoint_HOSTNAME_PORT,
			wantHostname:     "localhost",
		},
		{
			name:              "when_target_is_ipv6_loopback_scans_and_builds_ipv6_endpoint",
			listenNetwork:     "tcp6",
			listenAddr:        "[::1]:0",
			target:            "::1",
			wantEndpointType:  npb.NetworkEndpoint_IP_PORT,
			wantAddressFamily: npb.AddressFamily_IPV6,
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
			if res.Results.GetScanStatus() != srpb.ScanStatus_SUCCEEDED {
				t.Fatalf("ScanStatus = %v, want SUCCEEDED (msg: %s)", res.Results.GetScanStatus(), res.Results.GetStatusMessage())
			}
			if !res.Results.GetTargetAlive() {
				t.Fatalf("TargetAlive = false, want true")
			}

			services := res.Results.GetReconnaissanceReport().GetNetworkServices()
			if len(services) != 1 {
				t.Fatalf("len(NetworkServices) = %d, want 1", len(services))
			}

			ep := services[0].GetNetworkEndpoint()
			if ep.GetType() != tc.wantEndpointType {
				t.Errorf("NetworkEndpoint.Type = %v, want %v", ep.GetType(), tc.wantEndpointType)
			}
			if tc.wantAddressFamily != npb.AddressFamily_ADDRESS_FAMILY_UNSPECIFIED {
				if got := ep.GetIpAddress().GetAddressFamily(); got != tc.wantAddressFamily {
					t.Errorf("IpAddress.AddressFamily = %v, want %v", got, tc.wantAddressFamily)
				}
			}
			if tc.wantHostname != "" {
				if got := ep.GetHostname().GetName(); got != tc.wantHostname {
					t.Errorf("Hostname.Name = %q, want %q", got, tc.wantHostname)
				}
			}
			if len(res.Results.GetScanFindings()) != 1 {
				t.Errorf("len(ScanFindings) = %d, want 1", len(res.Results.GetScanFindings()))
			}
		})
	}
}
