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

package nmap

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/common/clients/nmap"
	"github.com/google/goonami-scanner/common/testfakes/fakenmap"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report"
	"google.golang.org/protobuf/testing/protocmp"
)

func TestNew(t *testing.T) {
	config := &config.Config{}
	got, err := New(t.Context(), config)
	if err != nil {
		t.Fatalf("New(%v) failed: %v", config, err)
	}

	if got == nil {
		t.Errorf("New(%v) returned nil", config)
	}
}

func newExpectedPortScan(ep *netendpoint.Endpoint, services ...*netservice.NetworkService) *report.PortScan {
	ps := report.NewPortScan(ep)
	ps.AddService(services...)
	return ps
}

func TestScan(t *testing.T) {
	genericNmapErr := errors.New("nmap error")
	testCases := []struct {
		name     string
		client   nmap.Client
		testFile string
		want     *report.PortScan
		wantErr  error
	}{
		{
			name:     "when_endpoint_is_hostname_returns_hostname_endpoint",
			testFile: "endpoint_is_hostname.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:     netendpoint.EndpointTypeHostname,
					Hostname: "localhost",
				}),
			),
		},
		{
			name:     "when_endpoint_is_ip_hostname_returns_ip_hostname_endpoint",
			testFile: "endpoint_is_ip_hostname.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIPHostname,
					Hostname:      "localhost",
					IPAddress:     "127.0.0.1",
					AddressFamily: netendpoint.AddressFamilyIPv4,
				}),
			),
		},
		{
			name:     "when_endpoint_is_ipv4_returns_ipv4_endpoint",
			testFile: "endpoint_is_ipv4.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIP,
					IPAddress:     "127.0.0.1",
					AddressFamily: netendpoint.AddressFamilyIPv4,
				}),
			),
		},
		{
			name:     "when_endpoint_is_ipv6_returns_ipv6_endpoint",
			testFile: "endpoint_is_ipv6.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIP,
					IPAddress:     "::1",
					AddressFamily: netendpoint.AddressFamilyIPv6,
				}),
			),
		},
		{
			name:     "when_localhost_http_with_cpe_returns_parsed_service",
			testFile: "localhostHttpWithCpe.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIP,
					IPAddress:     "127.0.0.1",
					AddressFamily: netendpoint.AddressFamilyIPv4,
				}),
				netservice.New(netservice.Options{
					Endpoint: netendpoint.New(netendpoint.Options{
						Type:          netendpoint.EndpointTypeIPPort,
						IPAddress:     "127.0.0.1",
						AddressFamily: netendpoint.AddressFamilyIPv4,
						Port:          7001,
					}),
					ServiceName:       "http",
					TransportProtocol: netendpoint.TransportProtocolTCP,
					CPEs:              []string{"cpe:/a:oracle:weblogic_server"},
					SoftwareName:      "Oracle WebLogic admin httpd",
				}),
			),
		},
		{
			name:     "when_localhost_https_with_ssl_versions_and_methods_returns_parsed_service",
			testFile: "localhostHttpsWithSslVersionsAndMethods.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIP,
					IPAddress:     "127.0.0.1",
					AddressFamily: netendpoint.AddressFamilyIPv4,
				}),
				netservice.New(netservice.Options{
					Endpoint: netendpoint.New(netendpoint.Options{
						Type:          netendpoint.EndpointTypeIPPort,
						IPAddress:     "127.0.0.1",
						AddressFamily: netendpoint.AddressFamilyIPv4,
						Port:          443,
					}),
					ServiceName:          "http",
					TransportProtocol:    netendpoint.TransportProtocolTCP,
					CPEs:                 []string{"cpe:/a:apache:http_server:2.4.56"},
					SoftwareName:         "Apache httpd",
					Versions:             []string{"2.4.56"},
					SupportedHTTPMethods: []string{"POST", "OPTIONS", "HEAD", "GET"},
					SupportedSSLVersions: []string{"TLSv1.0", "TLSv1.1", "TLSv1.2"},
				}),
			),
		},
		{
			name:     "when_service_is_hostname_port_udp_returns_udp_service",
			testFile: "service_is_hostname_port_udp.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:     netendpoint.EndpointTypeHostname,
					Hostname: "localhost",
				}),
				netservice.New(netservice.Options{
					Endpoint: netendpoint.New(netendpoint.Options{
						Type:     netendpoint.EndpointTypeHostnamePort,
						Hostname: "localhost",
						Port:     80,
					}),
					ServiceName:       "http",
					TransportProtocol: netendpoint.TransportProtocolUDP,
				}),
			),
		},
		{
			name:     "when_service_is_ip_hostname_port_returns_ip_hostname_port_service",
			testFile: "service_is_ip_hostname_port.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIPHostname,
					Hostname:      "localhost",
					IPAddress:     "127.0.0.1",
					AddressFamily: netendpoint.AddressFamilyIPv4,
				}),
				netservice.New(netservice.Options{
					Endpoint: netendpoint.New(netendpoint.Options{
						Type:          netendpoint.EndpointTypeIPHostnamePort,
						Hostname:      "localhost",
						IPAddress:     "127.0.0.1",
						AddressFamily: netendpoint.AddressFamilyIPv4,
						Port:          80,
					}),
					ServiceName:       "http",
					TransportProtocol: netendpoint.TransportProtocolTCP,
				}),
			),
		},
		{
			name:     "when_service_is_ip_port_tcp_returns_tcp_services",
			testFile: "service_is_ip_port_tcp.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIP,
					IPAddress:     "127.0.0.1",
					AddressFamily: netendpoint.AddressFamilyIPv4,
				}),
				netservice.New(netservice.Options{
					Endpoint: netendpoint.New(netendpoint.Options{
						Type:          netendpoint.EndpointTypeIPPort,
						IPAddress:     "127.0.0.1",
						AddressFamily: netendpoint.AddressFamilyIPv4,
						Port:          80,
					}),
					ServiceName:       "http",
					TransportProtocol: netendpoint.TransportProtocolTCP,
				}),
				netservice.New(netservice.Options{
					Endpoint: netendpoint.New(netendpoint.Options{
						Type:          netendpoint.EndpointTypeIPPort,
						IPAddress:     "127.0.0.1",
						AddressFamily: netendpoint.AddressFamilyIPv4,
						Port:          9381,
					}),
					ServiceName:       "unknown",
					TransportProtocol: netendpoint.TransportProtocolTCP,
				}),
			),
		},
		{
			name:     "when_service_is_unknown_proto_it_is_skipped",
			testFile: "service_is_unknown_proto.xml",
			want: newExpectedPortScan(
				netendpoint.New(netendpoint.Options{
					Type:          netendpoint.EndpointTypeIP,
					IPAddress:     "127.0.0.1",
					AddressFamily: netendpoint.AddressFamilyIPv4,
				}),
			),
			wantErr: nil,
		},
		{
			name:     "when_endpoint_is_invalid_ip_returns_error",
			testFile: "endpoint_is_invalid_ip.xml",
			wantErr:  ErrInvalidAddressType,
		},
		{
			name:     "when_endpoint_no_hostname_or_ip_returns_error",
			testFile: "endpoint_no_hostname_or_ip.xml",
			wantErr:  ErrNoAddressOrHostname,
		},
		{
			name:     "when_host_is_down_returns_nil_report",
			testFile: "host_is_down.xml",
			want:     nil,
		},
		{
			name:     "when_multiple_hosts_returns_error",
			testFile: "multiple_hosts.xml",
			wantErr:  ErrInvalidHostsCount,
		},
		{
			name:    "when_nmap_errors_returns_error",
			client:  fakenmap.New(nil, genericNmapErr),
			wantErr: genericNmapErr,
		},
		{
			name:    "when_no_nmap_output_returns_error",
			client:  fakenmap.New(nil, nil),
			wantErr: ErrNoOutput,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var err error
			client := tc.client
			if tc.testFile != "" {
				client, err = fakenmap.FromFile(filepath.Join("testdata", tc.testFile))
				if err != nil {
					t.Fatalf("FromFile(%q) failed: %v", tc.testFile, err)
				}
			}
			m := Module{
				BaseModule: module.NewBaseModule(moduleName),
				client:     client,
			}

			got, err := m.Scan(t.Context(), "target")
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Scan() error, got: %v, want: %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if diff := cmp.Diff(tc.want.ToProto(), got.ToProto(), protocmp.Transform()); diff != "" {
				t.Errorf("Scan() result mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
