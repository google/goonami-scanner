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

package ncrack

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"google.golang.org/protobuf/testing/protocmp"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
)

func mustEndpointWithPort(t *testing.T, addr string, port uint32) *npb.NetworkEndpoint {
	t.Helper()
	ep, err := netendpoint.WithPort(netendpoint.FromString(addr), port)
	if err != nil {
		t.Fatalf("netendpoint.WithPort(%q, %d) failed: %v", addr, port, err)
	}
	return ep
}

func TestParseNormalOutput(t *testing.T) {
	testCases := []struct {
		name    string
		input   string
		want    *OutputNormal
		wantErr error
	}{
		{
			name: "when_target_is_ipv4_and_all_fields_present_extracts_all_fields",
			input: "Discovered credentials for http on 1.1.1.1 8888/tcp:\n" +
				"1.1.1.1 8888/tcp http: 'root' 'toor'\n",
			want: &OutputNormal{
				DiscoveredCredentials: []DiscoveredCredential{
					{
						NetworkEndpoint: mustEndpointWithPort(t, "1.1.1.1", 8888),
						Protocol:        "tcp",
						Service:         "http",
						Username:        "root",
						Password:        "toor",
					},
				},
			},
		},
		{
			name: "when_target_is_multiple_lines_extracts_all_fields",
			input: "Discovered credentials for http on 1.1.1.1 8888/tcp:\n" +
				"1.1.1.1 8888/tcp http: 'root' 'toor'\n" +
				"Discovered credentials for ftp on 1.1.1.2 8888/tcp:\n" +
				"1.1.1.2 8888/tcp ftp: 'root' 'toor'\n",
			want: &OutputNormal{
				DiscoveredCredentials: []DiscoveredCredential{
					{
						NetworkEndpoint: mustEndpointWithPort(t, "1.1.1.1", 8888),
						Protocol:        "tcp",
						Service:         "http",
						Username:        "root",
						Password:        "toor",
					},
					{
						NetworkEndpoint: mustEndpointWithPort(t, "1.1.1.2", 8888),
						Protocol:        "tcp",
						Service:         "ftp",
						Username:        "root",
						Password:        "toor",
					},
				},
			},
		},
		{
			name: "when_target_is_ipv6_extracts_all_fields",
			input: "Discovered credentials for http on 2001:4860:4860::8888 8888/tcp:\n" +
				"2001:4860:4860::8888 8888/tcp http: 'root' 'toor'\n",
			want: &OutputNormal{
				DiscoveredCredentials: []DiscoveredCredential{
					{
						NetworkEndpoint: mustEndpointWithPort(t, "2001:4860:4860::8888", 8888),
						Protocol:        "tcp",
						Service:         "http",
						Username:        "root",
						Password:        "toor",
					},
				},
			},
		},
		{
			name: "when_target_is_hostname_extracts_all_fields",
			input: "Discovered credentials for ssh on example.com 22/tcp:\n" +
				"example.com 22/tcp ssh: 'admin' 'secret'\n",
			want: &OutputNormal{
				DiscoveredCredentials: []DiscoveredCredential{
					{
						NetworkEndpoint: mustEndpointWithPort(t, "example.com", 22),
						Protocol:        "tcp",
						Service:         "ssh",
						Username:        "admin",
						Password:        "secret",
					},
				},
			},
		},
		{
			name: "when_credentials_contain_quote_or_empty_password_extracts_all_fields",
			input: "Discovered credentials for http on 1.1.1.1 8888/tcp:\n" +
				"1.1.1.1 8888/tcp http: ''root' ''\n",
			want: &OutputNormal{
				DiscoveredCredentials: []DiscoveredCredential{
					{
						NetworkEndpoint: mustEndpointWithPort(t, "1.1.1.1", 8888),
						Protocol:        "tcp",
						Service:         "http",
						Username:        "'root",
						Password:        "",
					},
				},
			},
		},
		{
			name:  "when_no_credentials_discovered_returns_empty_slice",
			input: "Starting Ncrack 0.7 ( http://ncrack.org )\nNcrack done: 1 service scanned in 0.50 seconds.\n",
			want: &OutputNormal{
				DiscoveredCredentials: nil,
			},
		},
		{
			name:    "when_port_is_out_of_range_returns_parse_error",
			input:   "1.1.1.1 99999/tcp http: 'root' 'toor'\n",
			wantErr: ErrNcrackOutputParse,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseNormalOutput([]byte(tc.input))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ParseNormalOutput() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("ParseNormalOutput() returned unexpected diff (-want +got):\n%s", diff)
			}
		})
	}
}
