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
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	bfpb "github.com/google/goonami-scanner/common/bruteforce/bruteforce_config_go_proto"
	nccpb "github.com/google/goonami-scanner/common/clients/ncrack/ncrack_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
)

const testdataDir = "testdata"

func getMockNcrackPath(t *testing.T, mockFile string) string {
	t.Helper()
	return filepath.Join(testdataDir, "mocks", mockFile)
}

func loadNcrackConfig(t *testing.T, configFile string) *nccpb.NcrackClientConfig {
	t.Helper()
	path := filepath.Join(testdataDir, "configs", configFile)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("failed to read test config file %q: %v", path, err)
	}
	cfg := &nccpb.NcrackClientConfig{}
	if err := prototext.Unmarshal(data, cfg); err != nil {
		t.Fatalf("failed to unmarshal test config file %q: %v", path, err)
	}
	return cfg
}

func mustEndpointPort(t *testing.T, host string, port uint32) *npb.NetworkEndpoint {
	t.Helper()
	ep, err := netendpoint.WithPort(netendpoint.FromString(host), port)
	if err != nil {
		t.Fatalf("netendpoint.WithPort(%q, %d) failed: %v", host, port, err)
	}
	return ep
}

func TestNew(t *testing.T) {
	testCases := []struct {
		name         string
		ncrackConfig *nccpb.NcrackClientConfig
		wantConfig   *nccpb.NcrackClientConfig
	}{
		{
			name:         "when_ncrack_config_is_provided_it_is_used",
			ncrackConfig: loadNcrackConfig(t, "insane.textproto"),
			wantConfig:   loadNcrackConfig(t, "insane.textproto"),
		},
		{
			name:         "when_ncrack_config_is_not_provided_it_uses_default",
			ncrackConfig: nil,
			wantConfig:   &nccpb.NcrackClientConfig{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfgpb := cpb.Config_builder{
				Clients: cpb.ClientsConfig_builder{
					Ncrack: tc.ncrackConfig,
				}.Build(),
			}.Build()
			cfg := config.FromProto(cfgpb)
			client := New(cfg)
			if diff := cmp.Diff(tc.wantConfig, client.config, cmp.Comparer(proto.Equal)); diff != "" {
				t.Errorf("New() returned unexpected config (-want +got):\n%s", diff)
			}
		})
	}
}

func TestIsTargetServiceExcluded(t *testing.T) {
	cfgpb := cpb.Config_builder{
		Clients: cpb.ClientsConfig_builder{
			Ncrack: loadNcrackConfig(t, "excluded_services.textproto"),
		}.Build(),
	}.Build()
	client := New(config.FromProto(cfgpb))

	testCases := []struct {
		name    string
		service string
		want    bool
	}{
		{
			name:    "when_service_is_in_excluded_list_returns_true",
			service: "rdp",
			want:    true,
		},
		{
			name:    "when_service_is_in_excluded_list_uppercase_returns_true",
			service: "TELNET",
			want:    true,
		},
		{
			name:    "when_service_is_not_excluded_returns_false",
			service: "ssh",
			want:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := client.IsTargetServiceExcluded(tc.service); got != tc.want {
				t.Errorf("IsTargetServiceExcluded(%q) = %v, want %v", tc.service, got, tc.want)
			}
		})
	}
}

func TestCommandLine(t *testing.T) {
	testCases := []struct {
		name             string
		configFile       string
		bruteforceConfig *bfpb.BruteForceConfig
		req              *Request
		want             []string
		wantErr          error
	}{
		{
			name:       "when_ipv4_target_and_ssh_service_returns_correct_args",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root", "admin"},
				Passwords:     []string{"toor", "password"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_ipv6_target_and_ssh_service_returns_correct_args",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("2001:4860:4860::8844")},
				TargetService: "ssh",
				Usernames:     []string{"root", "admin"},
				Passwords:     []string{"toor", "password"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"-6",
				"ssh://[2001:4860:4860::8844]",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_multiple_targets_and_ssh_service_returns_correct_args",
			configFile: "default.textproto",
			req: &Request{
				Endpoints: []*npb.NetworkEndpoint{
					netendpoint.FromString("1.1.1.1"),
					netendpoint.FromString("1.1.1.2"),
				},
				TargetService: "ssh",
				Usernames:     []string{"root", "admin"},
				Passwords:     []string{"toor", "password"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"ssh://1.1.1.2",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_path_and_ssl_enabled_returns_correct_args",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "wordpress",
				SSL:           true,
				Path:          "/blog/wp-login.php",
				Usernames:     []string{"root", "admin"},
				Passwords:     []string{"toor", "password"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"wordpress://1.1.1.1,path=/blog/wp-login.php,ssl",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_db_provided_returns_correct_args",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "mongodb",
				DB:            "sales",
				Usernames:     []string{"root", "admin"},
				Passwords:     []string{"toor", "password"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"mongodb://1.1.1.1,db=sales",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_domain_provided_returns_correct_args",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "winrm",
				Domain:        "ActiveDirectory",
				Usernames:     []string{"root", "admin"},
				Passwords:     []string{"toor", "password"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"winrm://1.1.1.1,domain=ActiveDirectory",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_pairwise_and_quit_after_first_found_enabled_returns_correct_args",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:                 []*npb.NetworkEndpoint{mustEndpointPort(t, "1.1.1.1", 2222)},
				TargetService:             "ssh",
				Usernames:                 []string{"root", "root"},
				Passwords:                 []string{"toor", "password"},
				Pairwise:                  true,
				QuitCrackingAfterOneFound: true,
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"--pairwise",
				"-f",
				"ssh://1.1.1.1:2222",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_normal_timing_and_max_time_configured_returns_correct_args",
			configFile: "max_time.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"-g", "CL=1,cd=100ms,to=15m",
			},
		},
		{
			name:       "when_custom_bruteforce_rate_limit_and_concurrency_configured_returns_correct_global_args",
			configFile: "default.textproto",
			bruteforceConfig: bfpb.BruteForceConfig_builder{
				MaxConcurrency:       proto.Int32(5),
				MaxRequestsPerSecond: proto.Int32(25),
			}.Build(),
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"-g", "CL=5,cd=40ms",
			},
		},
		{
			name:       "when_bruteforce_qps_exceeds_1000_clamps_connection_delay_to_1ms",
			configFile: "default.textproto",
			bruteforceConfig: bfpb.BruteForceConfig_builder{
				MaxConcurrency:       proto.Int32(2),
				MaxRequestsPerSecond: proto.Int32(2000),
			}.Build(),
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"-g", "CL=2,cd=1ms",
			},
		},
		{
			name:       "when_bruteforce_rate_limiting_and_concurrency_disabled_omits_global_args",
			configFile: "default.textproto",
			bruteforceConfig: bfpb.BruteForceConfig_builder{
				MaxConcurrency:       proto.Int32(0),
				MaxRequestsPerSecond: proto.Int32(0),
			}.Build(),
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
			},
		},
		{
			name:       "when_bruteforce_rate_limiting_disabled_and_max_time_set_returns_only_to_in_global_args",
			configFile: "max_time.textproto",
			bruteforceConfig: bfpb.BruteForceConfig_builder{
				MaxConcurrency:       proto.Int32(0),
				MaxRequestsPerSecond: proto.Int32(0),
			}.Build(),
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"-g", "to=15m",
			},
		},
		{
			name:       "when_timing_template_is_insane_returns_t5",
			configFile: "insane.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			want: []string{
				"-oN", "",
				"-T5",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_timing_template_is_unspecified_defaults_to_t3",
			configFile: "invalid_timing.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			want: []string{
				"-oN", "",
				"-T3",
				"-U", "",
				"-P", "",
				"ssh://1.1.1.1",
				"-g", "CL=1,cd=100ms",
			},
		},
		{
			name:       "when_endpoints_are_empty_returns_missing_target_error",
			configFile: "default.textproto",
			req: &Request{
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			wantErr: ErrMissingTarget,
		},
		{
			name:       "when_target_service_is_empty_returns_invalid_service_error",
			configFile: "default.textproto",
			req: &Request{
				Endpoints: []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				Usernames: []string{"root"},
				Passwords: []string{"toor"},
			},
			wantErr: ErrInvalidTargetService,
		},
		{
			name:       "when_credentials_are_missing_returns_missing_credentials_error",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{netendpoint.FromString("1.1.1.1")},
				TargetService: "ssh",
			},
			wantErr: ErrMissingCredentials,
		},
		{
			name:       "when_endpoint_is_invalid_returns_endpoint_missing_address_error",
			configFile: "default.textproto",
			req: &Request{
				Endpoints:     []*npb.NetworkEndpoint{{}},
				TargetService: "ssh",
				Usernames:     []string{"root"},
				Passwords:     []string{"toor"},
			},
			wantErr: netendpoint.ErrEndpointMissingAddress,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			cfgpb := cpb.Config_builder{
				Clients: cpb.ClientsConfig_builder{
					Ncrack: loadNcrackConfig(t, tc.configFile),
				}.Build(),
				Plugins: cpb.PluginsConfig_builder{
					Bruteforce: tc.bruteforceConfig,
				}.Build(),
			}.Build()
			client := New(config.FromProto(cfgpb))

			got, err := client.CommandLine(t.Context(), tc.req)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CommandLine() returned error: %v, wantErr: %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("CommandLine() returned unexpected diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRun(t *testing.T) {
	defaultReq := &Request{
		Endpoints:     []*npb.NetworkEndpoint{mustEndpointPort(t, "127.0.0.1", 22)},
		TargetService: "ssh",
		Usernames:     []string{"root"},
		Passwords:     []string{"toor"},
	}

	testCases := []struct {
		name     string
		mockFile string
		timeout  int32
		want     *OutputNormal
		wantErrs []error
	}{
		{
			name:     "when_ncrack_returns_valid_output_returns_parsed_credentials",
			mockFile: "success.sh",
			want: &OutputNormal{
				DiscoveredCredentials: []DiscoveredCredential{
					{
						NetworkEndpoint: mustEndpointPort(t, "127.0.0.1", 22),
						Protocol:        "tcp",
						Service:         "ssh",
						Username:        "root",
						Password:        "toor",
					},
				},
			},
		},
		{
			name:     "when_ncrack_fails_returns_execution_error",
			mockFile: "failure.sh",
			wantErrs: []error{ErrNcrackExecution},
		},
		{
			name:     "when_ncrack_returns_invalid_output_returns_parse_error",
			mockFile: "invalid_output.sh",
			wantErrs: []error{ErrNcrackOutputParse},
		},
		{
			name:     "when_ncrack_times_out_returns_error_carrying_the_deadline",
			mockFile: "timeout.sh",
			timeout:  1,
			wantErrs: []error{ErrNcrackExecution, context.DeadlineExceeded},
		},
		{
			name:     "when_output_file_is_missing_returns_output_read_error",
			mockFile: "missing_output.sh",
			wantErrs: []error{ErrNcrackOutputRead},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockNcrack := getMockNcrackPath(t, tc.mockFile)

			ncrackCfgBuilder := nccpb.NcrackClientConfig_builder{
				BinaryPath:     proto.String(mockNcrack),
				TimingTemplate: nccpb.NcrackClientConfig_NORMAL.Enum(),
			}
			if tc.timeout != 0 {
				ncrackCfgBuilder.TimeoutSeconds = proto.Int32(tc.timeout)
			} else {
				ncrackCfgBuilder.TimeoutSeconds = proto.Int32(300)
			}

			cfgpb := cpb.Config_builder{
				Clients: cpb.ClientsConfig_builder{
					Ncrack: ncrackCfgBuilder.Build(),
				}.Build(),
			}.Build()
			client := New(config.FromProto(cfgpb))

			got, err := client.Run(t.Context(), defaultReq)
			for _, wantErr := range tc.wantErrs {
				if !errors.Is(err, wantErr) {
					t.Errorf("Run() error = %v, want an error matching %v", err, wantErr)
				}
			}
			if len(tc.wantErrs) > 0 {
				return
			}
			if err != nil {
				t.Fatalf("Run() returned an unexpected error: %v", err)
			}
			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Run() returned unexpected diff (-want +got):\n%s", diff)
			}
		})
	}
}
