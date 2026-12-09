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

package config

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	ncpb "github.com/google/goonami-scanner/common/clients/nmap/nmap_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	wfcpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
)

func TestApplyOverrides(t *testing.T) {
	tests := []struct {
		name      string
		overrides []string
		want      func() *Config
		wantErr   error
	}{
		{
			name:      "when_overriding_single_string_field",
			overrides: []string{"globalcfg.user_agent=new-agent"},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					UserAgent: proto.String("new-agent"),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_nested_int_field",
			overrides: []string{"globalcfg.performance.max_concurrency=10"},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						MaxConcurrency: proto.Int32(10),
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_bool_field",
			overrides: []string{"clients.nmap.enable_host_discovery=true"},
			want: func() *Config {
				c := Default()
				c.proto.SetClients(cpb.ClientsConfig_builder{
					Nmap: ncpb.NmapClientConfig_builder{
						EnableHostDiscovery: proto.Bool(true),
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_enum_field_with_a_name",
			overrides: []string{"clients.nmap.scan_technique=UDP"},
			want: func() *Config {
				c := Default()
				c.proto.SetClients(cpb.ClientsConfig_builder{
					Nmap: ncpb.NmapClientConfig_builder{
						ScanTechnique: ncpb.NmapClientConfig_UDP.Enum(),
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_enum_field_with_a_number",
			overrides: []string{"clients.nmap.scan_technique=2"},
			want: func() *Config {
				c := Default()
				c.proto.SetClients(cpb.ClientsConfig_builder{
					Nmap: ncpb.NmapClientConfig_builder{
						ScanTechnique: ncpb.NmapClientConfig_UDP.Enum(),
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_int64_field",
			overrides: []string{"plugins.webidentity.maximum_file_size_bytes=1024"},
			want: func() *Config {
				c := Default()
				c.proto.SetPlugins(cpb.PluginsConfig_builder{
					Webidentity: wfcpb.WebIdentityFpConfig_builder{
						MaximumFileSizeBytes: proto.Int64(1024),
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_repeated_field",
			overrides: []string{"globalcfg.ports_to_scan=80,443"},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					PortsToScan: []uint32{80, 443},
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_repeated_field_again_it_truncates",
			overrides: []string{"globalcfg.ports_to_scan=80,443", "globalcfg.ports_to_scan=22"},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					PortsToScan: []uint32{22},
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_repeated_field_with_empty_value_it_clears_it",
			overrides: []string{"globalcfg.ports_to_scan=80,443", "globalcfg.ports_to_scan="},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_repeated_string_field_with_empty_value_it_clears_it",
			overrides: []string{"fingerprinters.require=fp1,fp2", "fingerprinters.require="},
			want: func() *Config {
				c := Default()
				c.proto.SetWorkflowcfg(cpb.WorkflowConfiguration_builder{
					Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_using_alias",
			overrides: []string{"ports=8080,8081"},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					PortsToScan: []uint32{8080, 8081},
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_using_workflow_alias",
			overrides: []string{"portscan=nmap", "fingerprinters.require=fp1,fp2", "fingerprinters.ignore=fp/private.*"},
			want: func() *Config {
				c := Default()
				c.proto.SetWorkflowcfg(cpb.WorkflowConfiguration_builder{
					Portscan: proto.String("nmap"),
					Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
						Require: []string{"fp1", "fp2"},
						Ignore:  []string{"fp/private.*"},
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_multiple_overrides",
			overrides: []string{"globalcfg.user_agent=agent1", "globalcfg.performance.max_concurrency=2"},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					UserAgent: proto.String("agent1"),
					Performance: cpb.GlobalConfig_Performance_builder{
						MaxConcurrency: proto.Int32(2),
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_no_overrides",
			overrides: []string{},
			want: func() *Config {
				return Default()
			},
			wantErr: nil,
		},
		{
			name:      "when_invalid_format_returns_error",
			overrides: []string{"invalid_format"},
			wantErr:   ErrInvalidOverrideFormat,
		},
		{
			name:      "when_field_not_found_returns_error",
			overrides: []string{"non_existing_field=value"},
			wantErr:   ErrFieldNotFound,
		},
		{
			name:      "when_intermediate_field_not_found_returns_error",
			overrides: []string{"globalcfg.non_existing.field=value"},
			wantErr:   ErrFieldNotFound,
		},
		{
			name:      "when_intermediate_field_is_not_a_message_returns_error",
			overrides: []string{"globalcfg.user_agent.something=value"},
			wantErr:   ErrFieldNotMessage,
		},
		{
			name:      "when_intermediate_field_is_repeated_returns_error",
			overrides: []string{"clients.http_crawler.scopes.domain=example.com"},
			wantErr:   ErrFieldNotMessage,
		},
		{
			name:      "when_invalid_bool_returns_error",
			overrides: []string{"clients.nmap.enable_host_discovery=not-a-bool"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_invalid_int32_returns_error",
			overrides: []string{"globalcfg.performance.max_concurrency=not-an-int"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_int32_overflow_returns_error",
			overrides: []string{"globalcfg.performance.max_concurrency=2147483648"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_invalid_int64_returns_error",
			overrides: []string{"plugins.webidentity.maximum_file_size_bytes=not-an-int"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_invalid_uint32_returns_error",
			overrides: []string{"globalcfg.ports_to_scan=not-a-uint"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_uint32_overflow_returns_error",
			overrides: []string{"globalcfg.ports_to_scan=4294967296"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_invalid_enum_returns_error",
			overrides: []string{"clients.nmap.scan_technique=not-a-technique"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_unknown_enum_number_returns_error",
			overrides: []string{"clients.nmap.scan_technique=42"},
			wantErr:   ErrConfigUnmarshal,
		},
		{
			name:      "when_unsupported_field_kind_returns_error",
			overrides: []string{"globalcfg.performance=5"},
			wantErr:   ErrUnsupportedFieldKind,
		},
		{
			name:      "when_overriding_map_entry_sets_key_and_value",
			overrides: []string{"globalcfg.performance.plugin_timeout_seconds.fp/webidentity=600"},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						PluginTimeoutSeconds: map[string]int32{
							"fp/webidentity": 600,
						},
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name: "when_overriding_multiple_map_entries_including_dotted_key",
			overrides: []string{
				"globalcfg.performance.plugin_timeout_seconds.fp/webidentity=600",
				"globalcfg.performance.plugin_timeout_seconds.dt/tpl/Foo.Bar=120",
				"globalcfg.performance.plugin_timeout_seconds.fp/webidentity=300",
			},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						PluginTimeoutSeconds: map[string]int32{
							"fp/webidentity": 300,
							"dt/tpl/Foo.Bar": 120,
						},
					}.Build(),
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name: "when_overriding_map_field_with_empty_value_clears_map",
			overrides: []string{
				"globalcfg.performance.plugin_timeout_seconds.fp/webidentity=600",
				"globalcfg.performance.plugin_timeout_seconds=",
			},
			want: func() *Config {
				c := Default()
				c.proto.SetGlobalcfg(cpb.GlobalConfig_builder{
					Performance: &cpb.GlobalConfig_Performance{},
				}.Build())
				return c
			},
			wantErr: nil,
		},
		{
			name:      "when_overriding_map_field_with_non_empty_value_and_no_key_returns_error",
			overrides: []string{"globalcfg.performance.plugin_timeout_seconds=600"},
			wantErr:   ErrUnsupportedFieldKind,
		},
		{
			name:      "when_overriding_map_field_with_empty_key_returns_error",
			overrides: []string{"globalcfg.performance.plugin_timeout_seconds.=600"},
			wantErr:   ErrInvalidOverrideFormat,
		},
		{
			name:      "when_overriding_map_field_with_invalid_int32_returns_error",
			overrides: []string{"globalcfg.performance.plugin_timeout_seconds.fp/webidentity=not-an-int"},
			wantErr:   ErrConfigUnmarshal,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := Default()
			err := cfg.ApplyOverrides(t.Context(), tt.overrides)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("ApplyOverrides() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.wantErr != nil {
				return
			}

			want := tt.want()
			if diff := cmp.Diff(want.proto, cfg.proto, protocmp.Transform()); diff != "" {
				t.Errorf("ApplyOverrides() produced unexpected config (-want +got):\n%s", diff)
			}
		})
	}
}
