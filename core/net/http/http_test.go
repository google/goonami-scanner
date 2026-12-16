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

package http

import (
	"errors"
	"net/http"
	"regexp"
	"testing"

	"github.com/google/goonami-scanner/common/testfakes/fakehttp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/metrics"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
)

func TestRegisterAndNewClient(t *testing.T) {
	cfg := config.Default()
	_, err := NewClient(cfg, DefaultClientOptions())
	if err == nil {
		t.Errorf("NewClient(default) with no simpleclient registered did not return error")
	}

	Register("simpleclient", func(cfg *config.Config, options *ClientOptions) (Client, error) {
		return fakehttp.New(0, nil), nil
	})

	client, err := NewClient(cfg, DefaultClientOptions())
	if err != nil {
		t.Fatalf("NewClient(default) returned error: %v", err)
	}
	if client == nil {
		t.Errorf("NewClient(default) returned nil client")
	}

	customCfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				Client: proto.String("unknown-client"),
			}.Build(),
		}.Build(),
	}.Build())
	_, err = NewClient(customCfg, DefaultClientOptions())
	if err == nil {
		t.Errorf("NewClient with unknown client did not return error")
	}

	Register("custom", func(cfg *config.Config, options *ClientOptions) (Client, error) {
		return fakehttp.New(0, nil), nil
	})
	customCfg = config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				Client: proto.String("custom"),
			}.Build(),
		}.Build(),
	}.Build())
	client, err = NewClient(customCfg, DefaultClientOptions())
	if err != nil {
		t.Fatalf("NewClient(custom) returned error: %v", err)
	}
	filtered, ok := client.(*filteredClient)
	if !ok {
		t.Fatalf("NewClient(custom) returned %T, want *filteredClient", client)
	}
	instrumented, ok := filtered.wrapped.(*metricsClient)
	if !ok {
		t.Fatalf("NewClient(custom) filtered wrapped %T, want *metricsClient", filtered.wrapped)
	}
	if _, ok := instrumented.wrapped.(*fakehttp.Client); !ok {
		t.Errorf("NewClient(custom) wrapped %T, want *fakehttp.Client", instrumented.wrapped)
	}
}

func TestNewClient_ForbiddenPaths(t *testing.T) {
	const clientName = "forbidden-paths-test"
	var calls int
	Register(clientName, func(cfg *config.Config, options *ClientOptions) (Client, error) {
		return fakehttp.NewWithFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			return fakehttp.New(http.StatusOK, nil).Do(req)
		}), nil
	})

	tests := []struct {
		name           string
		forbiddenPaths []string
		options        *ClientOptions
		targetURL      string
		wantNewErr     error
		wantDoErr      error
		wantCalls      int
	}{
		{
			name:      "when_default_forbidden_path_blocks_request_without_sending",
			targetURL: "http://example.com/quitquitquit",
			wantDoErr: ErrForbiddenPath,
			wantCalls: 0,
		},
		{
			name:      "when_encoded_default_forbidden_path_blocks_request_without_sending",
			targetURL: "http://example.com/%6b%69%6c%6c",
			wantDoErr: ErrForbiddenPath,
			wantCalls: 0,
		},
		{
			name:      "when_allowed_path_forwards_request",
			targetURL: "http://example.com/index.html",
			wantCalls: 1,
		},
		{
			name:           "when_custom_forbidden_paths_replaces_default_allows_default_pattern",
			forbiddenPaths: []string{`^/custom_blocked$`},
			targetURL:      "http://example.com/delete",
			wantCalls:      1,
		},
		{
			name:           "when_custom_forbidden_paths_blocks_matching_path",
			forbiddenPaths: []string{`^/custom_blocked$`},
			targetURL:      "http://example.com/custom_blocked",
			wantDoErr:      ErrForbiddenPath,
			wantCalls:      0,
		},
		{
			name:      "when_extra_forbidden_paths_blocks_in_addition_to_global_config",
			options:   &ClientOptions{ExtraForbiddenPaths: []*regexp.Regexp{regexp.MustCompile(`^/logout$`)}},
			targetURL: "http://example.com/logout",
			wantDoErr: ErrForbiddenPath,
			wantCalls: 0,
		},
		{
			name: "when_allow_forbidden_paths_true_bypasses_all_forbidden_patterns",
			options: &ClientOptions{
				AllowForbiddenPaths: true,
				ExtraForbiddenPaths: []*regexp.Regexp{regexp.MustCompile(`^/logout$`)},
			},
			targetURL: "http://example.com/quitquitquit",
			wantCalls: 1,
		},
		{
			name: "when_allow_forbidden_paths_true_allows_direct_request",
			options: &ClientOptions{
				AllowForbiddenPaths: true,
			},
			targetURL: "http://example.com/kill",
			wantCalls: 1,
		},
		{
			name:           "when_allow_forbidden_paths_true_with_invalid_forbidden_paths_returns_error",
			forbiddenPaths: []string{"[invalid"},
			options: &ClientOptions{
				AllowForbiddenPaths: true,
			},
			wantNewErr: ErrInvalidForbiddenPath,
		},
		{
			name:           "when_invalid_forbidden_path_regex_returns_error",
			forbiddenPaths: []string{"[invalid"},
			wantNewErr:     ErrInvalidForbiddenPath,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls = 0
			collector := metrics.NewCollector()
			metrics.SetRecorder(collector)
			t.Cleanup(func() { metrics.SetRecorder(nil) })

			cfg := config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Http: cpb.GlobalConfig_Http_builder{
						Client:         proto.String(clientName),
						ForbiddenPaths: tc.forbiddenPaths,
					}.Build(),
				}.Build(),
			}.Build())

			client, err := NewClient(cfg, tc.options)
			if !errors.Is(err, tc.wantNewErr) {
				t.Fatalf("NewClient(%q) error = %v, want %v", tc.name, err, tc.wantNewErr)
			}
			if tc.wantNewErr != nil {
				return
			}

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.targetURL, nil)
			if err != nil {
				t.Fatalf("http.NewRequestWithContext() error = %v", err)
			}
			resp, err := client.Do(req)
			if !errors.Is(err, tc.wantDoErr) {
				t.Fatalf("client.Do(%q) error = %v, want %v", tc.targetURL, err, tc.wantDoErr)
			}
			if resp != nil {
				resp.Body.Close()
			}
			if calls != tc.wantCalls {
				t.Errorf("client.Do(%q) underlying calls = %d, want %d", tc.targetURL, calls, tc.wantCalls)
			}
			if tc.wantDoErr != nil && totalRequestErrors(collector) != 0 {
				t.Errorf("totalRequestErrors() after client.Do(%q) = %d, want 0", tc.targetURL, totalRequestErrors(collector))
			}
		})
	}
}

func TestResetSharedClient(t *testing.T) {
	const clientName = "reset-shared-client-test"
	calls := 0
	Register(clientName, func(cfg *config.Config, options *ClientOptions) (Client, error) {
		calls++
		return fakehttp.New(0, nil), nil
	})
	ResetSharedClient()
	t.Cleanup(ResetSharedClient)

	cfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				Client: proto.String(clientName),
			}.Build(),
		}.Build(),
	}.Build())
	c1 := SharedClient(cfg)
	c2 := SharedClient(cfg)
	if c1 != c2 || calls != 1 {
		t.Fatalf("SharedClient() before reset: calls = %d, want 1", calls)
	}

	ResetSharedClient()
	c3 := SharedClient(cfg)
	if c3 == nil || calls != 2 {
		t.Fatalf("SharedClient() after reset: calls = %d, want 2", calls)
	}
}

func TestInitSharedClient_AndSharedClientAllowingForbiddenPaths(t *testing.T) {
	const clientName = "init-shared-client-test"
	calls := 0
	Register(clientName, func(cfg *config.Config, options *ClientOptions) (Client, error) {
		calls++
		return fakehttp.New(http.StatusOK, nil), nil
	})
	ResetSharedClient()
	t.Cleanup(ResetSharedClient)

	badCfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				Client: proto.String("missing-shared-client"),
			}.Build(),
		}.Build(),
	}.Build())
	if err := InitSharedClient(badCfg); err == nil {
		t.Fatalf("InitSharedClient(%q) error = nil, want non-nil error", "missing-shared-client")
	}

	cfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				Client: proto.String(clientName),
			}.Build(),
		}.Build(),
	}.Build())
	if err := InitSharedClient(cfg); err != nil {
		t.Fatalf("InitSharedClient(%q) unexpected error: %v", clientName, err)
	}
	_ = SharedClient(cfg)
	directAllowed, err := SharedClientAllowingForbiddenPaths(cfg, false)
	if err != nil {
		t.Fatalf("SharedClientAllowingForbiddenPaths(false) error = %v", err)
	}
	directAllowed2, err := SharedClientAllowingForbiddenPaths(cfg, false)
	if err != nil {
		t.Fatalf("SharedClientAllowingForbiddenPaths(false) second call error = %v", err)
	}
	if directAllowed != directAllowed2 || calls != 1 {
		t.Fatalf("InitSharedClient + SharedClient + SharedClientAllowingForbiddenPaths(false): calls = %d, want 1", calls)
	}

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://example.com/kill", nil)
	if err != nil {
		t.Fatalf("http.NewRequestWithContext() error = %v", err)
	}
	if _, err := SharedClient(cfg).Do(req); !errors.Is(err, ErrForbiddenPath) {
		t.Errorf("SharedClient.Do(/kill) error = %v, want %v", err, ErrForbiddenPath)
	}
	resp, err := directAllowed.Do(req)
	if err != nil {
		t.Errorf("SharedClientAllowingForbiddenPaths(false).Do(/kill) error = %v, want nil", err)
	} else {
		resp.Body.Close()
	}

	noRedir1, err := SharedClientAllowingForbiddenPaths(cfg, true)
	if err != nil {
		t.Fatalf("SharedClientAllowingForbiddenPaths(true) error = %v", err)
	}
	noRedir2, err := SharedClientAllowingForbiddenPaths(cfg, true)
	if err != nil {
		t.Fatalf("SharedClientAllowingForbiddenPaths(true) second call error = %v", err)
	}
	if noRedir1 != noRedir2 || calls != 2 {
		t.Errorf("SharedClientAllowingForbiddenPaths(true): calls = %d, same=%v, want (2, true)", calls, noRedir1 == noRedir2)
	}
}

// totalRequestErrors sums every http/requests/error series.
func totalRequestErrors(collector *metrics.Collector) int64 {
	var total int64
	for _, series := range collector.Series() {
		if series.Metric == metrics.HTTPRequestErrors {
			total += series.Value()
		}
	}
	return total
}
