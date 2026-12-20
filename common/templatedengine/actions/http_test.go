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

package actions

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/google/goonami-scanner/common/templatedengine/environment"
	"github.com/google/goonami-scanner/core/config"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"github.com/google/goonami-scanner/core/net/netservice"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	tpb "github.com/google/tsunami-security-scanner-plugins/templated/templateddetector/proto/templated_plugin_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
)

func TestHTTPActionRunner_Run(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/OK" {
			w.Header().Set("X-Test", "Value")
			w.WriteHeader(http.StatusOK)
			w.Write([]byte("body content"))
		} else if r.URL.Path == "/POST" {
			if r.Method != "POST" {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			body, _ := io.ReadAll(r.Body)
			if string(body) == "expected body" && r.Header.Get("X-Custom") == "custom value" {
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, "post success")
			} else {
				w.WriteHeader(http.StatusBadRequest)
			}
		} else if r.URL.Path == "/MULTI_KO" {
			w.WriteHeader(http.StatusNotFound)
		} else if r.URL.Path == "/MULTI_OK" {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "multi success")
		} else if r.URL.Path == "/EXPECT_ANY" {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "found second")
		} else if r.URL.Path == "/EXTRACT_ANY" {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "key=value")
		} else if r.URL.Path == "/HEADER_EXPECT" {
			w.Header().Set("X-Status", "Ready")
			w.WriteHeader(http.StatusOK)
		} else if r.URL.Path == "/MULTI_HEADER" {
			w.Header().Add("Set-Cookie", "AUTH_SESSION_ID=session123; Path=/; HttpOnly")
			w.Header().Add("Set-Cookie", "KC_RESTART=restart456; Path=/; HttpOnly")
			w.Header().Add("X-Empty", "")
			w.WriteHeader(http.StatusOK)
		} else if r.URL.Path == "/REDIRECT" {
			http.Redirect(w, r, "/OK", http.StatusFound)
		} else {
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	port, _ := strconv.Atoi(u.Port())

	cfg := config.Default()

	service := netservice.FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Hostname: npb.Hostname_builder{Name: u.Hostname()}.Build(),
			Port:     npb.Port_builder{PortNumber: uint32(port)}.Build(),
		}.Build(),
		SupportedHttpMethods: []string{"GET", "POST"},
	}.Build())

	tests := []struct {
		name       string
		actionFile string
		env        func() *environment.Environment
		wantErr    error
		wantVars   map[string]string
	}{
		{
			name:       "when_request_succeeds_returns_nil",
			actionFile: "testdata/request_succeeds.textproto",
		},
		{
			name:       "when_status_code_mismatch_returns_error",
			actionFile: "testdata/status_code_mismatch.textproto",
			wantErr:    ErrActionFailed,
		},
		{
			name:       "when_expectation_all_fails_returns_error",
			actionFile: "testdata/expectation_all_fails.textproto",
			wantErr:    ErrActionFailed,
		},
		{
			name:       "when_expectation_missing_header_or_body_fails_returns_error",
			actionFile: "testdata/expect_missing_body_header.textproto",
			wantErr:    ErrInvalidAction,
		},
		{
			name:       "when_expectation_any_fails_returns_error",
			actionFile: "testdata/expectation_any_fails.textproto",
			wantErr:    ErrActionFailed,
		},
		{
			name:       "when_extraction_succeeds_stores_variable",
			actionFile: "testdata/extract_all_succeeds.textproto",
			wantVars: map[string]string{
				"extracted": "content",
			},
		},
		{
			name:       "when_extraction_all_fails_returns_error",
			actionFile: "testdata/extract_all_fails.textproto",
			wantErr:    ErrActionFailed,
		},
		{
			name:       "when_extraction_missing_header_or_body_fails_returns_error",
			actionFile: "testdata/extract_missing_header_body.textproto",
			wantErr:    ErrInvalidAction,
		},
		{
			name:       "when_header_extraction_succeeds_stores_variable",
			actionFile: "testdata/header_extraction_succeeds.textproto",
			wantVars: map[string]string{
				"header_var": "alue",
			},
		},
		{
			name:       "when_method_is_unspecified_returns_error",
			actionFile: "testdata/method_unspecified.textproto",
			wantErr:    ErrInvalidAction,
		},
		{
			name:       "when_post_with_substitution_works",
			actionFile: "testdata/post_with_substitution.textproto",
			env: func() *environment.Environment {
				e := environment.New(cfg)
				e.Set("path", "POST")
				e.Set("header_val", "custom value")
				e.Set("target", "body")
				return e
			},
		},
		{
			name:       "when_multiple_uris_first_fails_second_succeeds_returns_nil",
			actionFile: "testdata/multiple_uris.textproto",
		},
		{
			name:       "when_expect_any_works",
			actionFile: "testdata/expect_any_works.textproto",
		},
		{
			name:       "when_expect_all_works",
			actionFile: "testdata/expect_all_works.textproto",
		},
		{
			name:       "when_extract_any_works",
			actionFile: "testdata/extract_any_works.textproto",
			wantVars:   map[string]string{"v2": "value"},
		},
		{
			name:       "when_header_expectation_works",
			actionFile: "testdata/header_expectation_works.textproto",
		},
		{
			name:       "when_extraction_does_not_compile_returns_false",
			actionFile: "testdata/extraction_does_not_compile.textproto",
			wantErr:    ErrActionFailed,
		},
		{
			name:       "when_disable_follow_redirects_is_true_returns_redirect_status",
			actionFile: "testdata/disable_follow_redirects.textproto",
		},
		{
			name:       "when_disable_follow_redirects_is_false_follows_redirect_returns_ok",
			actionFile: "testdata/follow_redirects.textproto",
		},
		{
			name:       "when_multiple_headers_present_extracts_from_matching_values",
			actionFile: "testdata/multi_header_extraction_succeeds.textproto",
			wantVars: map[string]string{
				"auth_session": "session123",
				"kc_restart":   "restart456",
			},
		},
		{
			name:       "when_multiple_headers_present_expectation_matches_later_value",
			actionFile: "testdata/multi_header_expectation_works.textproto",
		},
		{
			name:       "when_multiple_headers_present_expectation_fails_returns_error",
			actionFile: "testdata/multi_header_expectation_fails.textproto",
			wantErr:    ErrActionFailed,
		},
		{
			name:       "when_header_missing_or_empty_extraction_fails_returns_error",
			actionFile: "testdata/missing_header_extraction_fails.textproto",
			wantErr:    ErrActionFailed,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			action := loadAction(t, tc.actionFile)
			env := environment.New(cfg)
			if tc.env != nil {
				env = tc.env()
			}

			runner := NewHTTPActionRunner(cfg)
			err := runner.Run(t.Context(), service, action, env)

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Run() error = %v, wantErr %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			for k, v := range tc.wantVars {
				val, ok := env.Get(k)
				if !ok || val != v {
					t.Errorf("env.Get(%q) = %q, %v, want %q, true", k, val, ok, v)
				}
			}
		})
	}
}

func loadAction(t *testing.T, filename string) *tpb.PluginAction {
	t.Helper()
	content, err := os.ReadFile(filename)
	if err != nil {
		t.Fatalf("Failed to read action file %s: %v", filename, err)
	}
	action := &tpb.PluginAction{}
	if err := prototext.Unmarshal(content, action); err != nil {
		t.Fatalf("Failed to unmarshal action from %s: %v", filename, err)
	}
	return action
}

func TestHTTPActionRunner_OversizedBody(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("prefix-match" + strings.Repeat("a", 64)))
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q) failed: %v", ts.URL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) failed: %v", u.Port(), err)
	}

	service := netservice.FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Hostname: npb.Hostname_builder{Name: u.Hostname()}.Build(),
			Port:     npb.Port_builder{PortNumber: uint32(port)}.Build(),
		}.Build(),
		SupportedHttpMethods: []string{"GET"},
	}.Build())

	action := tpb.PluginAction_builder{
		Name: "oversized_body_action",
		HttpRequest: tpb.HttpAction_builder{
			Method: tpb.HttpAction_GET,
			Uri:    []string{"/"},
			Response: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: 200,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:     &tpb.HttpAction_HttpResponse_Body{},
							Contains: "prefix-match",
						}.Build(),
					},
				}.Build(),
			}.Build(),
		}.Build(),
	}.Build()

	cfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				MaxResponseBodySizeBytes: proto.Int32(32),
			}.Build(),
		}.Build(),
	}.Build())
	runner := NewHTTPActionRunner(cfg)
	if err := runner.Run(t.Context(), service, action, environment.New(cfg)); err != nil {
		t.Errorf("HTTPActionRunner.Run(oversized body) = %v, want nil", err)
	}
}

func TestHTTPActionRunner_AllowsForbiddenPaths(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/quitquitquit" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("terminated"))
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q) failed: %v", ts.URL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) failed: %v", u.Port(), err)
	}

	service := netservice.FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Hostname: npb.Hostname_builder{Name: u.Hostname()}.Build(),
			Port:     npb.Port_builder{PortNumber: uint32(port)}.Build(),
		}.Build(),
		SupportedHttpMethods: []string{"GET"},
	}.Build())

	action := tpb.PluginAction_builder{
		Name: "allow_forbidden_path",
		HttpRequest: tpb.HttpAction_builder{
			Method: tpb.HttpAction_GET,
			Uri:    []string{"/quitquitquit"},
			Response: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: 200,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:     &tpb.HttpAction_HttpResponse_Body{},
							Contains: "terminated",
						}.Build(),
					},
				}.Build(),
			}.Build(),
		}.Build(),
	}.Build()

	goohttp.ResetSharedClient()
	t.Cleanup(goohttp.ResetSharedClient)

	cfg := config.Default()
	runner := NewHTTPActionRunner(cfg)
	if err := runner.Run(t.Context(), service, action, environment.New(cfg)); err != nil {
		t.Errorf("HTTPActionRunner.Run(/quitquitquit) = %v, want nil", err)
	}

	runner2 := NewHTTPActionRunner(cfg)
	c1, err := runner.getHTTPClient(cfg, action.GetHttpRequest())
	if err != nil {
		t.Fatalf("getHTTPClient(1) failed: %v", err)
	}
	c2, err := runner2.getHTTPClient(cfg, action.GetHttpRequest())
	if err != nil {
		t.Fatalf("getHTTPClient(2) failed: %v", err)
	}
	if c1 != c2 {
		t.Errorf("getHTTPClient across runners returned different client instances (%p vs %p), want shared instance", c1, c2)
	}
}

func TestHTTPActionRunner_SkipsUnneededBodyReads(t *testing.T) {
	// Respond with headers promising a 100 KiB body, write 8 KiB, then abruptly close
	// the connection so any full body read fails with io.ErrUnexpectedEOF.
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			t.Error("ResponseWriter does not support Hijacker")
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			t.Errorf("Hijack() failed: %v", err)
			return
		}
		defer conn.Close()

		statusLine := "HTTP/1.1 200 OK\r\n"
		if r.URL.Path == "/mismatch" {
			statusLine = "HTTP/1.1 404 Not Found\r\n"
		}
		_, _ = buf.WriteString(statusLine)
		_, _ = buf.WriteString("X-Status: Ready\r\n")
		_, _ = buf.WriteString("Content-Length: 102400\r\n\r\n")
		_, _ = buf.WriteString(strings.Repeat("X", 8192))
		_ = buf.Flush()
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q) failed: %v", ts.URL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) failed: %v", u.Port(), err)
	}

	service := netservice.FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Hostname: npb.Hostname_builder{Name: u.Hostname()}.Build(),
			Port:     npb.Port_builder{PortNumber: uint32(port)}.Build(),
		}.Build(),
		SupportedHttpMethods: []string{"GET"},
	}.Build())

	tests := []struct {
		name           string
		action         *tpb.PluginAction
		wantErr        error
		wantErrContain string
	}{
		{
			name: "when_status_code_mismatches_skips_body_read",
			action: tpb.PluginAction_builder{
				Name: "status_mismatch_action",
				HttpRequest: tpb.HttpAction_builder{
					Method: tpb.HttpAction_GET,
					Uri:    []string{"/mismatch"},
					Response: tpb.HttpAction_HttpResponse_builder{
						HttpStatus: http.StatusOK,
						ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
							Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
								tpb.HttpAction_HttpResponse_Expectation_builder{
									Body:     tpb.HttpAction_HttpResponse_Body_builder{}.Build(),
									Contains: "never_read",
								}.Build(),
							},
						}.Build(),
					}.Build(),
				}.Build(),
			}.Build(),
			wantErr:        ErrActionFailed,
			wantErrContain: "response code mismatch",
		},
		{
			name: "when_only_headers_are_inspected_skips_full_body_read",
			action: tpb.PluginAction_builder{
				Name: "header_only_action",
				HttpRequest: tpb.HttpAction_builder{
					Method: tpb.HttpAction_GET,
					Uri:    []string{"/header-only"},
					Response: tpb.HttpAction_HttpResponse_builder{
						HttpStatus: http.StatusOK,
						ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
							Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
								tpb.HttpAction_HttpResponse_Expectation_builder{
									Header:   tpb.HttpAction_HttpResponse_Header_builder{Name: "X-Status"}.Build(),
									Contains: "Ready",
								}.Build(),
							},
						}.Build(),
					}.Build(),
				}.Build(),
			}.Build(),
		},
		{
			name: "when_only_header_regexp_is_inspected_skips_full_body_read",
			action: tpb.PluginAction_builder{
				Name: "header_regexp_only_action",
				HttpRequest: tpb.HttpAction_builder{
					Method: tpb.HttpAction_GET,
					Uri:    []string{"/header-only"},
					Response: tpb.HttpAction_HttpResponse_builder{
						HttpStatus: http.StatusOK,
						ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
							Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
								tpb.HttpAction_HttpResponse_Expectation_builder{
									Header: tpb.HttpAction_HttpResponse_Header_builder{Name: "X-Status"}.Build(),
									Regexp: "^Ready$",
								}.Build(),
							},
						}.Build(),
					}.Build(),
				}.Build(),
			}.Build(),
		},
	}

	cfg := config.Default()
	runner := NewHTTPActionRunner(cfg)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := runner.Run(t.Context(), service, tc.action, environment.New(cfg))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Run() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErrContain != "" && !strings.Contains(err.Error(), tc.wantErrContain) {
				t.Errorf("Run() error = %q, want substring %q", err.Error(), tc.wantErrContain)
			}
		})
	}
}

func TestHTTPActionRunner_RegexpExpectations(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/BODY":
			w.Header().Set("X-Status", "Ready-123")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "version=1.2.3 alpha\ntoken: abc_987")
		case "/MULTI_HEADER":
			w.Header().Add("Set-Cookie", "AUTH_SESSION_ID=session123; Path=/")
			w.Header().Add("Set-Cookie", "KC_RESTART=restart456; Path=/")
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "ok")
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("url.Parse(%q) failed: %v", ts.URL, err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) failed: %v", u.Port(), err)
	}

	service := netservice.FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Hostname: npb.Hostname_builder{Name: u.Hostname()}.Build(),
			Port:     npb.Port_builder{PortNumber: uint32(port)}.Build(),
		}.Build(),
		SupportedHttpMethods: []string{"GET"},
	}.Build())

	cfg := config.Default()
	runner := NewHTTPActionRunner(cfg)

	tests := []struct {
		name    string
		uri     string
		resp    *tpb.HttpAction_HttpResponse
		envVars map[string]string
		wantErr error
	}{
		{
			name: "when_body_regexp_matches_returns_nil",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `version=\d+\.\d+\.\d+`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name: "when_body_regexp_does_not_match_returns_action_failed",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `version=9\.\d+`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrActionFailed,
		},
		{
			name: "when_expect_all_mixes_contains_and_regexp_returns_nil",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:     &tpb.HttpAction_HttpResponse_Body{},
							Contains: "alpha",
						}.Build(),
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `token:\s+abc_\d+`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name: "when_expect_any_regexp_matches_second_condition_returns_nil",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAny: tpb.HttpAction_HttpResponse_ExpectAny_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `^missing$`,
						}.Build(),
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `abc_\d{3}`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name: "when_expect_any_regexp_matches_neither_returns_action_failed",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAny: tpb.HttpAction_HttpResponse_ExpectAny_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `nope1`,
						}.Build(),
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `nope2`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrActionFailed,
		},
		{
			name: "when_header_regexp_matches_returns_nil",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Header: tpb.HttpAction_HttpResponse_Header_builder{Name: "X-Status"}.Build(),
							Regexp: `^Ready-\d+$`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name: "when_header_regexp_does_not_match_returns_action_failed",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Header: tpb.HttpAction_HttpResponse_Header_builder{Name: "X-Status"}.Build(),
							Regexp: `^Ready-[a-z]+$`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrActionFailed,
		},
		{
			name: "when_multi_valued_header_regexp_matches_later_value_returns_nil",
			uri:  "/MULTI_HEADER",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Header: tpb.HttpAction_HttpResponse_Header_builder{Name: "Set-Cookie"}.Build(),
							Regexp: `KC_RESTART=restart\d+`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name: "when_missing_header_with_wildcard_regexp_returns_action_failed",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Header: tpb.HttpAction_HttpResponse_Header_builder{Name: "X-Does-Not-Exist"}.Build(),
							Regexp: `.*`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrActionFailed,
		},
		{
			name: "when_regexp_uses_environment_variable_matches_substituted_pattern",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `token:\s+{{ token_prefix }}_\d+`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			envVars: map[string]string{"token_prefix": "abc"},
		},
		{
			name: "when_variable_templated_regexp_fails_compile_returns_action_failed",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `token:\s+{{ bad_regex }}`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			envVars: map[string]string{"bad_regex": "[unclosed"},
			wantErr: ErrActionFailed,
		},
		{
			name: "when_expect_any_skips_variable_regexp_compile_failure_and_matches_next",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAny: tpb.HttpAction_HttpResponse_ExpectAny_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `{{ bad_regex }}`,
						}.Build(),
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `version=\d+\.\d+\.\d+`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			envVars: map[string]string{"bad_regex": "[unclosed"},
		},
		{
			name: "when_invalid_regexp_returns_invalid_action",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `[unclosed`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrInvalidAction,
		},
		{
			name: "when_invalid_regexp_inside_expect_any_returns_invalid_action",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAny: tpb.HttpAction_HttpResponse_ExpectAny_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `does_not_match`,
						}.Build(),
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:   &tpb.HttpAction_HttpResponse_Body{},
							Regexp: `[unclosed`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrInvalidAction,
		},
		{
			name: "when_both_contains_and_regexp_are_set_returns_invalid_action",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Body:     &tpb.HttpAction_HttpResponse_Body{},
							Contains: "version",
							Regexp:   `version=\d+`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrInvalidAction,
		},
		{
			name: "when_expectation_has_regexp_without_body_or_header_returns_invalid_action",
			uri:  "/BODY",
			resp: tpb.HttpAction_HttpResponse_builder{
				HttpStatus: http.StatusOK,
				ExpectAll: tpb.HttpAction_HttpResponse_ExpectAll_builder{
					Conditions: []*tpb.HttpAction_HttpResponse_Expectation{
						tpb.HttpAction_HttpResponse_Expectation_builder{
							Regexp: `version`,
						}.Build(),
					},
				}.Build(),
			}.Build(),
			wantErr: ErrInvalidAction,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			env := environment.New(cfg)
			for k, v := range tc.envVars {
				env.Set(k, v)
			}
			action := tpb.PluginAction_builder{
				Name: "regexp_test",
				HttpRequest: tpb.HttpAction_builder{
					Method:   tpb.HttpAction_GET,
					Uri:      []string{tc.uri},
					Response: tc.resp,
				}.Build(),
			}.Build()

			err := runner.Run(t.Context(), service, action, env)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Run() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
