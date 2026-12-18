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

package adkweakcreds

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/common/clients/llm"
	"github.com/google/goonami-scanner/common/testfakes/fakellmagent"
	"github.com/google/goonami-scanner/core/config"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/plugins/detectors/adkweakcreds/cache"
	"google.golang.org/adk/v2/agent"
	"google.golang.org/adk/v2/session"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	bfpb "github.com/google/goonami-scanner/common/bruteforce/bruteforce_config_go_proto"
	lccpb "github.com/google/goonami-scanner/common/clients/llm/llm_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

type mockServerHTTP struct{}

func (m *mockServerHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/csrf":
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte(`<html><input name="csrf" value="token123"></html>`))
	case "/login":
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		body := string(b)
		query := r.URL.Query()

		user := query.Get("user")
		pass := query.Get("pass")
		csrf := query.Get("csrf")

		if strings.Contains(body, "user=admin") {
			user = "admin"
		} else if strings.Contains(body, "user=root") {
			user = "root"
		}

		if strings.Contains(body, "pass=password") {
			pass = "password"
		} else if strings.Contains(body, "pass=toor") {
			pass = "toor"
		}

		if strings.Contains(body, "csrf=token123") {
			csrf = "token123"
		}

		validCreds := (user == "admin" && pass == "password") || (user == "root" && pass == "toor")
		csrfRequired := strings.Contains(body, "csrf=") || query.Has("csrf")
		csrfValid := !csrfRequired || csrf == "token123"

		if validCreds && csrfValid {
			w.Write([]byte("success"))
		} else {
			w.Write([]byte("error"))
		}
	case "/login_broken_auth":
		b, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		body := string(b)
		query := r.URL.Query()

		user := query.Get("user")
		if strings.Contains(body, "user=admin") {
			user = "admin"
		}

		// Broken auth: If the user is admin, any password works.
		// If the user is not admin (e.g. invalidUsername from verifyStrategy), it fails.
		if user != "admin" {
			w.Write([]byte("error"))
			return
		}
		w.Write([]byte("success"))
	case "/login_always_success":
		w.Write([]byte("success"))
	case "/rate_limited":
		w.WriteHeader(http.StatusTooManyRequests)
		w.Write([]byte("rate limited"))
	case "/fail":
		w.WriteHeader(http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestDetect(t *testing.T) {
	ts := httptest.NewServer(&mockServerHTTP{})
	defer ts.Close()

	host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Failed to parse port number: %v", err)
	}

	service := nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET", "POST"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address: host,
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: uint32(port),
			}.Build(),
		}.Build(),
	}.Build()

	errBuilder := errors.New("builder error")

	tests := []struct {
		name                          string
		testdataFile                  string
		wantErr                       error
		wantFindings                  bool
		expectedValidCredentialsCount int
		customService                 *nspb.NetworkService
	}{
		{
			name:         "when_no_auth_returns_no_findings",
			testdataFile: "no_auth.json",
			wantErr:      nil,
			wantFindings: false,
		},
		{
			name:         "when_valid_credentials_returns_findings",
			testdataFile: "valid_creds.json",
			wantErr:      nil,
			wantFindings: true,
		},
		{
			name:         "when_valid_credentials_with_csrf_returns_findings",
			testdataFile: "valid_creds_csrf.json",
			wantErr:      nil,
			wantFindings: true,
		},
		{
			name:         "when_valid_credentials_get_method_returns_findings",
			testdataFile: "valid_creds_get.json",
			wantErr:      nil,
			wantFindings: true,
		},
		{
			name:         "when_invalid_credentials_returns_no_findings",
			testdataFile: "invalid_creds.json",
			wantErr:      nil,
			wantFindings: false,
		},
		{
			name:         "when_regexp_too_weak_returns_error",
			testdataFile: "weak_regexp.json",
			wantErr:      llm.ErrMaxAttemptsReached,
			wantFindings: false,
		},
		{
			name:         "when_empty_header_name_is_ignored",
			testdataFile: "empty_header_name.json",
			wantErr:      nil,
			wantFindings: true,
		},
		{
			name: "when_non_web_service_returns_no_findings",
			customService: nspb.NetworkService_builder{
				ServiceName: "ssh",
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP_PORT,
					IpAddress: npb.IpAddress_builder{
						Address: "1.2.3.4",
					}.Build(),
					Port: npb.Port_builder{
						PortNumber: 22,
					}.Build(),
				}.Build(),
			}.Build(),
			wantErr:      nil,
			wantFindings: false,
		},
		{
			name:         "when_csrf_request_fails_returns_error",
			testdataFile: "csrf_fail.json",
			wantErr:      llm.ErrMaxAttemptsReached,
			wantFindings: false,
		},
		{
			name: "when_build_web_root_fails_returns_no_findings",
			customService: nspb.NetworkService_builder{
				ServiceName: "http",
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP_PORT,
					// IP address is missing, which should trigger a failure in BuildWebRoot
				}.Build(),
			}.Build(),
			testdataFile: "valid_creds.json",
			wantErr:      nil,
			wantFindings: false,
		},
		{
			name:         "when_login_request_fails_returns_error",
			testdataFile: "login_fail.json",
			wantErr:      llm.ErrMaxAttemptsReached,
			wantFindings: false,
		},
		{
			name:         "when_rate_limited_returns_error",
			testdataFile: "login_rate_limited.json",
			wantErr:      llm.ErrAbort,
			wantFindings: false,
		},
		{
			name:         "when_strategy_quality_negative_validation_fails_returns_error",
			testdataFile: "negative_validation_fail.json",
			wantErr:      llm.ErrMaxAttemptsReached,
			wantFindings: false,
		},
		{
			name:         "when_bruteforce_negative_validation_fails_returns_no_findings",
			testdataFile: "bruteforce_negative_validation_fail.json",
			wantErr:      nil,
			wantFindings: false,
		},
		{
			name:                          "when_exhaustive_credentials_returns_multiple_findings",
			testdataFile:                  "exhaustive_creds.json",
			wantErr:                       nil,
			wantFindings:                  true,
			expectedValidCredentialsCount: 2,
		},
		{
			name:    "when_builder_fails_returns_error",
			wantErr: errBuilder,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cfg := config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Http: cpb.GlobalConfig_Http_builder{
						RetryInitialBackoffSeconds: proto.Int32(0),
					}.Build(),
				}.Build(),
				Clients: cpb.ClientsConfig_builder{
					Llm: lccpb.LlmClientConfig_builder{
						MaxAttempts: proto.Int32(1),
					}.Build(),
				}.Build(),
			}.Build())

			var agentResponse string
			if tc.testdataFile != "" {
				content, err := os.ReadFile(filepath.Join("testdata", tc.testdataFile))
				if err != nil {
					t.Fatalf("Failed to read testdata file %s: %v", tc.testdataFile, err)
				}
				agentResponse = string(content)
			}

			m, _ := New(ctx, cfg)
			module := m.(*Module)
			module.agentBuilder = func(ctx context.Context, config *config.Config, service *netservice.NetworkService) (agent.Agent, error) {
				if errors.Is(tc.wantErr, errBuilder) {
					return nil, errBuilder
				}
				return fakellmagent.NewWithSimpleAnswer(agentResponse), nil
			}
			module.judgeBuilder = func(ctx context.Context, config *config.Config) (agent.Agent, error) {
				return fakellmagent.NewWithSimpleAnswer(`{"authenticated": true}`), nil
			}

			svc := service
			if tc.customService != nil {
				svc = tc.customService
			}

			reports, err := module.Detect(ctx, netservice.FromProto(svc))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Detect() error = %v, want %v", err, tc.wantErr)
			}

			if tc.wantFindings {
				if reports == nil || len(reports.GetDetectionReports()) == 0 {
					t.Errorf("Detect() returned no reports, want some")
				}

				if tc.expectedValidCredentialsCount > 0 {
					extraDetails := reports.GetDetectionReports()[0].GetVulnerability().GetAdditionalDetails()[0].GetTextData().GetText()
					var parsed struct {
						ValidCredentials []*credential `json:"valid_credentials"`
					}
					if err := json.Unmarshal([]byte(extraDetails), &parsed); err != nil {
						t.Fatalf("Failed to parse extraDetails: %v", err)
					}
					if len(parsed.ValidCredentials) != tc.expectedValidCredentialsCount {
						t.Errorf("Detect() returned %d valid credentials, want %d", len(parsed.ValidCredentials), tc.expectedValidCredentialsCount)
					}
				}

				return
			}

			if reports != nil && len(reports.GetDetectionReports()) > 0 {
				t.Errorf("Detect() returned reports, want none")
			}
		})
	}
}

func TestDetect_AgentError(t *testing.T) {
	ctx := t.Context()
	cfg := config.FromProto(cpb.Config_builder{
		Clients: cpb.ClientsConfig_builder{
			Llm: lccpb.LlmClientConfig_builder{
				MaxAttempts: proto.Int32(1),
			}.Build(),
		}.Build(),
	}.Build())
	service := nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address: "127.0.0.1",
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: 80,
			}.Build(),
		}.Build(),
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET", "POST"},
	}.Build()

	m, _ := New(ctx, cfg)
	module := m.(*Module)
	module.agentBuilder = func(ctx context.Context, config *config.Config, service *netservice.NetworkService) (agent.Agent, error) {
		return fakellmagent.NewWithError(errors.New("agent error")), nil
	}

	reports, err := module.Detect(ctx, netservice.FromProto(service))
	if !errors.Is(err, llm.ErrMaxAttemptsReached) {
		t.Errorf("Detect() returned error %v, want %v", err, llm.ErrMaxAttemptsReached)
	}
	if reports != nil && len(reports.GetDetectionReports()) > 0 {
		t.Errorf("Detect() returned reports, want none")
	}
}

func TestDetect_CacheHit(t *testing.T) {
	ts := httptest.NewServer(&mockServerHTTP{})
	defer ts.Close()

	host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	service := nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET", "POST"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address: host,
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: uint32(port),
			}.Build(),
		}.Build(),
	}.Build()

	workDir := t.TempDir()

	cfg := config.FromProto(cpb.Config_builder{
		Clients: cpb.ClientsConfig_builder{
			Llm: lccpb.LlmClientConfig_builder{
				MaxAttempts: proto.Int32(1),
			}.Build(),
		}.Build(),
	}.Build())
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("CreateDirectories() failed: %v", err)
	}

	cacheDir, err := cfg.GetCacheForModule(moduleName)
	if err != nil {
		t.Fatalf("GetCacheForModule() failed: %v", err)
	}

	strategyJSON := `{
  "supports_authentication": true,
  "authentication_details": {
    "login_request": {
      "method": "POST",
      "path": "/login",
      "body": "user=[[username]]&pass=[[password]]",
      "extraction_regex": "(error)",
      "headers": [
        {
          "name": "Content-Type",
          "value": "application/x-www-form-urlencoded"
        }
      ]
    },
    "credentials_to_test": [
      {
        "username": "admin",
        "password": "password"
      }
    ]
  }
}`

	idx := cache.Load(t.Context(), cacheDir)
	if err := idx.Add(t.Context(), cfg, netservice.FromProto(service), "/login", []byte(strategyJSON)); err != nil {
		t.Fatalf("failed to populate cache: %v", err)
	}

	m, _ := New(t.Context(), cfg)
	module := m.(*Module)
	module.agentBuilder = func(ctx context.Context, config *config.Config, service *netservice.NetworkService) (agent.Agent, error) {
		t.Fatal("agent builder should not be called when cache hits")
		return nil, errors.New("should not be called")
	}
	module.judgeBuilder = func(ctx context.Context, config *config.Config) (agent.Agent, error) {
		return fakellmagent.NewWithSimpleAnswer(`{"authenticated": true}`), nil
	}

	reports, err := module.Detect(t.Context(), netservice.FromProto(service))
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}

	if reports == nil || len(reports.GetDetectionReports()) == 0 {
		t.Error("Detect() returned no reports, expected cache-based finding")
	}
}

func TestDetect_CacheMiss_ThenWritesBack(t *testing.T) {
	ts := httptest.NewServer(&mockServerHTTP{})
	defer ts.Close()

	host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	service := nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET", "POST"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address: host,
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: uint32(port),
			}.Build(),
		}.Build(),
	}.Build()

	workDir := t.TempDir()

	cfg := config.FromProto(cpb.Config_builder{
		Clients: cpb.ClientsConfig_builder{
			Llm: lccpb.LlmClientConfig_builder{
				MaxAttempts: proto.Int32(1),
			}.Build(),
		}.Build(),
	}.Build())
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("CreateDirectories() failed: %v", err)
	}

	cacheDir, err := cfg.GetCacheForModule(moduleName)
	if err != nil {
		t.Fatalf("GetCacheForModule() failed: %v", err)
	}

	strategyJSON, err := os.ReadFile(filepath.Join("testdata", "valid_creds.json"))
	if err != nil {
		t.Fatalf("Failed to read testdata: %v", err)
	}

	m, _ := New(t.Context(), cfg)
	module := m.(*Module)
	module.agentBuilder = func(ctx context.Context, config *config.Config, service *netservice.NetworkService) (agent.Agent, error) {
		return fakellmagent.NewWithSimpleAnswer(string(strategyJSON)), nil
	}
	module.judgeBuilder = func(ctx context.Context, config *config.Config) (agent.Agent, error) {
		return fakellmagent.NewWithSimpleAnswer(`{"authenticated": true}`), nil
	}

	reports, err := module.Detect(t.Context(), netservice.FromProto(service))
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}

	if reports == nil || len(reports.GetDetectionReports()) == 0 {
		t.Error("Detect() returned no reports, expected finding")
	}

	loadedIdx := cache.Load(t.Context(), cacheDir)
	if len(loadedIdx.HashToPath) == 0 {
		t.Error("expected cache index to be written, but it's empty")
	}

	cachedStrategy, ok := loadedIdx.FindForService(t.Context(), cfg, netservice.FromProto(service))
	if !ok {
		t.Error("expected cached strategy to be retrievable")
	}
	if string(cachedStrategy) != string(strategyJSON) {
		t.Errorf("cached strategy = %q, want %q", cachedStrategy, strategyJSON)
	}
}

func TestDetect_NoCachePath_SkipsCache(t *testing.T) {
	ts := httptest.NewServer(&mockServerHTTP{})
	defer ts.Close()

	host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	service := nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET", "POST"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address: host,
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: uint32(port),
			}.Build(),
		}.Build(),
	}.Build()

	cfg := config.FromProto(cpb.Config_builder{
		Clients: cpb.ClientsConfig_builder{
			Llm: lccpb.LlmClientConfig_builder{
				MaxAttempts: proto.Int32(1),
			}.Build(),
		}.Build(),
	}.Build())

	strategyJSON, err := os.ReadFile(filepath.Join("testdata", "valid_creds.json"))
	if err != nil {
		t.Fatalf("Failed to read testdata: %v", err)
	}

	agentCalled := false
	m, _ := New(t.Context(), cfg)
	module := m.(*Module)
	module.agentBuilder = func(ctx context.Context, config *config.Config, service *netservice.NetworkService) (agent.Agent, error) {
		agentCalled = true
		return fakellmagent.NewWithSimpleAnswer(string(strategyJSON)), nil
	}
	module.judgeBuilder = func(ctx context.Context, config *config.Config) (agent.Agent, error) {
		return fakellmagent.NewWithSimpleAnswer(`{"authenticated": true}`), nil
	}

	reports, err := module.Detect(t.Context(), netservice.FromProto(service))
	if err != nil {
		t.Fatalf("Detect() error = %v", err)
	}

	if !agentCalled {
		t.Error("expected agent to be called when no cache path is set")
	}

	if reports == nil || len(reports.GetDetectionReports()) == 0 {
		t.Error("Detect() returned no reports, expected finding")
	}
}

func TestDetect_PromptEnrichment(t *testing.T) {
	tests := []struct {
		name       string
		service    *nspb.NetworkService
		wantPrompt string
	}{
		{
			name: "when_service_has_hostname_and_port_prompt_contains_web_root",
			service: nspb.NetworkService_builder{
				ServiceName: "http",
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Hostname: npb.Hostname_builder{Name: "jenkins.example"}.Build(),
					Port:     npb.Port_builder{PortNumber: 8080}.Build(),
				}.Build(),
				SupportedHttpMethods: []string{"GET"},
			}.Build(),
			wantPrompt: "Identify whether the web service at http://jenkins.example:8080 supports authentication and determine the credential testing strategy",
		},
		{
			name: "when_service_has_tls_and_port_prompt_contains_https_web_root",
			service: nspb.NetworkService_builder{
				ServiceName: "http",
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Hostname: npb.Hostname_builder{Name: "example.com"}.Build(),
					Port:     npb.Port_builder{PortNumber: 443}.Build(),
				}.Build(),
				SupportedSslVersions: []string{"TLSv1.3"},
				SupportedHttpMethods: []string{"GET"},
			}.Build(),
			wantPrompt: "Identify whether the web service at https://example.com:443 supports authentication and determine the credential testing strategy",
		},
		{
			name: "when_service_has_no_endpoint_host_prompt_is_generic",
			service: nspb.NetworkService_builder{
				ServiceName: "http",
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Port: npb.Port_builder{PortNumber: 9090}.Build(),
				}.Build(),
				SupportedHttpMethods: []string{"GET"},
			}.Build(),
			wantPrompt: "Identify whether the web service supports authentication and determine the credential testing strategy",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			cfg := config.FromProto(cpb.Config_builder{
				Clients: cpb.ClientsConfig_builder{
					Llm: lccpb.LlmClientConfig_builder{
						MaxAttempts: proto.Int32(1),
					}.Build(),
				}.Build(),
			}.Build())

			var capturedPrompt string
			m, _ := New(ctx, cfg)
			module := m.(*Module)
			module.agentBuilder = func(ctx context.Context, config *config.Config, service *netservice.NetworkService) (agent.Agent, error) {
				return fakellmagent.New(nil, nil).WithOnPrompt(func(prompt string) {
					capturedPrompt = prompt
				}), nil
			}

			_, _ = module.Detect(ctx, netservice.FromProto(tc.service))
			if capturedPrompt != tc.wantPrompt {
				t.Errorf("prompt = %q, want %q", capturedPrompt, tc.wantPrompt)
			}
		})
	}
}

func TestAssertStrategyQuality(t *testing.T) {
	tests := []struct {
		name       string
		statusCode int
		body       string
		strategy   string
		wantErr    error
		wantErrSub string
	}{
		{
			name:       "when_protocol_401_with_regex_match_succeeds",
			statusCode: http.StatusUnauthorized,
			body:       "Unauthorized: Bad Credentials",
			strategy: `{
				"supports_authentication": true,
				"authentication_details": {
					"login_request": {
						"method": "POST",
						"path": "/login",
						"body": "user=[[username]]&pass=[[password]]",
						"extraction_regex": "Bad Credentials"
					},
					"credentials_to_test": [
						{"username": "admin", "password": "password"}
					]
				}
			}`,
			wantErr: nil,
		},
		{
			name:       "when_protocol_401_without_regex_match_fails",
			statusCode: http.StatusUnauthorized,
			body:       "Unauthorized: Bad Credentials",
			strategy: `{
				"supports_authentication": true,
				"authentication_details": {
					"login_request": {
						"method": "POST",
						"path": "/login",
						"body": "user=[[username]]&pass=[[password]]",
						"extraction_regex": "non_matching_pattern"
					},
					"credentials_to_test": [
						{"username": "admin", "password": "password"}
					]
				}
			}`,
			wantErr:    errRegexpTooWeak,
			wantErrSub: `(HTTP 401, response body: "Unauthorized: Bad Credentials")`,
		},
		{
			name: "when_supports_authentication_false_succeeds",
			strategy: `{
				"supports_authentication": false
			}`,
			wantErr: nil,
		},
		{
			name:       "when_rate_limited_aborts_feedback_loop",
			statusCode: http.StatusTooManyRequests,
			strategy: `{
				"supports_authentication": true,
				"authentication_details": {
					"login_request": {
						"method": "POST",
						"path": "/login",
						"body": "user=[[username]]&pass=[[password]]",
						"extraction_regex": "Bad Credentials"
					},
					"credentials_to_test": [
						{"username": "admin", "password": "password"}
					]
				}
			}`,
			wantErr: llm.ErrAbort,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.statusCode)
				w.Write([]byte(tc.body))
			}))
			defer ts.Close()

			host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
			port, _ := strconv.Atoi(portStr)

			service := nspb.NetworkService_builder{
				ServiceName:          "http",
				SupportedHttpMethods: []string{"GET", "POST"},
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP_PORT,
					IpAddress: npb.IpAddress_builder{
						Address: host,
					}.Build(),
					Port: npb.Port_builder{
						PortNumber: uint32(port),
					}.Build(),
				}.Build(),
			}.Build()

			cfg := config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Http: cpb.GlobalConfig_Http_builder{
						RetryInitialBackoffSeconds: proto.Int32(0),
					}.Build(),
				}.Build(),
			}.Build())
			m, _ := New(ctx, cfg)
			mod := m.(*Module)

			err := mod.assertStrategyQuality(ctx, netservice.FromProto(service), tc.strategy)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("assertStrategyQuality() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErrSub != "" && !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Errorf("assertStrategyQuality() error = %q, want substring %q", err.Error(), tc.wantErrSub)
			}
		})
	}
}

func TestClientConfig(t *testing.T) {
	tests := []struct {
		name        string
		cfg         *config.Config
		wantTimeout time.Duration
	}{
		{
			name: "when_llm_timeout_per_request_is_configured_sets_http_options_timeout",
			cfg: config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(15),
					}.Build(),
				}.Build(),
				Clients: cpb.ClientsConfig_builder{
					Llm: lccpb.LlmClientConfig_builder{
						TimeoutPerRequestSeconds: proto.Int32(120),
					}.Build(),
				}.Build(),
			}.Build()),
			wantTimeout: 120 * time.Second,
		},
		{
			name: "when_default_config_sets_default_llm_timeout",
			cfg: config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(15),
					}.Build(),
				}.Build(),
			}.Build()),
			wantTimeout: 240 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := clientConfig(tc.cfg)
			if got.HTTPOptions.Timeout == nil {
				t.Fatalf("clientConfig().HTTPOptions.Timeout = nil, want %v", tc.wantTimeout)
			}
			if *got.HTTPOptions.Timeout != tc.wantTimeout {
				t.Errorf("clientConfig().HTTPOptions.Timeout = %v, want %v", *got.HTTPOptions.Timeout, tc.wantTimeout)
			}
		})
	}
}

func TestBuildJudgeAgent(t *testing.T) {
	t.Setenv("GEMINI_API_KEY", "test-api-key")
	t.Setenv("GOOGLE_API_KEY", "")

	got, err := buildJudgeAgent(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("buildJudgeAgent() unexpected error: %v", err)
	}
	if got.Name() != judgeName {
		t.Errorf("buildJudgeAgent().Name() = %q, want %q", got.Name(), judgeName)
	}
}

func TestAdvisories(t *testing.T) {
	want := []*vulnpb.Vulnerability{
		vulnpb.Vulnerability_builder{
			Title:          "Web-service with weak credentials",
			Severity:       vulnpb.Severity_HIGH,
			Description:    "A web service with weak credentials has been detected. An attacker could guess these credentials and gain access to the service.",
			Recommendation: "Use firewalling to restrict access to the service and use strong credentials and consider using multi-factor authentication.",
			MainId: vulnpb.VulnerabilityId_builder{
				Publisher: "GOOGLE",
				Value:     "GENERIC_AGENTIC_WEAK_CREDENTIALS",
			}.Build(),
		}.Build(),
	}

	tests := []struct {
		name string
	}{
		{
			name: "when_initialized_with_default_config_returns_base_advisory",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}
			mod := m.(*Module)

			got := mod.Advisories()
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Advisories() mismatch (-want +got):\n%s", diff)
			}

			if len(got) > 0 {
				got[0].SetTitle("mutated title")
				second := mod.Advisories()
				if second[0].GetTitle() == "mutated title" {
					t.Errorf("Advisories() returned a mutable reference, expected an isolated clone")
				}
			}
		})
	}
}

func TestDetect_BruteForceTimeout(t *testing.T) {
	strategyJSON := `{
  "supports_authentication": true,
  "authentication_details": {
    "login_request": {
      "method": "POST",
      "path": "/login",
      "body": "user=[[username]]&pass=[[password]]",
      "extraction_regex": "(error)",
      "headers": [
        {
          "name": "Content-Type",
          "value": "application/x-www-form-urlencoded"
        }
      ]
    },
    "credentials_to_test": [
      {"username": "admin", "password": "password"},
      {"username": "slow", "password": "slow"}
    ]
  }
}`

	tests := []struct {
		name               string
		blockInDiscovery   bool
		wantFoundUsernames []string
	}{
		{
			name:               "when_timeout_expires_during_strategy_discovery_returns_brute_force_timeout",
			blockInDiscovery:   true,
			wantFoundUsernames: nil,
		},
		{
			name:               "when_timeout_expires_during_bruteforce_after_confirmed_cred_preserves_finding_and_returns_timeout",
			blockInDiscovery:   false,
			wantFoundUsernames: []string{"admin"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/login" {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				user := r.FormValue("user")
				pass := r.FormValue("pass")
				if user == "slow" {
					<-r.Context().Done()
					return
				}
				if user == "admin" && pass == "password" {
					_, _ = w.Write([]byte("success"))
					return
				}
				_, _ = w.Write([]byte("error"))
			}))
			defer ts.Close()

			host, portStr, _ := net.SplitHostPort(ts.Listener.Addr().String())
			port, err := strconv.Atoi(portStr)
			if err != nil {
				t.Fatalf("strconv.Atoi(%q) unexpected error: %v", portStr, err)
			}

			webService := nspb.NetworkService_builder{
				ServiceName:          "http",
				SupportedHttpMethods: []string{"GET", "POST"},
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Type:      npb.NetworkEndpoint_IP_PORT,
					IpAddress: npb.IpAddress_builder{Address: host}.Build(),
					Port:      npb.Port_builder{PortNumber: uint32(port)}.Build(),
				}.Build(),
			}.Build()

			nonWebService := nspb.NetworkService_builder{
				ServiceName: "ssh",
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Type:      npb.NetworkEndpoint_IP_PORT,
					IpAddress: npb.IpAddress_builder{Address: host}.Build(),
					Port:      npb.Port_builder{PortNumber: 22}.Build(),
				}.Build(),
			}.Build()

			cfg := config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Http: cpb.GlobalConfig_Http_builder{
						RetryInitialBackoffSeconds: new(int32(0)),
					}.Build(),
				}.Build(),
				Clients: cpb.ClientsConfig_builder{
					Llm: lccpb.LlmClientConfig_builder{
						MaxAttempts: new(int32(3)),
					}.Build(),
				}.Build(),
				Plugins: cpb.PluginsConfig_builder{
					Bruteforce: bfpb.BruteForceConfig_builder{
						TimeoutSeconds: new(int32(1)),
					}.Build(),
				}.Build(),
			}.Build())
			t.Cleanup(func() { _ = cfg.Close(context.Background()) })

			m, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := m.(*Module)
			var agentCalls int
			mod.agentBuilder = func(ctx context.Context, config *config.Config, service *netservice.NetworkService) (agent.Agent, error) {
				agentCalls++
				if tc.blockInDiscovery {
					return fakellmagent.NewWithFunc(func(ic agent.InvocationContext) (*session.Event, error) {
						<-ic.Done()
						return nil, ic.Err()
					}), nil
				}
				return fakellmagent.NewWithSimpleAnswer(strategyJSON), nil
			}
			mod.judgeBuilder = func(ctx context.Context, config *config.Config) (agent.Agent, error) {
				return fakellmagent.NewWithSimpleAnswer(`{"authenticated": true}`), nil
			}

			reports, err := mod.Detect(t.Context(), netservice.FromProto(webService))
			if !errors.Is(err, config.ErrBruteForceTimeout) {
				t.Fatalf("Detect(webService) error = %v, want errors.Is(_, config.ErrBruteForceTimeout) = true", err)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("Detect(webService) error = %v, want errors.Is(_, context.DeadlineExceeded) = true", err)
			}

			if len(tc.wantFoundUsernames) == 0 {
				if reports != nil && len(reports.GetDetectionReports()) > 0 {
					t.Errorf("Detect(webService) returned reports %v, want none", reports)
				}
			} else {
				if len(reports.GetDetectionReports()) != 1 {
					t.Fatalf("len(Detect(webService).GetDetectionReports()) = %d, want 1", len(reports.GetDetectionReports()))
				}
				extraDetails := reports.GetDetectionReports()[0].GetVulnerability().GetAdditionalDetails()[0].GetTextData().GetText()
				var parsed finding
				if err := json.Unmarshal([]byte(extraDetails), &parsed); err != nil {
					t.Fatalf("json.Unmarshal(%q) unexpected error: %v", extraDetails, err)
				}
				var gotUsers []string
				for _, c := range parsed.ValidCredentials {
					gotUsers = append(gotUsers, c.Username)
				}
				if diff := cmp.Diff(tc.wantFoundUsernames, gotUsers); diff != "" {
					t.Errorf("ValidCredentials usernames mismatch (-want +got):\n%s", diff)
				}
			}

			// Once exhausted, another web service fails immediately without calling the discovery agent,
			// while a non-web service still returns (nil, nil).
			callsBeforeSecond := agentCalls
			secondReports, err := mod.Detect(t.Context(), netservice.FromProto(webService))
			if !errors.Is(err, config.ErrBruteForceTimeout) || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("second Detect(webService) error = %v, want ErrBruteForceTimeout + DeadlineExceeded", err)
			}
			if secondReports != nil {
				t.Errorf("second Detect(webService) reports = %v, want nil", secondReports)
			}
			if agentCalls != callsBeforeSecond {
				t.Errorf("agentCalls after budget exhaustion = %d, want %d (no discovery call)", agentCalls, callsBeforeSecond)
			}

			nonWebReports, err := mod.Detect(t.Context(), netservice.FromProto(nonWebService))
			if err != nil || nonWebReports != nil {
				t.Errorf("Detect(nonWebService) = (%v, %v), want (nil, nil)", nonWebReports, err)
			}
		})
	}
}

func TestModule_PluginTimeout(t *testing.T) {
	tests := []struct {
		name   string
		bfCfg  *bfpb.BruteForceConfig
		want   time.Duration
		wantOK bool
	}{
		{
			name:   "when_bruteforce_timeout_not_configured_returns_false",
			want:   0,
			wantOK: false,
		},
		{
			name: "when_bruteforce_timeout_configured_returns_duration",
			bfCfg: bfpb.BruteForceConfig_builder{
				TimeoutSeconds: new(int32(1200)),
			}.Build(),
			want:   20 * time.Minute,
			wantOK: true,
		},
		{
			name: "when_bruteforce_timeout_zero_returns_zero_and_true",
			bfCfg: bfpb.BruteForceConfig_builder{
				TimeoutSeconds: new(int32(0)),
			}.Build(),
			want:   0,
			wantOK: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfgProto := &cpb.Config{}
			if tc.bfCfg != nil {
				cfgProto.SetPlugins(cpb.PluginsConfig_builder{
					Bruteforce: tc.bfCfg,
				}.Build())
			}
			cfg := config.FromProto(cfgProto)
			detector, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod, ok := detector.(*Module)
			if !ok {
				t.Fatalf("New() returned %T, want *Module", detector)
			}

			got, gotOK := mod.PluginTimeout()
			if got != tc.want || gotOK != tc.wantOK {
				t.Errorf("mod.PluginTimeout() = (%v, %t), want (%v, %t)", got, gotOK, tc.want, tc.wantOK)
			}
		})
	}
}
