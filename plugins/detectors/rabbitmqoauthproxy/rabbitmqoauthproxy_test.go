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

// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rabbitmqoauthproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"github.com/google/goonami-scanner/core/net/netservice"
	"google.golang.org/protobuf/testing/protocmp"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

var fixedTestNow = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func buildTestJWT(t *testing.T, header map[string]any, claims map[string]any, sig []byte) string {
	t.Helper()
	hBytes, err := json.Marshal(header)
	if err != nil {
		t.Fatalf("json.Marshal(header) failed: %v", err)
	}
	cBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatalf("json.Marshal(claims) failed: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(hBytes) + "." +
		base64.RawURLEncoding.EncodeToString(cBytes) + "." +
		base64.RawURLEncoding.EncodeToString(sig)
}

func validTestJWT(t *testing.T) string {
	t.Helper()
	return buildTestJWT(
		t,
		map[string]any{"alg": "RS256", "typ": "JWT"},
		map[string]any{
			"iss":       "https://idp.example/realms/rabbitmq",
			"aud":       "rabbitmq",
			"sub":       "service-account-rabbitmq-mgmt-client",
			"client_id": "rabbitmq-mgmt-client",
			"scope":     "rabbitmq.tag:administrator",
			"exp":       1893456000,
		},
		bytes.Repeat([]byte{0x42}, 32),
	)
}

func newWebServiceForTest(t *testing.T, ts *httptest.Server, appRoot string) *netservice.NetworkService {
	t.Helper()
	host, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) failed: %v", ts.Listener.Addr().String(), err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) failed: %v", portStr, err)
	}
	builder := nspb.NetworkService_builder{
		ServiceName:          "custom-port-service",
		SupportedHttpMethods: []string{"GET"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address:       host,
				AddressFamily: npb.AddressFamily_IPV4,
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: uint32(port),
			}.Build(),
		}.Build(),
	}
	if appRoot != "" {
		builder.ServiceContext = nspb.ServiceContext_builder{
			WebServiceContext: nspb.WebServiceContext_builder{
				ApplicationRoot: appRoot,
			}.Build(),
		}.Build()
	}
	return netservice.FromProto(builder.Build())
}

func TestRegistrationAndAdvisories(t *testing.T) {
	ctx := t.Context()
	cfg := config.Default()

	allDetectors, err := module.AllDetectors(ctx, cfg)
	if err != nil {
		t.Fatalf("module.AllDetectors() error = %v", err)
	}
	found := false
	for _, det := range allDetectors {
		if det.Name() == moduleName {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("detector %q not registered in module.AllDetectors()", moduleName)
	}

	det, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	det.(*Module).nowFn = func() time.Time { return fixedTestNow }
	got := det.Advisories()
	want := []*vpb.Vulnerability{baseVulnerability()}
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("Advisories() diff (-want +got):\n%s", diff)
	}
}

func TestDetect_ServiceEligibilityAndContextErrors(t *testing.T) {
	ctx := t.Context()
	cfg := config.FromProto(&cpb.Config{})
	det, err := New(ctx, cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	det.(*Module).nowFn = func() time.Time { return fixedTestNow }

	testCases := []struct {
		name    string
		service *nspb.NetworkService
	}{
		{
			name: "when_non_web_service_returns_nil",
			service: nspb.NetworkService_builder{
				ServiceName: "amqp",
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP_PORT,
					IpAddress: npb.IpAddress_builder{
						Address:       "127.0.0.1",
						AddressFamily: npb.AddressFamily_IPV4,
					}.Build(),
					Port: npb.Port_builder{PortNumber: 5672}.Build(),
				}.Build(),
			}.Build(),
		},
		{
			name: "when_missing_endpoint_returns_nil",
			service: nspb.NetworkService_builder{
				ServiceName:          "http",
				SupportedHttpMethods: []string{"GET"},
			}.Build(),
		},
		{
			name: "when_endpoint_missing_ip_returns_nil",
			service: nspb.NetworkService_builder{
				ServiceName:          "http",
				SupportedHttpMethods: []string{"GET"},
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP,
				}.Build(),
			}.Build(),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			reports, err := det.Detect(ctx, netservice.FromProto(tc.service))
			if err != nil || reports != nil {
				t.Errorf("Detect() = (%v, %v), want (nil, nil)", reports, err)
			}
		})
	}

	validWebSvc := nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				Address:       "127.0.0.1",
				AddressFamily: npb.AddressFamily_IPV4,
			}.Build(),
			Port: npb.Port_builder{PortNumber: 15672}.Build(),
		}.Build(),
	}.Build()

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := det.Detect(canceledCtx, netservice.FromProto(validWebSvc)); !errors.Is(err, context.Canceled) {
		t.Errorf("Detect(canceledCtx) error = %v, want context.Canceled", err)
	}

	badDet, err := New(ctx, nil)
	if err != nil {
		t.Fatalf("New(nil) error = %v", err)
	}
	if _, err := badDet.Detect(ctx, netservice.FromProto(validWebSvc)); err == nil {
		t.Error("Detect() with nil config = nil error, want non-nil error")
	}
}

func TestDetect_VulnerableAndPatchedScenarios(t *testing.T) {
	jwtToken := validTestJWT(t)

	testCases := []struct {
		name             string
		appRoot          string
		handler          func(t *testing.T) (http.HandlerFunc, func(t *testing.T))
		wantVulnerable   bool
		wantReport       func(svc *netservice.NetworkService, baseURL string) *dpb.DetectionReportList
		wantEvidence     func(baseURL string) *mintedTokenEvidence
		wantTextContains []string
	}{
		{
			name: "when_vulnerable_broker_mints_jwt_and_whoami_succeeds_returns_finding",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var tokenReqBody string
				var sawUnclosedReq atomic.Bool
				return func(w http.ResponseWriter, r *http.Request) {
						if !r.Close {
							sawUnclosedReq.Store(true)
						}
						w.Header().Set("Content-Type", "application/json")
						switch {
						case r.Method == http.MethodGet && r.URL.Path == "/js/oidc-oauth/bootstrap.js":
							w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
							_, _ = io.WriteString(w, `import {set_oauth_settings} from './helper.js';`+
								`set_oauth_settings({"oauth_enabled":true,"oauth_resource_servers":`+
								`{"rabbitmq":{"id":"rabbitmq","use_token_endpoint_proxy":true}},`+
								`"oauth_client_id":"rabbitmq-mgmt-client",`+
								`"oauth_scopes":"openid profile rabbitmq.tag:administrator"});`)
						case r.Method == http.MethodPost && r.URL.Path == "/js/oidc-oauth/token-endpoint/rabbitmq":
							b, _ := io.ReadAll(r.Body)
							tokenReqBody = string(b)
							_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`","token_type":"Bearer","expires_in":300}`)
						case r.Method == http.MethodGet && r.URL.Path == "/api/whoami":
							if r.Header.Get("Authorization") != "Bearer "+jwtToken {
								w.WriteHeader(http.StatusUnauthorized)
								_, _ = io.WriteString(w, `{"error":"not_authorized"}`)
								return
							}
							_, _ = io.WriteString(w, `{"name":"svc-admin\n`+"`"+`@\"role","tags":["administrator", "monitoring\n@x"]}`)
						default:
							w.WriteHeader(http.StatusNotFound)
							_, _ = io.WriteString(w, `{"error":"not_found"}`)
						}
					}, func(t *testing.T) {
						if sawUnclosedReq.Load() {
							t.Error("expected req.Close = true on all detector HTTP requests")
						}
						if tokenReqBody != "client_id=rabbitmq-mgmt-client&grant_type=client_credentials" {
							t.Errorf("unexpected initial token request body: %q", tokenReqBody)
						}
					}
			},
			wantVulnerable: true,
			wantReport: func(svc *netservice.NetworkService, baseURL string) *dpb.DetectionReportList {
				detail := fmt.Sprintf(
					`Unauthenticated OAuth2 client_credentials token minted via %s/js/oidc-oauth/token-endpoint/rabbitmq `+
						`(bootstrap %s/js/oidc-oauth/bootstrap.js, resource_server_id="rabbitmq", `+
						`oauth_client_id="rabbitmq-mgmt-client", jws_alg="RS256", `+
						`subject="service-account-rabbitmq-mgmt-client", `+
						`/api/whoami authenticated as "svc-admin role" with tags=["administrator", "monitoring x"])`,
					baseURL, baseURL,
				)
				return dpb.DetectionReportList_builder{
					DetectionReports: []*dpb.DetectionReport{
						dpb.DetectionReport_builder{
							TargetInfo: rpb.TargetInfo_builder{
								NetworkEndpoints: []*npb.NetworkEndpoint{
									svc.Proto().GetNetworkEndpoint(),
								},
							}.Build(),
							NetworkService:  svc.Proto(),
							DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
							Vulnerability: vpb.Vulnerability_builder{
								MainId: vpb.VulnerabilityId_builder{
									Publisher: "GOOGLE",
									Value:     "GHSA-cfvg-5q96-8mhm",
								}.Build(),
								RelatedId: []*vpb.VulnerabilityId{
									vpb.VulnerabilityId_builder{
										Publisher: "GHSA",
										Value:     "GHSA-cfvg-5q96-8mhm",
									}.Build(),
								},
								Severity: vpb.Severity_CRITICAL,
								Title:    "RabbitMQ Management Plugin OAuth2 Token Proxy Authentication Bypass (GHSA-cfvg-5q96-8mhm)",
								Description: "The RabbitMQ Management Plugin exposes an unauthenticated OAuth2 token proxy " +
									"endpoint (/js/oidc-oauth/token-endpoint/:id) that omits caller authorization and " +
									"grant_type validation when a confidential OAuth2 client secret " +
									"(management.oauth_client_secret) is configured. An unauthenticated attacker can read " +
									"/js/oidc-oauth/bootstrap.js to obtain the configured resource server ID and OAuth2 " +
									"client ID, then submit a client_credentials token request to the proxy endpoint, " +
									"causing RabbitMQ to inject its stored confidential client secret and mint a valid " +
									"signed OAuth2 access token from the identity provider.",
								Recommendation: "Upgrade RabbitMQ to version 4.2.13, 4.3.8, 4.4.1, or later, which restricts " +
									"the OAuth2 token proxy endpoint strictly to authorization_code and refresh_token grant " +
									"types. As an immediate workaround, remove management.oauth_client_secret or restrict " +
									"network access to the RabbitMQ Management HTTP listener.",
								AdditionalDetails: []*vpb.AdditionalDetail{
									vpb.AdditionalDetail_builder{
										TextData: vpb.TextData_builder{
											Text: detail,
										}.Build(),
									}.Build(),
								},
							}.Build(),
						}.Build(),
					},
				}.Build()
			},
			wantTextContains: []string{
				`resource_server_id="rabbitmq"`,
				`oauth_client_id="rabbitmq-mgmt-client"`,
				`/api/whoami authenticated as "svc-admin role"`,
				`with tags=["administrator", "monitoring x"]`,
			},
		},
		{
			name: "when_idp_requires_explicit_scope_retries_with_filtered_scopes_and_returns_finding",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var bodies []string
				var mu sync.Mutex
				return func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						switch {
						case r.Method == http.MethodGet && r.URL.Path == "/js/oidc-oauth/bootstrap.js":
							w.Header().Set("Content-Type", "text/javascript")
							_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,`+
								`"oauth_client_id":"entra-client","oauth_scopes":"openid profile api://rabbitmq/.default"});`)
						case r.Method == http.MethodPost && r.URL.Path == "/js/oidc-oauth/token-endpoint/rabbitmq":
							b, _ := io.ReadAll(r.Body)
							mu.Lock()
							bodies = append(bodies, string(b))
							mu.Unlock()
							if !strings.Contains(string(b), "scope=") {
								w.WriteHeader(http.StatusBadRequest)
								_, _ = io.WriteString(w, `{"error":"invalid_scope"}`)
								return
							}
							_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`","token_type":"bearer"}`)
						default:
							w.WriteHeader(http.StatusUnauthorized)
							_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
						}
					}, func(t *testing.T) {
						if len(bodies) != 2 {
							t.Fatalf("expected 2 token POST attempts, got %d: %v", len(bodies), bodies)
						}
						if !strings.Contains(bodies[1], "scope=api%3A%2F%2Frabbitmq%2F.default") {
							t.Errorf("expected filtered resource scope in second POST, got %q", bodies[1])
						}
					}
			},
			wantVulnerable: true,
			wantEvidence: func(baseURL string) *mintedTokenEvidence {
				return &mintedTokenEvidence{
					discoveryURL:     baseURL + "/js/oidc-oauth/bootstrap.js",
					tokenEndpointURL: baseURL + "/js/oidc-oauth/token-endpoint/rabbitmq",
					resourceID:       "rabbitmq",
					clientID:         "entra-client",
					jwtAlg:           "RS256",
					jwtSubject:       "service-account-rabbitmq-mgmt-client",
					whoamiVerified:   false,
				}
			},
			wantTextContains: []string{`/api/whoami not confirmed`},
		},
		{
			name: "when_multiple_resource_servers_skips_public_and_disabled_and_continues_after_unsupported_grant_type",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var cFailingHits atomic.Int32
				var dotSegmentHits atomic.Int32
				return func(w http.ResponseWriter, r *http.Request) {
						w.Header().Set("Content-Type", "application/json")
						switch {
						case r.Method == http.MethodGet && r.URL.Path == "/js/oidc-oauth/bootstrap.js":
							_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,`+
								`"oauth_resource_servers":{`+
								`"0-dot":{"id":"..","oauth_client_id":"c-dot","use_token_endpoint_proxy":true},`+
								`"a-disabled":{"id":"a-disabled","disabled":true,"oauth_client_id":"c0","use_token_endpoint_proxy":true},`+
								`"b-public":{"id":"b-public","oauth_client_id":"c1","use_token_endpoint_proxy":false},`+
								`"c-failing":{"id":"c-failing","oauth_client_id":"c2","oauth_scopes":"api://c2","use_token_endpoint_proxy":true},`+
								`"c-failing-dup":{"id":"c-failing","oauth_client_id":"c2","oauth_scopes":"api://c2","use_token_endpoint_proxy":true},`+
								`"d-vuln/prod":{"client_id":"c3","scopes":"api://c3","use_token_endpoint_proxy":true}}});`)
						case r.Method == http.MethodPost && (r.URL.Path == "/js/oidc-oauth/" || r.URL.Path == "/js/oidc-oauth"):
							dotSegmentHits.Add(1)
							w.WriteHeader(http.StatusBadRequest)
						case r.Method == http.MethodPost && r.URL.Path == "/js/oidc-oauth/token-endpoint/c-failing":
							cFailingHits.Add(1)
							w.WriteHeader(http.StatusBadRequest)
							_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
						case r.Method == http.MethodPost && r.URL.EscapedPath() == "/js/oidc-oauth/token-endpoint/d-vuln%2Fprod":
							_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`","token_type":"Bearer"}`)
						default:
							w.WriteHeader(http.StatusNotFound)
							_, _ = io.WriteString(w, `{"error":"not_found"}`)
						}
					}, func(t *testing.T) {
						if dotSegmentHits.Load() != 0 {
							t.Errorf("dot-segment resourceID was probed %d times, want 0", dotSegmentHits.Load())
						}
						if cFailingHits.Load() != 1 {
							t.Errorf("expected deduplicated c-failing to be probed once, got %d", cFailingHits.Load())
						}
					}
			},
			wantVulnerable: true,
			wantEvidence: func(baseURL string) *mintedTokenEvidence {
				return &mintedTokenEvidence{
					discoveryURL:     baseURL + "/js/oidc-oauth/bootstrap.js",
					tokenEndpointURL: baseURL + "/js/oidc-oauth/token-endpoint/d-vuln%2Fprod",
					resourceID:       "d-vuln/prod",
					clientID:         "c3",
					jwtAlg:           "RS256",
					jwtSubject:       "service-account-rabbitmq-mgmt-client",
					whoamiVerified:   false,
				}
			},
			wantTextContains: []string{`resource_server_id="d-vuln/prod"`},
		},
		{
			name: "when_legacy_js_vars_bootstrap_returns_finding",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				return func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/json")
					switch {
					case r.Method == http.MethodGet && r.URL.Path == "/js/oidc-oauth/bootstrap.js":
						_, _ = io.WriteString(w, `var oauth_enabled = true; var oauth_client_id = "legacy-client"; var oauth_resource_id = "rmq-legacy";`)
					case r.Method == http.MethodPost && r.URL.Path == "/js/oidc-oauth/token-endpoint/rmq-legacy":
						_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`"}`)
					default:
						w.WriteHeader(http.StatusNotFound)
						_, _ = io.WriteString(w, `{"error":"not_found"}`)
					}
				}, nil
			},
			wantVulnerable: true,
			wantEvidence: func(baseURL string) *mintedTokenEvidence {
				return &mintedTokenEvidence{
					discoveryURL:     baseURL + "/js/oidc-oauth/bootstrap.js",
					tokenEndpointURL: baseURL + "/js/oidc-oauth/token-endpoint/rmq-legacy",
					resourceID:       "rmq-legacy",
					clientID:         "legacy-client",
					jwtAlg:           "RS256",
					jwtSubject:       "service-account-rabbitmq-mgmt-client",
					whoamiVerified:   false,
				}
			},
			wantTextContains: []string{`resource_server_id="rmq-legacy"`},
		},
		{
			name:    "when_application_root_returns_404_falls_back_to_web_root_in_order",
			appRoot: "/wrong/",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var paths []string
				var mu sync.Mutex
				return func(w http.ResponseWriter, r *http.Request) {
						mu.Lock()
						paths = append(paths, r.URL.Path)
						mu.Unlock()
						w.Header().Set("Content-Type", "application/json")
						switch r.URL.Path {
						case "/js/oidc-oauth/bootstrap.js":
							_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1"});`)
						case "/js/oidc-oauth/token-endpoint/rabbitmq":
							_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`","token_type":"Bearer"}`)
						default:
							w.WriteHeader(http.StatusNotFound)
							_, _ = io.WriteString(w, `{"error":"not_found"}`)
						}
					}, func(t *testing.T) {
						if len(paths) < 2 || paths[0] != "/wrong/js/oidc-oauth/bootstrap.js" || paths[1] != "/js/oidc-oauth/bootstrap.js" {
							t.Errorf("unexpected request order: %v", paths)
						}
					}
			},
			wantVulnerable: true,
			wantEvidence: func(baseURL string) *mintedTokenEvidence {
				return &mintedTokenEvidence{
					discoveryURL:     baseURL + "/js/oidc-oauth/bootstrap.js",
					tokenEndpointURL: baseURL + "/js/oidc-oauth/token-endpoint/rabbitmq",
					resourceID:       "rabbitmq",
					clientID:         "c1",
					jwtAlg:           "RS256",
					jwtSubject:       "service-account-rabbitmq-mgmt-client",
					whoamiVerified:   false,
				}
			},
		},
		{
			name:    "when_patched_broker_found_at_application_root_does_not_fall_back_to_web_root",
			appRoot: "/prefix/",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var reqCount atomic.Int32
				return func(w http.ResponseWriter, r *http.Request) {
						reqCount.Add(1)
						w.Header().Set("Content-Type", "application/json")
						switch r.URL.Path {
						case "/prefix/js/oidc-oauth/bootstrap.js", "/js/oidc-oauth/bootstrap.js":
							_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1","oauth_scopes":"openid"});`)
						default:
							w.WriteHeader(http.StatusBadRequest)
							_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
						}
					}, func(t *testing.T) {
						if reqCount.Load() != 2 {
							t.Errorf("expected exactly 2 requests without fallback to /, got %d", reqCount.Load())
						}
					}
			},
			wantVulnerable: false,
		},
		{
			name:    "when_transport_error_at_application_root_aborts_immediately_without_fallback",
			appRoot: "/prefix/",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var reqCount atomic.Int32
				return func(w http.ResponseWriter, r *http.Request) {
						reqCount.Add(1)
						hj, ok := w.(http.Hijacker)
						if ok {
							conn, _, err := hj.Hijack()
							if err == nil {
								_ = conn.Close()
								return
							}
						}
					}, func(t *testing.T) {
						if reqCount.Load() != 1 {
							t.Errorf("expected 1 request before transport abort, got %d", reqCount.Load())
						}
					}
			},
			wantVulnerable: false,
		},
		{
			name: "when_oauth_disabled_in_bootstrap_returns_nil_in_single_request",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var reqCount atomic.Int32
				return func(w http.ResponseWriter, r *http.Request) {
						reqCount.Add(1)
						_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":false,"oauth_client_id":"c1",`+
							`"oauth_resource_servers":{"rabbitmq":{"id":"rabbitmq","use_token_endpoint_proxy":true}}});`)
					}, func(t *testing.T) {
						if reqCount.Load() != 1 {
							t.Errorf("expected 1 request when oauth_enabled=false, got %d", reqCount.Load())
						}
					}
			},
			wantVulnerable: false,
		},
		{
			name: "when_public_pkce_client_opts_out_of_proxy_sends_zero_post_probes",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var getCount atomic.Int32
				var postCount atomic.Int32
				return func(w http.ResponseWriter, r *http.Request) {
						if r.Method == http.MethodGet {
							getCount.Add(1)
							_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"pkce-client",`+
								`"oauth_resource_servers":{"rabbitmq":{"id":"rabbitmq","use_token_endpoint_proxy":false}}});`)
							return
						}
						postCount.Add(1)
						w.WriteHeader(http.StatusOK)
						_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`"}`)
					}, func(t *testing.T) {
						if getCount.Load() != 1 || postCount.Load() != 0 {
							t.Errorf("requests = (%d GET, %d POST), want (1 GET, 0 POST)", getCount.Load(), postCount.Load())
						}
					}
			},
			wantVulnerable: false,
		},
		{
			name: "when_top_level_use_proxy_false_inherited_by_resource_servers_sends_zero_post_probes",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var postCount atomic.Int32
				return func(w http.ResponseWriter, r *http.Request) {
						if r.Method == http.MethodGet {
							_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"pkce-client",`+
								`"use_token_endpoint_proxy":false,"oauth_resource_servers":{"rabbitmq":{"id":"rabbitmq"}}});`)
							return
						}
						postCount.Add(1)
						_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`"}`)
					}, func(t *testing.T) {
						if postCount.Load() != 0 {
							t.Errorf("expected 0 POST probes when top-level use_token_endpoint_proxy=false, got %d", postCount.Load())
						}
					}
			},
			wantVulnerable: false,
		},
		{
			name: "when_echo_server_reflects_request_body_returns_nil",
			handler: func(t *testing.T) (http.HandlerFunc, func(t *testing.T)) {
				var posts atomic.Int32
				return func(w http.ResponseWriter, r *http.Request) {
						if r.Method == http.MethodGet && r.URL.Path == "/js/oidc-oauth/bootstrap.js" {
							_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1"});`)
							return
						}
						posts.Add(1)
						w.Header().Set("Content-Type", "application/json")
						b, _ := io.ReadAll(r.Body)
						_, _ = w.Write(b)
					}, func(t *testing.T) {
						if posts.Load() == 0 {
							t.Error("echo handler never received a token POST; test is vacuous")
						}
					}
			},
			wantVulnerable: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			h, verifyFn := tc.handler(t)
			ts := httptest.NewServer(h)
			defer ts.Close()

			det, err := New(t.Context(), config.FromProto(&cpb.Config{}))
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			det.(*Module).nowFn = func() time.Time { return fixedTestNow }
			svc := newWebServiceForTest(t, ts, tc.appRoot)
			reports, err := det.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect() unexpected error = %v", err)
			}

			if tc.wantVulnerable {
				if len(reports.GetDetectionReports()) != 1 {
					t.Fatalf("expected 1 report, got %v", reports)
				}
				if tc.wantReport != nil {
					want := tc.wantReport(svc, ts.URL)
					if diff := cmp.Diff(want, reports, protocmp.Transform(), protocmp.IgnoreFields(&dpb.DetectionReport{}, "detection_timestamp")); diff != "" {
						t.Errorf("Detect() report diff (-want +got):\n%s", diff)
					}
				} else if tc.wantEvidence != nil {
					want := buildDetectionReport(svc, tc.wantEvidence(ts.URL))
					if diff := cmp.Diff(want, reports, protocmp.Transform(), protocmp.IgnoreFields(&dpb.DetectionReport{}, "detection_timestamp")); diff != "" {
						t.Errorf("Detect() report diff (-want +got):\n%s", diff)
					}
				}
				rep := reports.GetDetectionReports()[0]
				if len(rep.GetVulnerability().GetAdditionalDetails()) == 0 {
					t.Fatal("expected additional details in detection report, got 0")
				}
				detailText := rep.GetVulnerability().GetAdditionalDetails()[0].GetTextData().GetText()
				if strings.Contains(detailText, jwtToken) {
					t.Errorf("detection report leaked raw bearer JWT: %s", detailText)
				}
				for _, substr := range tc.wantTextContains {
					if !strings.Contains(detailText, substr) {
						t.Errorf("detail %q missing expected substring %q", detailText, substr)
					}
				}
			} else if len(reports.GetDetectionReports()) != 0 {
				t.Errorf("expected 0 reports, got %v", reports)
			}

			if verifyFn != nil {
				verifyFn(t)
			}
		})
	}
}

func TestDetect_RedirectsDisabledAndUntrustedApplicationRootsRejected(t *testing.T) {
	jwtToken := validTestJWT(t)

	var offTargetHits atomic.Int32
	offTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offTargetHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/js/oidc-oauth/bootstrap.js"):
			_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1"});`)
		case r.Method == http.MethodPost:
			_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`","token_type":"Bearer"}`)
		default:
			_, _ = io.WriteString(w, `{"name":"leaked-admin","tags":["administrator"]}`)
		}
	}))
	defer offTarget.Close()

	// 1. Off-target 302 redirect on bootstrap.js and 307 redirect on token-endpoint must not be followed.
	for _, stage := range []string{"bootstrap", "token", "whoami"} {
		t.Run("redirect_not_followed_on_"+stage, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/js/oidc-oauth/bootstrap.js":
					if stage == "bootstrap" {
						http.Redirect(w, r, offTarget.URL+"/js/oidc-oauth/bootstrap.js", http.StatusFound)
						return
					}
					_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1"});`)
				case r.URL.Path == "/js/oidc-oauth/token-endpoint/rabbitmq":
					if stage == "token" {
						http.Redirect(w, r, offTarget.URL+"/js/oidc-oauth/token-endpoint/rabbitmq", http.StatusTemporaryRedirect)
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`","token_type":"Bearer"}`)
				case r.URL.Path == "/api/whoami":
					http.Redirect(w, r, offTarget.URL+"/api/whoami", http.StatusFound)
				}
			}))
			defer ts.Close()

			det, err := New(t.Context(), config.FromProto(&cpb.Config{}))
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			det.(*Module).nowFn = func() time.Time { return fixedTestNow }
			reps, err := det.Detect(t.Context(), newWebServiceForTest(t, ts, ""))
			if err != nil {
				t.Fatalf("Detect() error = %v", err)
			}
			if offTargetHits.Load() != 0 {
				t.Fatalf("off-target redirect listener received %d requests, want 0", offTargetHits.Load())
			}
			if stage == "whoami" {
				if len(reps.GetDetectionReports()) != 1 {
					t.Fatalf("expected 1 report when whoami redirects, got %v", reps)
				}
				rep := reps.GetDetectionReports()[0]
				details := rep.GetVulnerability().GetAdditionalDetails()
				if len(details) == 0 {
					t.Fatal("expected additional details in detection report, got 0")
				}
				detail := details[0].GetTextData().GetText()
				if !strings.Contains(detail, "/api/whoami not confirmed") {
					t.Errorf("detail = %q, want /api/whoami not confirmed", detail)
				}
			} else if len(reps.GetDetectionReports()) != 0 {
				t.Errorf("expected 0 reports when %s redirects, got %v", stage, reps)
			}
		})
	}

	// 2. Untrusted ApplicationRoot validation (including portless NetworkEndpoint_IP service).
	var forbiddenHits atomic.Int32
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "killall") || r.URL.RawQuery != "" {
			forbiddenHits.Add(1)
		}
		if r.URL.Path == "/mgmt/js/oidc-oauth/bootstrap.js" {
			_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1"});`)
			return
		}
		if r.URL.Path == "/mgmt/js/oidc-oauth/token-endpoint/rabbitmq" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"`+jwtToken+`","token_type":"Bearer"}`)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer primary.Close()

	det, err := New(t.Context(), config.FromProto(&cpb.Config{}))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	det.(*Module).nowFn = func() time.Time { return fixedTestNow }

	// Valid same-origin full-URL ApplicationRoot resolves cleanly to /mgmt/.
	validFullRootSvc := newWebServiceForTest(t, primary, primary.URL+"/mgmt")
	reps, err := det.Detect(t.Context(), validFullRootSvc)
	if err != nil || len(reps.GetDetectionReports()) != 1 {
		t.Fatalf("Detect(valid same-origin ApplicationRoot) = (%v, %v), want 1 report", reps, err)
	}

	badRoots := []string{
		offTarget.URL + "/mgmt",
		strings.Replace(primary.URL, "http://", "https://", 1) + "/mgmt",
		"http://user:pass@" + strings.TrimPrefix(primary.URL, "http://") + "/mgmt",
		"http://evil.example/mgmt",
		"//evil.example/mgmt",
		"http:opaque/mgmt",
		"/mgmt?query=1",
		"/mgmt#frag",
		`/mgmt\sub`,
		"/mgmt\x00bad",
		"/mgmt/../secret",
		"/mgmt/%2e%2e/secret",
		"/%2fevil.example",
		"/mgmt%5csub",
		"/mgmt%00bad",
		"/mgmt%ZZ",
		"/mgmt//double",
		"/killall",
		primary.URL + "/mgmt/../secret",
		primary.URL + "/mgmt//double",
		primary.URL + `/mgmt\sub`,
		primary.URL + "/mgmt/%2e%2e/secret",
		primary.URL + "/%2fevil.example",
		primary.URL + "/mgmt%5csub",
		primary.URL + "/killall",
		primary.URL + "/",
	}
	for _, bad := range badRoots {
		svc := newWebServiceForTest(t, primary, bad)
		opts := goohttp.DefaultClientOptions()
		if err := opts.LoadAuthorities(svc); err != nil {
			t.Fatalf("LoadAuthorities(%q) error = %v", bad, err)
		}
		roots, err := candidateRootURLs(svc, opts)
		if err != nil || !cmp.Equal(roots, []string{primary.URL + "/"}) {
			t.Errorf("candidateRootURLs(appRoot=%q) = (%v, %v), want [%s/]", bad, roots, err, primary.URL)
		}
		got, err := det.Detect(t.Context(), svc)
		if err != nil || len(got.GetDetectionReports()) != 0 {
			t.Errorf("Detect(appRoot=%q) = (%v, %v), want 0 reports", bad, got, err)
		}
	}
	if offTargetHits.Load() != 0 || forbiddenHits.Load() != 0 {
		t.Errorf("offTargetHits=%d forbiddenHits=%d, want both 0", offTargetHits.Load(), forbiddenHits.Load())
	}

	// Portless NetworkEndpoint_IP service: host-only AllowedAuthorities must still reject non-80/443 cross-port ApplicationRoot.
	portlessHTTP := nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP,
			IpAddress: npb.IpAddress_builder{
				Address:       "127.0.0.1",
				AddressFamily: npb.AddressFamily_IPV4,
			}.Build(),
		}.Build(),
		ServiceContext: nspb.ServiceContext_builder{
			WebServiceContext: nspb.WebServiceContext_builder{
				ApplicationRoot: offTarget.URL + "/mgmt",
			}.Build(),
		}.Build(),
	}.Build()
	portlessHTTPSvc := netservice.FromProto(portlessHTTP)
	portlessOpts := goohttp.DefaultClientOptions()
	if err := portlessOpts.LoadAuthorities(portlessHTTPSvc); err != nil {
		t.Fatalf("LoadAuthorities(portlessHTTP) error = %v", err)
	}
	roots, err := candidateRootURLs(portlessHTTPSvc, portlessOpts)
	if err != nil || !cmp.Equal(roots, []string{"http://127.0.0.1/"}) {
		t.Errorf("candidateRootURLs(portless cross-port) = (%v, %v), want [http://127.0.0.1/]", roots, err)
	}

	portlessHTTPS := nspb.NetworkService_builder{
		ServiceName:          "https",
		SupportedHttpMethods: []string{"GET"},
		SupportedSslVersions: []string{"TLSv1.3"},
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP,
			IpAddress: npb.IpAddress_builder{
				Address:       "127.0.0.1",
				AddressFamily: npb.AddressFamily_IPV4,
			}.Build(),
		}.Build(),
		ServiceContext: nspb.ServiceContext_builder{
			WebServiceContext: nspb.WebServiceContext_builder{
				ApplicationRoot: "https://127.0.0.1/mgmt",
			}.Build(),
		}.Build(),
	}.Build()
	portlessHTTPSSvc := netservice.FromProto(portlessHTTPS)
	httpsOpts := goohttp.DefaultClientOptions()
	_ = httpsOpts.LoadAuthorities(portlessHTTPSSvc)
	httpsRoots, err := candidateRootURLs(portlessHTTPSSvc, httpsOpts)
	if err != nil || !cmp.Equal(httpsRoots, []string{"https://127.0.0.1/mgmt/", "https://127.0.0.1/"}) {
		t.Errorf("candidateRootURLs(portless same-origin https) = (%v, %v)", httpsRoots, err)
	}
}

func TestValidationAndParsingEdgeCases(t *testing.T) {
	sig32 := bytes.Repeat([]byte{0x11}, 32)

	jwtCases := []struct {
		name   string
		token  string
		wantOK bool
	}{
		{
			name:   "when_valid_rs256_with_exp_only_succeeds",
			token:  buildTestJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"client_id": "c1", "exp": 1900000000}, sig32),
			wantOK: true,
		},
		{
			name:   "when_valid_es256_with_iss_only_succeeds",
			token:  buildTestJWT(t, map[string]any{"alg": "ES256"}, map[string]any{"azp": "c1", "iss": "https://idp.example"}, sig32),
			wantOK: true,
		},
		{
			name:   "when_exp_within_clock_skew_succeeds",
			token:  buildTestJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"sub": "u", "exp": fixedTestNow.Unix() - 120}, sig32),
			wantOK: true,
		},
		{
			name:   "when_expired_exp_even_with_iss_present_rejected",
			token:  buildTestJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"sub": "u", "iss": "https://idp.example", "exp": fixedTestNow.Unix() - 600}, sig32),
			wantOK: false,
		},
		{
			name:   "when_non_numeric_exp_even_with_iss_present_rejected",
			token:  buildTestJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"sub": "u", "iss": "https://idp.example", "exp": "never"}, sig32),
			wantOK: false,
		},
		{
			name:   "when_empty_or_oversized_token_rejected",
			token:  strings.Repeat("a", maxJWTLen+1),
			wantOK: false,
		},
		{
			name:   "when_two_segments_rejected",
			token:  "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0",
			wantOK: false,
		},
		{
			name:   "when_invalid_base64_chars_rejected",
			token:  "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJhIn0.sig+with/slash==",
			wantOK: false,
		},
		{
			name:   "when_alg_none_rejected",
			token:  buildTestJWT(t, map[string]any{"alg": "none"}, map[string]any{"sub": "u", "exp": 1900000000}, sig32),
			wantOK: false,
		},
		{
			name:   "when_alg_uppercase_none_rejected",
			token:  buildTestJWT(t, map[string]any{"alg": "NONE"}, map[string]any{"sub": "u", "exp": 1900000000}, sig32),
			wantOK: false,
		},
		{
			name:   "when_alg_missing_rejected",
			token:  buildTestJWT(t, map[string]any{"typ": "JWT"}, map[string]any{"sub": "u", "exp": 1900000000}, sig32),
			wantOK: false,
		},
		{
			name:   "when_signature_too_short_rejected",
			token:  buildTestJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"sub": "u", "exp": 1900000000}, []byte("short")),
			wantOK: false,
		},
		{
			name:   "when_subject_and_client_claims_missing_rejected",
			token:  buildTestJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"exp": 1900000000}, sig32),
			wantOK: false,
		},
		{
			name:   "when_both_iss_and_exp_missing_rejected",
			token:  buildTestJWT(t, map[string]any{"alg": "RS256"}, map[string]any{"sub": "u"}, sig32),
			wantOK: false,
		},
	}

	for _, tc := range jwtCases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, ok := validateSignedJWT(tc.token, fixedTestNow)
			if ok != tc.wantOK {
				t.Errorf("validateSignedJWT() = %v, want %v", ok, tc.wantOK)
			}
		})
	}
	if _, _, ok := validateSignedJWT("", fixedTestNow); ok {
		t.Error("validateSignedJWT(empty) = true, want false")
	}

	validTok := validTestJWT(t)
	respCases := []struct {
		name        string
		contentType string
		body        string
		wantOK      bool
	}{
		{
			name:        "when_html_content_type_rejected",
			contentType: "text/html",
			body:        `{"access_token":"` + validTok + `","token_type":"Bearer"}`,
			wantOK:      false,
		},
		{
			name:        "when_error_field_present_rejected",
			contentType: "application/json",
			body:        `{"access_token":"` + validTok + `","error":"invalid_grant"}`,
			wantOK:      false,
		},
		{
			name:        "when_non_bearer_token_type_rejected",
			contentType: "application/json",
			body:        `{"access_token":"` + validTok + `","token_type":"MAC"}`,
			wantOK:      false,
		},
		{
			name:        "when_problem_plus_json_content_type_accepted",
			contentType: "application/problem+json; charset=utf-8",
			body:        `{"access_token":"` + validTok + `","token_type":"Bearer"}`,
			wantOK:      true,
		},
		{
			name:        "when_structured_plus_json_content_type_accepted",
			contentType: "application/jwt+json; charset=utf-8",
			body:        `{"access_token":"` + validTok + `","token_type":"Bearer"}`,
			wantOK:      true,
		},
	}

	for _, tc := range respCases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseAndValidateTokenResponse(tc.contentType, []byte(tc.body), fixedTestNow)
			ok := got != nil
			if ok != tc.wantOK {
				t.Errorf("parseAndValidateTokenResponse() = %v, want %v", ok, tc.wantOK)
			}
		})
	}

	// Verify array-form oauth_resource_servers and string-escaped braces inside set_oauth_settings.
	arrayBootstrap := `set_oauth_settings({"oauth_enabled":true,"label":"a}\"b",` +
		`"oauth_resource_servers":[{"id":"srv1","oauth_client_id":"cid1","oauth_use_token_endpoint_proxy":true},123,{"id":"missing-client"}]});`
	parsedTargets := parseBootstrapTargets(arrayBootstrap)
	if len(parsedTargets) != 1 || parsedTargets[0].resourceID != "srv1" || parsedTargets[0].clientID != "cid1" {
		t.Errorf("unexpected array bootstrap parse result: %+v", parsedTargets)
	}

	emptyCases := []string{
		`set_oauth_settings();`,
		`set_oauth_settings({"unclosed":true`,
		`set_oauth_settings({invalid_json});`,
		`set_oauth_settings({"oauth_enabled":"not_bool","oauth_client_id":123,"oauth_resource_servers":{"bad":123,"missing_cid":{}}});`,
		`set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1","oauth_resource_id":"..","oauth_resource_servers":{}});`,
		`set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1","oauth_resource_id":"a\\b","oauth_resource_servers":{}});`,
		`set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"` + strings.Repeat("c", 300) + `","oauth_resource_servers":{}});`,
		`set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1","oauth_scopes":"` + strings.Repeat("s", 1100) + `","oauth_resource_servers":{}});`,
		`var oauth_enabled = false; var oauth_client_id = "c1";`,
		`var oauth_enabled = true; var use_token_endpoint_proxy = false; var oauth_client_id = "c1";`,
		`var oauth_enabled = true; var oauth_use_token_endpoint_proxy = false; var oauth_client_id = "c1";`,
		`var oauth_enabled = true; var oauth_client_id = "c1"; var oauth_resource_id = "..";`,
		`var unrelated_var = "x"; var oauth_client_id = "c1";`,
	}
	for _, js := range emptyCases {
		if got := parseBootstrapTargets(js); len(got) != 0 {
			t.Errorf("parseBootstrapTargets(%q) = %+v, want empty", js, got)
		}
	}

	legacyDefaultRes := parseBootstrapTargets(`var oauth_enabled = true; var oauth_client_id = "c1";`)
	if len(legacyDefaultRes) != 1 || legacyDefaultRes[0].resourceID != "rabbitmq" {
		t.Errorf("unexpected legacy default resource parse: %+v", legacyDefaultRes)
	}
	emptyMapFallback := parseBootstrapTargets(`set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"top-cid","oauth_resource_servers":{}});`)
	if len(emptyMapFallback) != 1 || emptyMapFallback[0].clientID != "top-cid" {
		t.Errorf("unexpected empty oauth_resource_servers fallback: %+v", emptyMapFallback)
	}

	// Verify candidate resource servers cap truncates to maxResourceServers (8).
	var servers []string
	for i := range 9 {
		servers = append(servers, fmt.Sprintf(`"rs%d":{"id":"rs%d"}`, i, i))
	}
	gotServers := parseOAuthSettingsJSON(`{"oauth_client_id":"c1","oauth_resource_servers":{` + strings.Join(servers, ",") + `}}`)
	if len(gotServers) != maxResourceServers || gotServers[len(gotServers)-1].resourceID != "rs7" {
		t.Errorf("parseOAuthSettingsJSON(9 servers) = %d targets (last %q), want %d ending rs7", len(gotServers), gotServers[len(gotServers)-1].resourceID, maxResourceServers)
	}

	// Verify sanitization truncation and URL escaping helpers.
	longField := sanitizeDetailField(strings.Repeat("x", 200), maxDetailFieldRunes)
	if len([]rune(longField)) != maxDetailFieldRunes {
		t.Errorf("len(longField) = %d, want %d", len([]rune(longField)), maxDetailFieldRunes)
	}
	escapedURL := sanitizeDetailURL("http://user@host/path`\"\n" + strings.Repeat("a", 600))
	if strings.ContainsAny(escapedURL, "@`\"\n") || len([]rune(escapedURL)) != maxDetailURLRunes {
		t.Errorf("unexpected sanitizeDetailURL result: %q", escapedURL)
	}
	var twentyTags []string
	for i := 0; i < 20; i++ {
		twentyTags = append(twentyTags, "tag"+strconv.Itoa(i))
	}
	twentyTags = append([]string{"   "}, twentyTags...)
	formattedTags := formatSanitizedTags(twentyTags)
	if strings.Count(formattedTags, `"tag`) != maxWhoamiTags {
		t.Errorf("formatSanitizedTags count = %d, want %d: %s", strings.Count(formattedTags, `"tag`), maxWhoamiTags, formattedTags)
	}

	if got := filterClientCredentialsScopes("openid profile"); got != "openid profile" {
		t.Errorf("filterClientCredentialsScopes(browser-only) = %q, want %q", got, "openid profile")
	}
	if got := parseOAuthErrorCode([]byte("not json")); got != "" {
		t.Errorf("parseOAuthErrorCode(non-json) = %q, want empty", got)
	}
	if got := parseAndValidateTokenResponse("application/json", []byte("{bad"), fixedTestNow); got != nil {
		t.Error("parseAndValidateTokenResponse(invalid json) != nil, want nil")
	}
	for _, badJWT := range []string{
		"a.b.cccccccccccccccccccccccc",
		"e2JhZA.e30." + base64.RawURLEncoding.EncodeToString(sig32),
		"eyJhbGciOiJSUzI1NiJ9.e2JhZA." + base64.RawURLEncoding.EncodeToString(sig32),
	} {
		if _, _, ok := validateSignedJWT(badJWT, fixedTestNow); ok {
			t.Errorf("validateSignedJWT(%q) = true, want false", badJWT)
		}
	}

	// Verify all-failing targets, POST transport disconnect abort, forbidden token URL skip,
	// mid-flight context cancellation propagation, and malformed /api/whoami responses.
	var step atomic.Int32
	var secondServerHits atomic.Int32
	var forbiddenTokenHits atomic.Int32
	var cancelMidProbe atomic.Value
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/js/oidc-oauth/bootstrap.js":
			cur := step.Load()
			if cur == 1 {
				// Run 2: two servers + forbidden /killall server; first server disconnects, second must not be probed.
				_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_resource_servers":{`+
					`"0-forbid":{"id":"killall","oauth_client_id":"c0"},`+
					`"1-hang":{"id":"rabbitmq","oauth_client_id":"c1"},`+
					`"2-after":{"id":"second","oauth_client_id":"c2"}}});`)
				return
			}
			_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1","oauth_scopes":"api://rmq"});`)
		case "/js/oidc-oauth/token-endpoint/killall":
			forbiddenTokenHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/js/oidc-oauth/token-endpoint/second":
			secondServerHits.Add(1)
			w.WriteHeader(http.StatusOK)
		case "/js/oidc-oauth/token-endpoint/rabbitmq":
			cur := step.Add(1)
			switch cur {
			case 1:
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
				return
			case 2:
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
			case 5:
				if fn, ok := cancelMidProbe.Load().(context.CancelFunc); ok && fn != nil {
					fn()
				}
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"unsupported_grant_type"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"access_token":"`+validTok+`"}`)
		case "/api/whoami":
			w.Header().Set("Content-Type", "application/json")
			if step.Load() == 3 {
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
						return
					}
				}
			}
			if step.Load() == 4 {
				_, _ = io.WriteString(w, `{invalid`)
				return
			}
		}
	}))
	defer ts.Close()

	det, err := New(t.Context(), config.FromProto(&cpb.Config{}))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	det.(*Module).nowFn = func() time.Time { return fixedTestNow }
	svc := newWebServiceForTest(t, ts, "")
	for run := 1; run <= 4; run++ {
		reps, err := det.Detect(t.Context(), svc)
		if err != nil {
			t.Fatalf("run %d Detect() error = %v", run, err)
		}
		wantCount := 0
		if run >= 3 {
			wantCount = 1
		}
		if len(reps.GetDetectionReports()) != wantCount {
			t.Fatalf("run %d reports = %d, want %d", run, len(reps.GetDetectionReports()), wantCount)
		}
		if run >= 3 {
			rep := reps.GetDetectionReports()[0]
			details := rep.GetVulnerability().GetAdditionalDetails()
			if len(details) == 0 {
				t.Fatalf("run %d expected additional details in detection report, got 0", run)
			}
			text := details[0].GetTextData().GetText()
			if !strings.Contains(text, "/api/whoami not confirmed") {
				t.Errorf("run %d detail = %q, want /api/whoami not confirmed", run, text)
			}
		}
	}
	if secondServerHits.Load() != 0 {
		t.Errorf("second resource server probed %d times after transport disconnect, want 0", secondServerHits.Load())
	}
	if forbiddenTokenHits.Load() != 0 {
		t.Errorf("forbidden token endpoint probed %d times, want 0", forbiddenTokenHits.Load())
	}

	probeCtx, probeCancel := context.WithCancel(t.Context())
	cancelMidProbe.Store(probeCancel)
	if _, err := det.Detect(probeCtx, svc); !errors.Is(err, context.Canceled) {
		t.Errorf("Detect(canceled during token probe) error = %v, want context.Canceled", err)
	}

	var bootCancelFn atomic.Value
	bootCancelTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fn, ok := bootCancelFn.Load().(context.CancelFunc); ok && fn != nil {
			fn()
		}
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
			}
		}
	}))
	defer bootCancelTS.Close()
	bootCtx, bootCancel := context.WithCancel(t.Context())
	bootCancelFn.Store(bootCancel)
	if _, err := det.Detect(bootCtx, newWebServiceForTest(t, bootCancelTS, "")); !errors.Is(err, context.Canceled) {
		t.Errorf("Detect(canceled during bootstrap) error = %v, want context.Canceled", err)
	}
}

func TestVerifyTokenAgainstWhoami(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		contentType string
		body        string
		wantOK      bool
		wantUser    string
		wantTags    []string
	}{
		{
			name:        "valid_whoami_response",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"name":"admin-client","tags":["administrator","management"]}`,
			wantOK:      true,
			wantUser:    "admin-client",
			wantTags:    []string{"administrator", "management"},
		},
		{
			name:        "empty_name_rejected",
			status:      http.StatusOK,
			contentType: "application/json",
			body:        `{"name":"   ","tags":["administrator"]}`,
			wantOK:      false,
		},
		{
			name:        "non_json_content_type_rejected",
			status:      http.StatusOK,
			contentType: "text/html",
			body:        `{"name":"admin-client"}`,
			wantOK:      false,
		},
		{
			name:        "unauthorized_status_rejected",
			status:      http.StatusUnauthorized,
			contentType: "application/json",
			body:        `{"error":"unauthorized"}`,
			wantOK:      false,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer test-tok" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				w.Header().Set("Content-Type", tc.contentType)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer ts.Close()

			cfg := config.FromProto(&cpb.Config{})
			client, err := goohttp.NewClient(cfg, goohttp.DefaultClientOptions())
			if err != nil {
				t.Fatalf("goohttp.NewClient() error = %v", err)
			}
			ok, user, tags := verifyTokenAgainstWhoami(t.Context(), client, ts.URL, "test-tok")
			if ok != tc.wantOK {
				t.Errorf("verifyTokenAgainstWhoami() ok = %v, want %v", ok, tc.wantOK)
			}
			if user != tc.wantUser {
				t.Errorf("verifyTokenAgainstWhoami() user = %q, want %q", user, tc.wantUser)
			}
			if !cmp.Equal(tags, tc.wantTags) {
				t.Errorf("verifyTokenAgainstWhoami() tags = %v, want %v", tags, tc.wantTags)
			}
		})
	}
}

func TestOversizedResponsesTruncatedGracefully(t *testing.T) {
	padding := strings.Repeat(" ", maxResponseBytes)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/" + bootstrapPath:
			_, _ = io.WriteString(w, `set_oauth_settings({"oauth_enabled":true,"oauth_client_id":"c1","oauth_resource_servers":{}});`+padding)
		case "/token":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, strings.Repeat("a", maxResponseBytes+100))
		case "/whoami":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"name":"admin-client","tags":["admin"]}`+padding)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer ts.Close()

	cfg := config.FromProto(&cpb.Config{})
	client, err := goohttp.NewClient(cfg, goohttp.DefaultClientOptions())
	if err != nil {
		t.Fatalf("goohttp.NewClient() error = %v", err)
	}

	_, targets, err := discoverOAuthProxyTargets(t.Context(), client, ts.URL+"/")
	if err != nil {
		t.Errorf("discoverOAuthProxyTargets(%s) error = %v, want nil", ts.URL, err)
	}
	if len(targets) != 1 || targets[0].clientID != "c1" {
		t.Errorf("discoverOAuthProxyTargets(%s) = %+v, want 1 target with clientID %q", ts.URL, targets, "c1")
	}

	status, _, respBytes, err := postTokenRequest(t.Context(), client, ts.URL+"/token", "c1", "")
	if err != nil {
		t.Errorf("postTokenRequest(%s) error = %v, want nil", ts.URL, err)
	}
	if status != http.StatusOK || len(respBytes) != maxResponseBytes {
		t.Errorf("postTokenRequest(%s) = (status=%d, len=%d), want (200, %d)", ts.URL, status, len(respBytes), maxResponseBytes)
	}

	ok, user, tags := verifyTokenAgainstWhoami(t.Context(), client, ts.URL+"/whoami", "test-tok")
	if !ok || user != "admin-client" || !cmp.Equal(tags, []string{"admin"}) {
		t.Errorf("verifyTokenAgainstWhoami(%s) = (%v, %q, %v), want (true, %q, [admin])", ts.URL, ok, user, tags, "admin-client")
	}
}
