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

package sglangtensorrce

import (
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
	"github.com/google/goonami-scanner/common/clients/callbackserver"
	"github.com/google/goonami-scanner/common/testfakes/fakecallbackserver"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	cbpb "github.com/google/goonami-scanner/tools/callbackserver/callbackserver_config_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

func newWebServiceForTest(t *testing.T, ts *httptest.Server) *netservice.NetworkService {
	t.Helper()
	host, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) failed: %v", ts.Listener.Addr().String(), err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) failed: %v", portStr, err)
	}
	return netservice.FromProto(nspb.NetworkService_builder{
		ServiceName:          "http",
		TransportProtocol:    npb.TransportProtocol_TCP,
		SupportedHttpMethods: []string{"GET", "POST"},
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
	}.Build())
}

func setupConfigWithFakeTCS(t *testing.T, enabled, hasInteraction bool) (*config.Config, *fakecallbackserver.Server) {
	t.Helper()
	cfgProto := &cpb.Config{}
	var tcsmock *fakecallbackserver.Server
	if enabled {
		tcsmock = fakecallbackserver.NewServer(true, hasInteraction, false)
		t.Cleanup(tcsmock.Close)
		cfgProto.SetClients(tcsmock.ClientsConfig())
	}
	cfg := config.FromProto(cfgProto)
	if err := callbackserver.Initialize(t.Context(), cfg); err != nil {
		t.Fatalf("callbackserver.Initialize() error = %v", err)
	}
	return cfg, tcsmock
}

func wantVulnerability(endpointURL, modelPath string, tpSize int) *vpb.Vulnerability {
	evidence := fmt.Sprintf(
		"Verified unauthenticated SGLang deserialization RCE at %s (model_path=%q, tp_size=%d) via out-of-band HTTP callback.",
		endpointURL, modelPath, tpSize,
	)
	vuln := baseVulnerability()
	vuln.SetAdditionalDetails([]*vpb.AdditionalDetail{
		vpb.AdditionalDetail_builder{
			Description: "SGLang /update_weights_from_tensor out-of-band callback verification",
			TextData: vpb.TextData_builder{
				Text: evidence,
			}.Build(),
		}.Build(),
	})
	return vuln
}

func TestRegistrationAndAdvisories(t *testing.T) {
	ctx := t.Context()
	cfg, _ := setupConfigWithFakeTCS(t, false, false)

	allDetectors, err := module.AllDetectors(ctx, cfg)
	if err != nil {
		t.Fatalf("module.AllDetectors() error = %v", err)
	}
	found := false
	for _, d := range allDetectors {
		if d.Name() == moduleName {
			found = true
			if diff := cmp.Diff([]*vpb.Vulnerability{baseVulnerability()}, d.Advisories(), protocmp.Transform()); diff != "" {
				t.Errorf("Advisories() mismatch (-want +got):\n%s", diff)
			}
		}
	}
	if !found {
		t.Fatalf("detector %q was not registered in module.AllDetectors()", moduleName)
	}
}

func TestBuildVerificationPickleFrame_ExactBytes(t *testing.T) {
	const callbackURI = "http://127.0.0.1:8080/cb/deadbeef"

	var want []byte
	want = append(want, 0x80, 0x02)
	want = append(want, "cbuiltins\ngetattr\n(cbuiltins\n__import__\n("...)
	want = append(want, 'X', 0x09, 0x00, 0x00, 0x00)
	want = append(want, "threadingNN"...)
	want = append(want, 'X', 0x06, 0x00, 0x00, 0x00)
	want = append(want, "Thread"...)
	want = append(want, 0x85, 't', 'R')
	want = append(want, 'X', 0x06, 0x00, 0x00, 0x00)
	want = append(want, "ThreadtR(N"...)
	want = append(want, "cbuiltins\ngetattr\n(cbuiltins\n__import__\n("...)
	want = append(want, 'X', 0x0e, 0x00, 0x00, 0x00)
	want = append(want, "urllib.requestNN"...)
	want = append(want, 'X', 0x07, 0x00, 0x00, 0x00)
	want = append(want, "urlopen"...)
	want = append(want, 0x85, 't', 'R')
	want = append(want, 'X', 0x07, 0x00, 0x00, 0x00)
	want = append(want, "urlopentRN"...)
	want = append(want, 'X', 0x21, 0x00, 0x00, 0x00)
	want = append(want, callbackURI...)
	want = append(want, 'N', 'G', 0x40, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	want = append(want, 0x87, 't', 'R', 'q', 0x00, '0')
	want = append(want, "cbuiltins\ngetattr\nh\x00"...)
	want = append(want, 'X', 0x0b, 0x00, 0x00, 0x00)
	want = append(want, "__setattr__"...)
	want = append(want, 0x86, 'R')
	want = append(want, 'X', 0x06, 0x00, 0x00, 0x00)
	want = append(want, "daemon"...)
	want = append(want, 0x88, 0x86, 'R', '0')
	want = append(want, "cbuiltins\ngetattr\nh\x00"...)
	want = append(want, 'X', 0x05, 0x00, 0x00, 0x00)
	want = append(want, "start"...)
	want = append(want, 0x86, 'R', ')', 'R', '0')
	want = append(want, "cbuiltins\ngetattr\nh\x00"...)
	want = append(want, 'X', 0x04, 0x00, 0x00, 0x00)
	want = append(want, "join"...)
	want = append(want, 0x86, 'R', 'G', 0x40, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	want = append(want, 0x85, 'R', '0', ']', '.')

	got := buildVerificationPickleFrame(callbackURI)
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("buildVerificationPickleFrame(%q) mismatch (-want +got):\n%s", callbackURI, diff)
	}
}

func TestDetect_VulnerableSglang_ReportsFinding(t *testing.T) {
	var postRequests atomic.Int32
	var bodyMu sync.Mutex
	var receivedBody updateWeightsRequest

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/model_info":
			_, _ = w.Write([]byte(`{"model_path":"/models/llama","tokenizer_path":"/models/llama"}`))
		case "/server_info":
			_, _ = w.Write([]byte(`{"tp_size":2,"version":"0.5.14"}`))
		case "/update_weights_from_tensor":
			raw, err := io.ReadAll(r.Body)
			if err != nil {
				t.Errorf("io.ReadAll(r.Body) error = %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var decoded updateWeightsRequest
			if err := json.Unmarshal(raw, &decoded); err != nil {
				t.Errorf("json.Unmarshal(r.Body) error = %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			bodyMu.Lock()
			receivedBody = decoded
			bodyMu.Unlock()
			postRequests.Add(1)
			_, _ = w.Write([]byte(`{"success":true,"message":"Success"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)

	cfg, tcsmock := setupConfigWithFakeTCS(t, true, true)
	detector, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	service := newWebServiceForTest(t, ts)
	if err := detector.Detect(t.Context(), service); err != nil {
		t.Fatalf("Detect() error = %v", err)
	}
	findings := service.Vulnerabilities()
	if len(findings) != 1 {
		t.Fatalf("len(service.Vulnerabilities()) = %d, want 1", len(findings))
	}
	if findings[0].Timestamp.IsZero() {
		t.Errorf("finding.Timestamp is zero, want non-zero")
	}
	if findings[0].Type != finding.VulnTypeVerified {
		t.Errorf("finding.Type = %v, want %v", findings[0].Type, finding.VulnTypeVerified)
	}

	wantVuln := wantVulnerability(ts.URL+"/update_weights_from_tensor", "/models/llama", 2)
	if diff := cmp.Diff(wantVuln, findings[0].Vulnerability, protocmp.Transform()); diff != "" {
		t.Errorf("Detect() vulnerability mismatch (-want +got):\n%s", diff)
	}

	if gotPosts := postRequests.Load(); gotPosts != 1 {
		t.Errorf("POST /update_weights_from_tensor count = %d, want 1", gotPosts)
	}

	bodyMu.Lock()
	gotBody := receivedBody
	bodyMu.Unlock()

	if len(gotBody.SerializedNamedTensors) != 2 {
		t.Fatalf("len(SerializedNamedTensors) = %d, want 2", len(gotBody.SerializedNamedTensors))
	}
	if gotBody.LoadFormat != "direct" || gotBody.FlushCache {
		t.Errorf("updateWeightsRequest = %+v, want LoadFormat=\"direct\" and FlushCache=false", gotBody)
	}

	secret := tcsmock.LastSecret()
	if secret == "" {
		t.Fatalf("tcsmock.LastSecret() = %q, want non-empty secret", secret)
	}
	wantCallbackURI, err := callbackserver.DefaultClient().GetHTTPCallbackURI(secret)
	if err != nil {
		t.Fatalf("GetHTTPCallbackURI(%q) error = %v", secret, err)
	}
	wantFrame := buildVerificationPickleFrame(wantCallbackURI)
	for i, encoded := range gotBody.SerializedNamedTensors {
		gotFrame, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("base64.StdEncoding.DecodeString(SerializedNamedTensors[%d]) error = %v", i, err)
		}
		if diff := cmp.Diff(wantFrame, gotFrame); diff != "" {
			t.Errorf("SerializedNamedTensors[%d] decoded frame mismatch (-want +got):\n%s", i, diff)
		}
	}
}

func TestDetect_TLSServer_ReportsFinding(t *testing.T) {
	var sawTLS atomic.Bool
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			sawTLS.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/model_info":
			_, _ = w.Write([]byte(`{"model_path":"/models/qwen","tokenizer_path":"/models/qwen"}`))
		case "/v1/server_info":
			_, _ = w.Write([]byte(`{"tp_size":1}`))
		case "/v1/update_weights_from_tensor":
			_, _ = w.Write([]byte(`{"success":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(ts.Close)

	pb := newWebServiceForTest(t, ts).Proto()
	pb.SetTransportProtocol(npb.TransportProtocol_TRANSPORT_PROTOCOL_UNSPECIFIED)
	pb.SetSupportedSslVersions([]string{"TLSv1.2", "TLSv1.3"})
	pb.SetServiceContext(nspb.ServiceContext_builder{
		WebServiceContext: nspb.WebServiceContext_builder{
			ApplicationRoot: ts.URL + "/v1",
		}.Build(),
	}.Build())
	service := netservice.FromProto(pb)

	cfg, _ := setupConfigWithFakeTCS(t, true, true)
	detector, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}

	if err := detector.Detect(t.Context(), service); err != nil {
		t.Fatalf("Detect(TLS) error = %v", err)
	}
	if !sawTLS.Load() {
		t.Errorf("Detect(TLS) sawTLS = false, want true")
	}
	findings := service.Vulnerabilities()
	if len(findings) != 1 {
		t.Fatalf("len(service.Vulnerabilities()) = %d, want 1", len(findings))
	}
	wantVuln := wantVulnerability(ts.URL+"/v1/update_weights_from_tensor", "/models/qwen", 1)
	if diff := cmp.Diff(wantVuln, findings[0].Vulnerability, protocmp.Transform()); diff != "" {
		t.Errorf("Detect(TLS) vulnerability mismatch (-want +got):\n%s", diff)
	}
}

func TestBuildWebRootURL(t *testing.T) {
	ts := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(ts.Close)

	base := strings.TrimRight(ts.URL, "/")
	hostPort := strings.TrimPrefix(base, "http://")

	tests := []struct {
		name    string
		appRoot string
		want    string
	}{
		{
			name:    "empty_application_root",
			appRoot: "",
			want:    base,
		},
		{
			name:    "whitespace_subpath",
			appRoot: "  /sglang/  ",
			want:    base + "/sglang",
		},
		{
			name:    "relative_subpath_without_leading_slash",
			appRoot: "v1/api/",
			want:    base + "/v1/api",
		},
		{
			name:    "allowed_full_http_url_with_path",
			appRoot: base + "/sglang/",
			want:    base + "/sglang",
		},
		{
			name:    "off_target_full_url",
			appRoot: "http://evil.example.com/sglang",
			want:    base,
		},
		{
			name:    "off_target_scheme_relative_url",
			appRoot: "//evil.example.com/sglang",
			want:    base,
		},
		{
			name:    "unsupported_scheme_same_host",
			appRoot: "ftp://" + hostPort + "/sglang",
			want:    base,
		},
		{
			name:    "unparseable_url",
			appRoot: "://bad",
			want:    base,
		},
		{
			name:    "query_and_fragment_stripped",
			appRoot: "/sglang?x=1#frag",
			want:    base + "/sglang",
		},
		{
			name:    "encoded_query_at_start_stripped",
			appRoot: "%3fx=1",
			want:    base,
		},
		{
			name:    "encoded_fragment_in_subpath_stripped",
			appRoot: "/sglang%23frag",
			want:    base + "/sglang",
		},
		{
			name:    "invalid_double_escape_preserved",
			appRoot: "/sglang/%25ZZ",
			want:    base + "/sglang/%25ZZ",
		},
		{
			name:    "forbidden_path_quitquitquit",
			appRoot: "/quitquitquit",
			want:    base,
		},
		{
			name:    "forbidden_path_with_fragment",
			appRoot: "/quitquitquit#",
			want:    base,
		},
		{
			name:    "forbidden_path_double_encoded",
			appRoot: "/%2571uitquitquit%23",
			want:    base,
		},
		{
			name:    "dot_dot_traversal_normalized",
			appRoot: "/v1/../sglang/",
			want:    base + "/sglang",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := newWebServiceForTest(t, ts)
			if tc.appRoot != "" {
				pb := svc.Proto()
				pb.SetServiceContext(nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						ApplicationRoot: tc.appRoot,
					}.Build(),
				}.Build())
				svc = netservice.FromProto(pb)
			}
			opts := goohttp.DefaultClientOptions()
			if err := opts.LoadAuthorities(svc); err != nil {
				t.Fatalf("opts.LoadAuthorities() error = %v", err)
			}
			got, err := buildWebRootURL(svc, opts)
			if err != nil {
				t.Fatalf("buildWebRootURL(%q) error = %v", tc.appRoot, err)
			}
			if got != tc.want {
				t.Errorf("buildWebRootURL(%q) = %q, want %q", tc.appRoot, got, tc.want)
			}
		})
	}
}

func TestDetect_ApplicationRootSanitizationEndToEnd(t *testing.T) {
	var offTargetHits atomic.Int32
	offTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		offTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(offTarget.Close)
	offTargetHostPort := strings.TrimPrefix(offTarget.URL, "http://")

	tests := []struct {
		name       string
		appRoot    string
		wantPrefix string
	}{
		{
			name:       "off_target_http_url_falls_back_to_web_root",
			appRoot:    offTarget.URL + "/sglang",
			wantPrefix: "",
		},
		{
			name:       "off_target_scheme_relative_falls_back_to_web_root",
			appRoot:    "//" + offTargetHostPort + "/sglang",
			wantPrefix: "",
		},
		{
			name:       "query_fragment_in_application_root_sanitized",
			appRoot:    "/sglang?x=1#frag",
			wantPrefix: "/sglang",
		},
		{
			name:       "forbidden_quitquitquit_falls_back_to_web_root",
			appRoot:    "/quitquitquit",
			wantPrefix: "",
		},
		{
			name:       "double_encoded_quitquitquit_falls_back_to_web_root",
			appRoot:    "/%2571uitquitquit%23",
			wantPrefix: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var forbiddenHit atomic.Bool
			var sawQuery atomic.Bool
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(strings.ToLower(r.URL.Path), "quit") {
					forbiddenHit.Store(true)
				}
				if r.URL.RawQuery != "" {
					sawQuery.Store(true)
				}
				switch r.URL.Path {
				case tc.wantPrefix + "/model_info":
					_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
				case tc.wantPrefix + "/server_info":
					_, _ = w.Write([]byte(`{"tp_size":1}`))
				case tc.wantPrefix + "/update_weights_from_tensor":
					_, _ = w.Write([]byte(`{"success":true}`))
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(ts.Close)

			pb := newWebServiceForTest(t, ts).Proto()
			pb.SetServiceContext(nspb.ServiceContext_builder{
				WebServiceContext: nspb.WebServiceContext_builder{
					ApplicationRoot: tc.appRoot,
				}.Build(),
			}.Build())
			svc := netservice.FromProto(pb)

			cfg, _ := setupConfigWithFakeTCS(t, true, true)
			detector, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			if err := detector.Detect(t.Context(), svc); err != nil {
				t.Fatalf("Detect(%q) error = %v", tc.appRoot, err)
			}
			if len(svc.Vulnerabilities()) != 1 {
				t.Errorf("Detect(%q) findings = %d, want 1", tc.appRoot, len(svc.Vulnerabilities()))
			}
			if offTargetHits.Load() != 0 {
				t.Errorf("Detect(%q) offTargetHits = %d, want 0", tc.appRoot, offTargetHits.Load())
			}
			if forbiddenHit.Load() {
				t.Errorf("Detect(%q) hit forbidden quit path", tc.appRoot)
			}
			if sawQuery.Load() {
				t.Errorf("Detect(%q) leaked query parameters into probe URL", tc.appRoot)
			}
		})
	}
}

func TestParseTensorParallelSize(t *testing.T) {
	tests := []struct {
		name   string
		body   string
		wantTP int
		wantOK bool
	}{
		{name: "min_valid_1", body: `{"tp_size":1}`, wantTP: 1, wantOK: true},
		{name: "mid_valid_4", body: `{"tp_size":4}`, wantTP: 4, wantOK: true},
		{name: "max_valid_32", body: `{"tp_size":32}`, wantTP: 32, wantOK: true},
		{name: "zero_rejected", body: `{"tp_size":0}`, wantTP: 0, wantOK: false},
		{name: "negative_rejected", body: `{"tp_size":-1}`, wantTP: 0, wantOK: false},
		{name: "fractional_rejected", body: `{"tp_size":1.5}`, wantTP: 0, wantOK: false},
		{name: "above_cap_33_rejected", body: `{"tp_size":33}`, wantTP: 0, wantOK: false},
		{name: "above_cap_128_rejected", body: `{"tp_size":128}`, wantTP: 0, wantOK: false},
		{name: "huge_float_1e30_rejected", body: `{"tp_size":1e30}`, wantTP: 0, wantOK: false},
		{name: "string_type_rejected", body: `{"tp_size":"2"}`, wantTP: 0, wantOK: false},
		{name: "null_rejected", body: `{"tp_size":null}`, wantTP: 0, wantOK: false},
		{name: "missing_field_rejected", body: `{"version":"0.5.14"}`, wantTP: 0, wantOK: false},
		{name: "invalid_json_rejected", body: `{not-json`, wantTP: 0, wantOK: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotTP, gotOK := parseTensorParallelSize([]byte(tc.body))
			if gotTP != tc.wantTP || gotOK != tc.wantOK {
				t.Errorf("parseTensorParallelSize(%q) = (%d, %v), want (%d, %v)", tc.body, gotTP, gotOK, tc.wantTP, tc.wantOK)
			}
		})
	}
}

func TestDetect_LegacyEndpointsAndTensorParallel(t *testing.T) {
	exact64KiBServerInfo := `{"tp_size":1}` + strings.Repeat(" ", maxResponseBytes-len(`{"tp_size":1}`))
	over64KiBServerInfo := exact64KiBServerInfo + " "

	tests := []struct {
		name               string
		serverInfoCode     int
		getServerCode      int
		serverInfoBody     string
		wantGetServerCalls int32
		wantPostCalls      int32
		wantTensorCount    int
		wantReportCount    int
	}{
		{
			name:               "legacy_get_server_info_fallback_on_404",
			serverInfoCode:     http.StatusNotFound,
			getServerCode:      http.StatusOK,
			serverInfoBody:     `{"tp_size":4}`,
			wantGetServerCalls: 1,
			wantPostCalls:      1,
			wantTensorCount:    4,
			wantReportCount:    1,
		},
		{
			name:               "legacy_get_server_info_fallback_on_405",
			serverInfoCode:     http.StatusMethodNotAllowed,
			getServerCode:      http.StatusOK,
			serverInfoBody:     `{"tp_size":2}`,
			wantGetServerCalls: 1,
			wantPostCalls:      1,
			wantTensorCount:    2,
			wantReportCount:    1,
		},
		{
			name:            "server_info_exact_64kib_accepted",
			serverInfoCode:  http.StatusOK,
			serverInfoBody:  exact64KiBServerInfo,
			wantPostCalls:   1,
			wantTensorCount: 1,
			wantReportCount: 1,
		},
		{
			name:           "server_info_over_64kib_truncated_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: over64KiBServerInfo,
		},
		{
			name:               "both_server_info_404_skips_post",
			serverInfoCode:     http.StatusNotFound,
			getServerCode:      http.StatusNotFound,
			serverInfoBody:     `not found`,
			wantGetServerCalls: 1,
		},
		{
			name:           "server_info_500_skips_post_without_fallback",
			serverInfoCode: http.StatusInternalServerError,
			getServerCode:  http.StatusOK,
			serverInfoBody: `{"tp_size":1}`,
		},
		{
			name:           "server_info_invalid_json_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{not-json`,
		},
		{
			name:           "server_info_missing_tp_size_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{"version":"0.5.3"}`,
		},
		{
			name:           "server_info_zero_tp_size_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{"tp_size":0}`,
		},
		{
			name:           "server_info_negative_tp_size_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{"tp_size":-1}`,
		},
		{
			name:           "server_info_fractional_tp_size_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{"tp_size":1.5}`,
		},
		{
			name:            "server_info_tp_size_at_cap_32_accepted",
			serverInfoCode:  http.StatusOK,
			serverInfoBody:  `{"tp_size":32}`,
			wantPostCalls:   1,
			wantTensorCount: maxTensorParallel,
			wantReportCount: 1,
		},
		{
			name:           "server_info_tp_size_above_cap_33_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{"tp_size":33}`,
		},
		{
			name:           "server_info_huge_tp_size_128_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{"tp_size":128}`,
		},
		{
			name:           "server_info_huge_float_1e30_skips_post",
			serverInfoCode: http.StatusOK,
			serverInfoBody: `{"tp_size":1e30}`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var receivedMu sync.Mutex
			var received updateWeightsRequest
			var getServerCalls atomic.Int32
			var postCalls atomic.Int32

			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/model_info":
					w.WriteHeader(http.StatusNotFound)
				case "/get_model_info":
					_, _ = w.Write([]byte(`{"model_path":"/tiny","tokenizer_path":"/tiny"}`))
				case "/server_info":
					w.WriteHeader(tc.serverInfoCode)
					_, _ = w.Write([]byte(tc.serverInfoBody))
				case "/get_server_info":
					getServerCalls.Add(1)
					w.WriteHeader(tc.getServerCode)
					_, _ = w.Write([]byte(tc.serverInfoBody))
				case "/update_weights_from_tensor":
					raw, _ := io.ReadAll(r.Body)
					var decoded updateWeightsRequest
					_ = json.Unmarshal(raw, &decoded)
					receivedMu.Lock()
					received = decoded
					receivedMu.Unlock()
					postCalls.Add(1)
					w.WriteHeader(http.StatusOK)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			t.Cleanup(ts.Close)

			svc := newWebServiceForTest(t, ts)
			cfg, _ := setupConfigWithFakeTCS(t, true, tc.wantReportCount > 0)
			detector, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			if err := detector.Detect(t.Context(), svc); err != nil {
				t.Fatalf("Detect(%s) error = %v", tc.name, err)
			}
			if got := len(svc.Vulnerabilities()); got != tc.wantReportCount {
				t.Errorf("Detect(%s) findings = %d, want %d", tc.name, got, tc.wantReportCount)
			}
			if got := getServerCalls.Load(); got != tc.wantGetServerCalls {
				t.Errorf("Detect(%s) /get_server_info calls = %d, want %d", tc.name, got, tc.wantGetServerCalls)
			}
			if got := postCalls.Load(); got != tc.wantPostCalls {
				t.Errorf("Detect(%s) POST calls = %d, want %d", tc.name, got, tc.wantPostCalls)
			}
			receivedMu.Lock()
			gotTensors := len(received.SerializedNamedTensors)
			receivedMu.Unlock()
			if gotTensors != tc.wantTensorCount {
				t.Errorf("Detect(%s) tensor count = %d, want %d", tc.name, gotTensors, tc.wantTensorCount)
			}
		})
	}
}

func TestDetect_ShortCircuitsRedirectsAndOversizedBodies(t *testing.T) {
	tests := []struct {
		name           string
		modelInfoCode  int
		modelInfoLoc   string
		modelInfoBody  string
		getModelCode   int
		getModelBody   string
		wantPostCalled bool
	}{
		{
			name:          "protected_401_short_circuits",
			modelInfoCode: http.StatusUnauthorized,
			modelInfoBody: `{"detail":"Invalid API key"}`,
		},
		{
			name:          "redirect_302_is_not_followed",
			modelInfoCode: http.StatusFound,
			modelInfoLoc:  "/redirected_model_info",
		},
		{
			name:          "non_sglang_404_short_circuits",
			modelInfoCode: http.StatusNotFound,
			getModelCode:  http.StatusNotFound,
		},
		{
			name:          "non_sglang_200_oversized_body_no_error",
			modelInfoCode: http.StatusOK,
			modelInfoBody: strings.Repeat("<html>huge page</html>", 5000),
		},
		{
			name:          "non_sglang_200_missing_fields_short_circuits",
			modelInfoCode: http.StatusOK,
			modelInfoBody: `{"model_path":"/x","other":1}`,
		},
		{
			name:          "legacy_200_invalid_json_short_circuits",
			modelInfoCode: http.StatusMethodNotAllowed,
			getModelCode:  http.StatusOK,
			getModelBody:  `not-json`,
		},
		{
			name:           "patched_sglang_no_callback_no_finding",
			modelInfoCode:  http.StatusOK,
			modelInfoBody:  `{"model_path":"/m","tokenizer_path":"/m"}`,
			wantPostCalled: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var postCalled atomic.Bool
			var followedRedirect atomic.Bool
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/model_info":
					if tc.modelInfoLoc != "" {
						w.Header().Set("Location", tc.modelInfoLoc)
					}
					w.WriteHeader(tc.modelInfoCode)
					_, _ = w.Write([]byte(tc.modelInfoBody))
				case "/redirected_model_info":
					followedRedirect.Store(true)
					_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
				case "/get_model_info":
					w.WriteHeader(tc.getModelCode)
					_, _ = w.Write([]byte(tc.getModelBody))
				case "/server_info":
					_, _ = w.Write([]byte(`{"tp_size":1}`))
				case "/update_weights_from_tensor":
					postCalled.Store(true)
					w.WriteHeader(http.StatusBadRequest)
					_, _ = w.Write([]byte(`{"success":false,"message":"SafeUnpickler rejected global"}`))
				}
			}))
			t.Cleanup(ts.Close)

			cfg, _ := setupConfigWithFakeTCS(t, true, false)
			detector, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			svc := newWebServiceForTest(t, ts)
			if err := detector.Detect(t.Context(), svc); err != nil {
				t.Fatalf("Detect(%s) error = %v, want nil", tc.name, err)
			}
			if got := len(svc.Vulnerabilities()); got != 0 {
				t.Errorf("Detect(%s) findings = %d, want 0", tc.name, got)
			}
			if followedRedirect.Load() {
				t.Errorf("Detect(%s) followed HTTP redirect, want redirect not followed", tc.name)
			}
			if got := postCalled.Load(); got != tc.wantPostCalled {
				t.Errorf("Detect(%s) postCalled = %v, want %v", tc.name, got, tc.wantPostCalled)
			}
		})
	}
}

func TestDetect_ServiceGatingAndCallbackDisabled(t *testing.T) {
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(ts.Close)

	// Initialize the process-wide default callback client as enabled first so
	// nil/missing-CallbackServer checks cannot pass by relying on a disabled global client.
	cfgEnabled, _ := setupConfigWithFakeTCS(t, true, true)

	nilCfgDetector := &Module{BaseModule: module.NewBaseModule(moduleName)}
	nilCfgSvc := newWebServiceForTest(t, ts)
	if err := nilCfgDetector.Detect(t.Context(), nilCfgSvc); err != nil || len(nilCfgSvc.Vulnerabilities()) != 0 {
		t.Fatalf("Detect(nil config) = (%d findings, %v), want (0, nil)", len(nilCfgSvc.Vulnerabilities()), err)
	}

	noCBDetector, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New(config.Default()) error = %v", err)
	}
	noCBSvc := newWebServiceForTest(t, ts)
	if err := noCBDetector.Detect(t.Context(), noCBSvc); err != nil || len(noCBSvc.Vulnerabilities()) != 0 {
		t.Fatalf("Detect(missing callback_server config) = (%d findings, %v), want (0, nil)", len(noCBSvc.Vulnerabilities()), err)
	}

	emptyCBServer := fakecallbackserver.NewServer(false, false, false)
	t.Cleanup(emptyCBServer.Close)
	cfgEmptyCB := config.FromProto(cpb.Config_builder{Clients: emptyCBServer.ClientsConfig()}.Build())
	if err := callbackserver.Initialize(t.Context(), cfgEmptyCB); err != nil {
		t.Fatalf("callbackserver.Initialize(emptyCB) error = %v", err)
	}
	disabledCBSDetector, err := New(t.Context(), cfgEmptyCB)
	if err != nil {
		t.Fatalf("New(cfgEmptyCB) error = %v", err)
	}
	disabledSvc := newWebServiceForTest(t, ts)
	if err := disabledCBSDetector.Detect(t.Context(), disabledSvc); err != nil || len(disabledSvc.Vulnerabilities()) != 0 {
		t.Fatalf("Detect(disabled callback URIs) = (%d findings, %v), want (0, nil)", len(disabledSvc.Vulnerabilities()), err)
	}

	udpSvc := netservice.FromProto(nspb.NetworkService_builder{
		ServiceName:       "http",
		TransportProtocol: npb.TransportProtocol_UDP,
	}.Build())
	if err := disabledCBSDetector.Detect(t.Context(), udpSvc); err != nil || len(udpSvc.Vulnerabilities()) != 0 {
		t.Fatalf("Detect(UDP) = (%d findings, %v), want (0, nil)", len(udpSvc.Vulnerabilities()), err)
	}

	sshSvc := netservice.FromProto(nspb.NetworkService_builder{
		ServiceName:       "ssh",
		TransportProtocol: npb.TransportProtocol_TCP,
	}.Build())
	if err := disabledCBSDetector.Detect(t.Context(), sshSvc); err != nil || len(sshSvc.Vulnerabilities()) != 0 {
		t.Fatalf("Detect(ssh) = (%d findings, %v), want (0, nil)", len(sshSvc.Vulnerabilities()), err)
	}

	if err := callbackserver.Initialize(t.Context(), cfgEnabled); err != nil {
		t.Fatalf("callbackserver.Initialize(cfgEnabled) error = %v", err)
	}
	enabledDetector, err := New(t.Context(), cfgEnabled)
	if err != nil {
		t.Fatalf("New(cfgEnabled) error = %v", err)
	}
	brokenSvc := netservice.FromProto(nspb.NetworkService_builder{
		ServiceName:          "http",
		TransportProtocol:    npb.TransportProtocol_TCP,
		SupportedHttpMethods: []string{"GET"},
	}.Build())
	if err := enabledDetector.Detect(t.Context(), brokenSvc); err == nil {
		t.Fatalf("Detect(missing endpoint) = nil error, want non-nil error")
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := enabledDetector.Detect(ctx, newWebServiceForTest(t, ts)); !errors.Is(err, context.Canceled) {
		t.Fatalf("Detect(cancelled ctx) error = %v, want context.Canceled", err)
	}

	if gotHits := hits.Load(); gotHits != 0 {
		t.Errorf("server hits = %d, want 0", gotHits)
	}
}

func TestDetect_ErrorHandlingAndTimeoutPolling(t *testing.T) {
	t.Run("preflight_network_error_returns_nil_without_scan_error", func(t *testing.T) {
		ts := httptest.NewServer(http.NotFoundHandler())
		svc := newWebServiceForTest(t, ts)
		ts.Close()

		cfg, _ := setupConfigWithFakeTCS(t, true, false)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		if err := detector.Detect(t.Context(), svc); err != nil || len(svc.Vulnerabilities()) != 0 {
			t.Fatalf("Detect(unreachable) = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
		}
	})

	t.Run("preflight_truncated_body_read_error", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"m"`))
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
		}))
		t.Cleanup(ts.Close)

		cfg, _ := setupConfigWithFakeTCS(t, true, false)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		if err := detector.Detect(t.Context(), svc); err != nil || len(svc.Vulnerabilities()) != 0 {
			t.Fatalf("Detect(truncated body) = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
		}
	})

	t.Run("secret_generator_error", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/model_info" {
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
				return
			}
			_, _ = w.Write([]byte(`{"tp_size":1}`))
		}))
		t.Cleanup(ts.Close)

		wantErr := errors.New("entropy failure")
		cfg, _ := setupConfigWithFakeTCS(t, true, false)
		rawMod, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		m := rawMod.(*Module)
		m.secretGenFn = func() (string, error) {
			return "", wantErr
		}
		if err := m.Detect(t.Context(), newWebServiceForTest(t, ts)); !errors.Is(err, wantErr) {
			t.Fatalf("Detect(secretGenFn error) = %v, want %v", err, wantErr)
		}
	})

	t.Run("server_info_conn_drop_skips_post", func(t *testing.T) {
		var postRequests atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
			case "/update_weights_from_tensor":
				postRequests.Add(1)
			}
		}))
		t.Cleanup(ts.Close)

		cfg, tcsmock := setupConfigWithFakeTCS(t, true, true)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(t.Context(), svc)
		if err != nil || len(svc.Vulnerabilities()) != 0 {
			t.Fatalf("Detect(server_info conn drop) = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
		}
		if got := postRequests.Load(); got != 0 {
			t.Errorf("POST /update_weights_from_tensor count = %d, want 0", got)
		}
		if gotSecret := tcsmock.LastSecret(); gotSecret != "" {
			t.Errorf("tcsmock.LastSecret() = %q, want empty", gotSecret)
		}
	})

	t.Run("probe_post_conn_drop_skips_tcs", func(t *testing.T) {
		var postRequests atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				_, _ = w.Write([]byte(`{"tp_size":1}`))
			case "/update_weights_from_tensor":
				postRequests.Add(1)
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
			}
		}))
		t.Cleanup(ts.Close)

		cfg, tcsmock := setupConfigWithFakeTCS(t, true, true)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(t.Context(), svc)
		if err != nil || len(svc.Vulnerabilities()) != 0 {
			t.Fatalf("Detect(POST conn drop) = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
		}
		if got := postRequests.Load(); got != 1 {
			t.Errorf("POST /update_weights_from_tensor count = %d, want 1", got)
		}
		if gotSecret := tcsmock.LastSecret(); gotSecret != "" {
			t.Errorf("tcsmock.LastSecret() = %q, want empty", gotSecret)
		}
	})

	t.Run("probe_post_http_timeout_still_polls_tcs_and_reports", func(t *testing.T) {
		var reqCanceled atomic.Bool
		release := make(chan struct{})
		handlerDone := make(chan struct{})
		var closeOnce sync.Once

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				_, _ = w.Write([]byte(`{"tp_size":1}`))
			case "/update_weights_from_tensor":
				_, _ = io.Copy(io.Discard, r.Body)
				defer closeOnce.Do(func() { close(handlerDone) })
				select {
				case <-r.Context().Done():
					reqCanceled.Store(true)
				case <-release:
				}
			}
		}))
		t.Cleanup(ts.Close)
		t.Cleanup(func() { close(release) })

		tcsmock := fakecallbackserver.NewServer(true, true, false)
		t.Cleanup(tcsmock.Close)
		timeoutSec := int32(1)
		cfgProto := cpb.Config_builder{
			Clients: tcsmock.ClientsConfig(),
			Globalcfg: cpb.GlobalConfig_builder{
				Performance: cpb.GlobalConfig_Performance_builder{
					TimeoutPerRequestSeconds: &timeoutSec,
				}.Build(),
			}.Build(),
		}.Build()
		cfg := config.FromProto(cfgProto)
		if err := callbackserver.Initialize(t.Context(), cfg); err != nil {
			t.Fatalf("callbackserver.Initialize() error = %v", err)
		}

		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(t.Context(), svc)
		if err != nil {
			t.Fatalf("Detect(POST timeout) error = %v", err)
		}
		if got := len(svc.Vulnerabilities()); got != 1 {
			t.Fatalf("Detect(POST timeout) findings = %d, want 1", got)
		}
		<-handlerDone
		if !reqCanceled.Load() {
			t.Errorf("POST /update_weights_from_tensor r.Context() canceled = false, want true")
		}
	})

	t.Run("tcs_polling_error_swallowed_when_ctx_active", func(t *testing.T) {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				_, _ = w.Write([]byte(`{"tp_size":1}`))
			case "/update_weights_from_tensor":
				_, _ = w.Write([]byte(`{"success":true}`))
			}
		}))
		t.Cleanup(ts.Close)

		tcsmock := fakecallbackserver.NewServer(true, false, false)
		cfg := config.FromProto(cpb.Config_builder{Clients: tcsmock.ClientsConfig()}.Build())
		if err := callbackserver.Initialize(t.Context(), cfg); err != nil {
			t.Fatalf("callbackserver.Initialize() error = %v", err)
		}
		tcsmock.Close()

		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		if err := detector.Detect(t.Context(), svc); err != nil || len(svc.Vulnerabilities()) != 0 {
			t.Fatalf("Detect(TCS error) = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
		}
	})

	t.Run("cancelled_during_preflight", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var serverInfoRequests atomic.Int32
		var postRequests atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				cancel()
				<-r.Context().Done()
			case "/server_info":
				serverInfoRequests.Add(1)
			case "/update_weights_from_tensor":
				postRequests.Add(1)
			}
		}))
		t.Cleanup(ts.Close)

		cfg, tcsmock := setupConfigWithFakeTCS(t, true, true)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(ctx, svc)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Detect(cancelled_during_preflight) error = %v, want context.Canceled", err)
		}
		if len(svc.Vulnerabilities()) != 0 {
			t.Errorf("Detect(cancelled_during_preflight) findings = %d, want 0", len(svc.Vulnerabilities()))
		}
		if got := serverInfoRequests.Load(); got != 0 {
			t.Errorf("/server_info requests = %d, want 0", got)
		}
		if got := postRequests.Load(); got != 0 {
			t.Errorf("POST requests = %d, want 0", got)
		}
		if gotSecret := tcsmock.LastSecret(); gotSecret != "" {
			t.Errorf("tcsmock.LastSecret() = %q, want empty", gotSecret)
		}
	})

	t.Run("cancelled_during_server_info_fetch", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		var postRequests atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				cancel()
				<-r.Context().Done()
			case "/update_weights_from_tensor":
				postRequests.Add(1)
			}
		}))
		t.Cleanup(ts.Close)

		cfg, tcsmock := setupConfigWithFakeTCS(t, true, true)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(ctx, svc)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Detect(cancelled_during_server_info_fetch) error = %v, want context.Canceled", err)
		}
		if len(svc.Vulnerabilities()) != 0 {
			t.Errorf("Detect(cancelled_during_server_info_fetch) findings = %d, want 0", len(svc.Vulnerabilities()))
		}
		if got := postRequests.Load(); got != 0 {
			t.Errorf("POST requests = %d, want 0", got)
		}
		if gotSecret := tcsmock.LastSecret(); gotSecret != "" {
			t.Errorf("tcsmock.LastSecret() = %q, want empty", gotSecret)
		}
	})

	t.Run("cancelled_during_verification_post", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		release := make(chan struct{})

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				_, _ = w.Write([]byte(`{"tp_size":1}`))
			case "/update_weights_from_tensor":
				_, _ = io.Copy(io.Discard, r.Body)
				cancel()
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}
		}))
		t.Cleanup(ts.Close)
		t.Cleanup(func() { close(release) })

		cfg, tcsmock := setupConfigWithFakeTCS(t, true, true)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(ctx, svc)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Detect(cancelled_during_verification_post) error = %v, want context.Canceled", err)
		}
		if len(svc.Vulnerabilities()) != 0 {
			t.Errorf("Detect(cancelled_during_verification_post) findings = %d, want 0", len(svc.Vulnerabilities()))
		}
		if gotSecret := tcsmock.LastSecret(); gotSecret != "" {
			t.Errorf("tcsmock.LastSecret() = %q, want empty", gotSecret)
		}
	})

	t.Run("deadline_exceeded_during_verification_post", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
		defer cancel()
		release := make(chan struct{})

		var postRequests atomic.Int32
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				_, _ = w.Write([]byte(`{"tp_size":1}`))
			case "/update_weights_from_tensor":
				_, _ = io.Copy(io.Discard, r.Body)
				postRequests.Add(1)
				select {
				case <-r.Context().Done():
				case <-release:
				}
			}
		}))
		t.Cleanup(ts.Close)
		t.Cleanup(func() { close(release) })

		cfg, tcsmock := setupConfigWithFakeTCS(t, true, true)
		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(ctx, svc)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("Detect(deadline_exceeded_during_verification_post) error = %v, want context.DeadlineExceeded", err)
		}
		if len(svc.Vulnerabilities()) != 0 {
			t.Errorf("Detect(deadline_exceeded_during_verification_post) findings = %d, want 0", len(svc.Vulnerabilities()))
		}
		if got := postRequests.Load(); got != 1 {
			t.Errorf("POST requests = %d, want 1", got)
		}
		if gotSecret := tcsmock.LastSecret(); gotSecret != "" {
			t.Errorf("tcsmock.LastSecret() = %q, want empty", gotSecret)
		}
	})

	t.Run("cancelled_during_has_interaction", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()

		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/model_info":
				_, _ = w.Write([]byte(`{"model_path":"/m","tokenizer_path":"/m"}`))
			case "/server_info":
				_, _ = w.Write([]byte(`{"tp_size":1}`))
			case "/update_weights_from_tensor":
				_, _ = w.Write([]byte(`{"success":true}`))
			}
		}))
		t.Cleanup(ts.Close)

		var tcsHits atomic.Int32
		tcsServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tcsHits.Add(1)
			cancel()
			<-r.Context().Done()
		}))
		t.Cleanup(tcsServer.Close)

		cfgProto := cpb.Config_builder{
			Clients: cpb.ClientsConfig_builder{
				CallbackServer: cbpb.CallbackserverConfig_builder{
					HttpPollConfig: cbpb.EndpointConfig_builder{
						PublicUri: proto.String(tcsServer.URL),
					}.Build(),
					HttpRecordConfig: cbpb.EndpointConfig_builder{
						PublicUri: proto.String(tcsServer.URL),
					}.Build(),
					DnsRecordConfig: cbpb.EndpointConfig_builder{
						PublicUri: proto.String(fakecallbackserver.DefaultDNSDomain),
					}.Build(),
				}.Build(),
			}.Build(),
		}.Build()
		cfg := config.FromProto(cfgProto)
		if err := callbackserver.Initialize(t.Context(), cfg); err != nil {
			t.Fatalf("callbackserver.Initialize() error = %v", err)
		}

		detector, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		svc := newWebServiceForTest(t, ts)
		err = detector.Detect(ctx, svc)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("Detect(cancelled_during_has_interaction) error = %v, want context.Canceled", err)
		}
		if len(svc.Vulnerabilities()) != 0 {
			t.Errorf("Detect(cancelled_during_has_interaction) findings = %d, want 0", len(svc.Vulnerabilities()))
		}
		if got := tcsHits.Load(); got != 1 {
			t.Errorf("tcsHits = %d, want 1", got)
		}
	})
}
