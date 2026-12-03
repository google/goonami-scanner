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

package cve202697229

import (
	"context"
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
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"google.golang.org/protobuf/testing/protocmp"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
	tspb "google.golang.org/protobuf/types/known/timestamppb"
)

const (
	vulnerableCILintError = "jobs:tsunami_check:rules:rule:exists:regexp is invalid: undefined error code: /(?~(?:Ā[[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})/"
	testSessionCookieVal  = "sess_valid_token"
)

type fakeProjectNode struct {
	FullPath       string
	CreatePipeline bool
}

type fakeGitLabOptions struct {
	subpathPrefix          string
	notGitLab              bool
	echoMode               bool
	signInStatus           int
	omitSignInCSRF         bool
	omitSignUpCSRF         bool
	omitSignUpForm         bool
	cookieOnlyMarker       bool
	customCookieName       string
	metaContentFirst       bool
	reversedInputAttrs     bool
	acceptedUsername       string
	acceptedPassword       string
	loginPostStatus        int
	omitLoginLocation      bool
	loginRedirectLocation  string
	dashboardStatus        int
	omitDashboardCSRF      bool
	projectsStatus         int
	projectsRawBody        string
	projects               []fakeProjectNode
	allowSelfRegistration  bool
	signUpRedirectLocation string
	currentUserStatus      int
	currentUserRawBody     string
	namespaceGID           string
	namespaceFullPath      string
	newProjectPageStatus   int
	createProjectStatus    int
	accountPageStatus      int
	omitAccountToken       bool
	ciLintStatus           int
	ciLintContentType      string
	benignCILintRawBody    string
	probeCILintRawBody     string
	oversizedCILint        bool
	patchedOnigmo          bool
	unrelatedProbeError    bool
	cancelOnPathSuffix     string
	cancelFn               context.CancelFunc
}

type fakeGitLabState struct {
	mu              sync.Mutex
	totalRequests   int
	loginAttempts   []string
	registeredUsers []string
	deletedUsers    []string
	createdProjects []string
	deletedProjects []string
	ciLintContents  []string
	observedHosts   []string
}

func (s *fakeGitLabState) snapshot() (total int, logins, regUsers, delUsers, createdProjs, delProjs, lints []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.totalRequests,
		append([]string(nil), s.loginAttempts...),
		append([]string(nil), s.registeredUsers...),
		append([]string(nil), s.deletedUsers...),
		append([]string(nil), s.createdProjects...),
		append([]string(nil), s.deletedProjects...),
		append([]string(nil), s.ciLintContents...)
}

func newFakeGitLabServer(t *testing.T, useTLS bool, opts fakeGitLabOptions) (*httptest.Server, *fakeGitLabState) {
	t.Helper()
	state := &fakeGitLabState{}
	prefix := strings.TrimRight(opts.subpathPrefix, "/")

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		bodyBytes, _ := io.ReadAll(r.Body)
		bodyStr := string(bodyBytes)
		r.Body = io.NopCloser(strings.NewReader(bodyStr))

		state.mu.Lock()
		state.totalRequests++
		state.observedHosts = append(state.observedHosts, r.Host)
		state.mu.Unlock()

		if opts.cancelOnPathSuffix != "" && opts.cancelFn != nil && strings.HasSuffix(r.URL.Path, opts.cancelOnPathSuffix) {
			opts.cancelFn()
		}

		if opts.echoMode {
			w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(bodyBytes)
			return
		}

		if prefix != "" {
			if !strings.HasPrefix(r.URL.Path, prefix+"/") && r.URL.Path != prefix {
				http.NotFound(w, r)
				return
			}
		}
		relPath := strings.TrimPrefix(r.URL.Path, prefix)
		if relPath == "" {
			relPath = "/"
		}

		if opts.notGitLab {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<html><head><meta name="csrf-token" content="generic-csrf"><meta property="og:site_name" content="OtherPortal"></head><body>Generic App</body></html>`))
			return
		}

		cookieName := "_gitlab_session"
		if opts.customCookieName != "" {
			cookieName = opts.customCookieName
		}

		metaTag := `<meta name="csrf-token" content="meta-csrf-tok">`
		if opts.metaContentFirst {
			metaTag = `<meta content="meta-csrf-tok" name="csrf-token">`
		}

		formInput := `<input type="hidden" name="authenticity_token" value="form-csrf-tok" autocomplete="off">`
		if opts.reversedInputAttrs {
			formInput = `<input type="hidden" value="form-csrf-tok" name="authenticity_token">`
		}

		switch {
		case r.Method == http.MethodGet && relPath == "/users/sign_in":
			w.Header().Add("Set-Cookie", cookieName+"=anon_sess; Path=/; HttpOnly")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			st := http.StatusOK
			if opts.signInStatus != 0 {
				st = opts.signInStatus
			}
			w.WriteHeader(st)
			if opts.omitSignInCSRF {
				_, _ = w.Write([]byte(`<html><body data-page="sessions:new">Sign in</body></html>`))
				return
			}
			markers := `data-page="sessions:new"`
			if opts.cookieOnlyMarker {
				markers = ""
			}
			signInForm := fmt.Sprintf(`<form action="%s/users/sign_in" method="post">%s</form>`, prefix, formInput)
			if opts.reversedInputAttrs {
				_, _ = w.Write([]byte(fmt.Sprintf(`<html><body %s>%s</body></html>`, markers, signInForm)))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`<html><head>%s</head><body %s>%s</body></html>`, metaTag, markers, signInForm)))
			return

		case r.Method == http.MethodPost && relPath == "/users/sign_in":
			_ = r.ParseForm()
			login := r.PostForm.Get("user[login]")
			pass := r.PostForm.Get("user[password]")
			tok := r.PostForm.Get("authenticity_token")

			state.mu.Lock()
			state.loginAttempts = append(state.loginAttempts, login+":"+pass)
			state.mu.Unlock()

			postSt := http.StatusFound
			if opts.loginPostStatus != 0 {
				postSt = opts.loginPostStatus
			}
			if tok == "" || opts.acceptedUsername == "" || login != opts.acceptedUsername || pass != opts.acceptedPassword {
				loc := prefix + "/users/sign_in"
				if opts.loginRedirectLocation != "" {
					loc = opts.loginRedirectLocation
				}
				if !opts.omitLoginLocation {
					w.Header().Set("Location", loc)
				}
				w.WriteHeader(postSt)
				return
			}
			w.Header().Add("Set-Cookie", cookieName+"="+testSessionCookieVal+"; Path=/; HttpOnly")
			loc := prefix + "/"
			if opts.loginRedirectLocation != "" {
				loc = opts.loginRedirectLocation
			}
			if !opts.omitLoginLocation {
				w.Header().Set("Location", loc)
			}
			w.WriteHeader(postSt)
			return

		case r.Method == http.MethodGet && relPath == "/users/sign_up":
			if !opts.allowSelfRegistration {
				http.NotFound(w, r)
				return
			}
			w.Header().Add("Set-Cookie", cookieName+"=signup_sess; Path=/; HttpOnly")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			if opts.omitSignUpForm {
				_, _ = w.Write([]byte(`<html><body>Registration closed</body></html>`))
				return
			}
			if opts.omitSignUpCSRF {
				_, _ = w.Write([]byte(`<html><body><form action="/users" method="post"><input name="new_user[username]"></form></body></html>`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(
				`<html><head>%s</head><body><form action="%s/users" method="post">%s<input name="new_user[username]"></form></body></html>`,
				metaTag, prefix, formInput,
			)))
			return

		case r.Method == http.MethodPost && relPath == "/users":
			_ = r.ParseForm()
			if r.PostForm.Get("_method") == "delete" {
				if r.PostForm.Get("authenticity_token") != "" && r.PostForm.Get("password") == ephemeralUserPassword {
					state.mu.Lock()
					state.deletedUsers = append(state.deletedUsers, r.PostForm.Get("username"))
					state.mu.Unlock()
				}
				w.WriteHeader(http.StatusFound)
				return
			}
			if !opts.allowSelfRegistration {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			username := r.PostForm.Get("new_user[username]")
			state.mu.Lock()
			state.registeredUsers = append(state.registeredUsers, username)
			state.mu.Unlock()

			w.Header().Add("Set-Cookie", cookieName+"="+testSessionCookieVal+"; Path=/; HttpOnly")
			loc := prefix + "/users/sign_up/welcome"
			if opts.signUpRedirectLocation != "" {
				loc = opts.signUpRedirectLocation
			}
			w.Header().Set("Location", loc)
			w.WriteHeader(http.StatusSeeOther)
			return

		case r.Method == http.MethodGet && relPath == "/-/profile/account":
			acctStatus := http.StatusOK
			if opts.accountPageStatus != 0 {
				acctStatus = opts.accountPageStatus
			}
			w.WriteHeader(acctStatus)
			if opts.omitAccountToken {
				_, _ = w.Write([]byte(`<html><body>Account</body></html>`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(
				`<html><body><form action="%s/users" method="post">%s</form></body></html>`,
				prefix, formInput,
			)))
			return

		case r.Method == http.MethodGet && relPath == "/dashboard/projects":
			if !strings.Contains(r.Header.Get("Cookie"), testSessionCookieVal) {
				w.Header().Set("Location", prefix+"/users/sign_in")
				w.WriteHeader(http.StatusFound)
				return
			}
			dashStatus := http.StatusOK
			if opts.dashboardStatus != 0 {
				dashStatus = opts.dashboardStatus
			}
			w.WriteHeader(dashStatus)
			if opts.omitDashboardCSRF {
				_, _ = w.Write([]byte(`<html><body>Projects</body></html>`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`<html><head>%s</head><body>Dashboard</body></html>`, metaTag)))
			return

		case r.Method == http.MethodPost && relPath == "/api/graphql":
			if r.Header.Get("X-CSRF-Token") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(bodyStr, "currentUser") {
				st := http.StatusOK
				if opts.currentUserStatus != 0 {
					st = opts.currentUserStatus
				}
				w.WriteHeader(st)
				if opts.currentUserRawBody != "" {
					_, _ = w.Write([]byte(opts.currentUserRawBody))
					return
				}
				nsGID := opts.namespaceGID
				if nsGID == "" {
					nsGID = "gid://gitlab/Namespaces::UserNamespace/42"
				}
				nsPath := opts.namespaceFullPath
				if nsPath == "" {
					nsPath = "gluser"
				}
				_, _ = w.Write([]byte(fmt.Sprintf(
					`{"data":{"currentUser":{"username":"gluser","namespace":{"id":%q,"fullPath":%q}}}}`,
					nsGID, nsPath,
				)))
				return
			}

			st := http.StatusOK
			if opts.projectsStatus != 0 {
				st = opts.projectsStatus
			}
			w.WriteHeader(st)
			if opts.projectsRawBody != "" {
				_, _ = w.Write([]byte(opts.projectsRawBody))
				return
			}
			type respNode struct {
				FullPath        string `json:"fullPath"`
				UserPermissions struct {
					CreatePipeline bool `json:"createPipeline"`
				} `json:"userPermissions"`
			}
			var nodes []respNode
			for _, p := range opts.projects {
				var n respNode
				n.FullPath = p.FullPath
				n.UserPermissions.CreatePipeline = p.CreatePipeline
				nodes = append(nodes, n)
			}
			nodesJSON, _ := json.Marshal(nodes)
			_, _ = w.Write([]byte(`{"data":{"projects":{"nodes":` + string(nodesJSON) + `}}}`))
			return

		case r.Method == http.MethodGet && relPath == "/projects/new":
			st := http.StatusOK
			if opts.newProjectPageStatus != 0 {
				st = opts.newProjectPageStatus
			}
			w.WriteHeader(st)
			_, _ = w.Write([]byte(fmt.Sprintf(
				`<html><head>%s</head><body><form action="%s/projects" method="post">%s</form></body></html>`,
				metaTag, prefix, formInput,
			)))
			return

		case r.Method == http.MethodPost && relPath == "/projects":
			_ = r.ParseForm()
			nsGID := opts.namespaceGID
			if nsGID == "" {
				nsGID = "gid://gitlab/Namespaces::UserNamespace/42"
			}
			wantNSID := nsGID[strings.LastIndex(nsGID, "/")+1:]
			if r.PostForm.Get("project[namespace_id]") != wantNSID || r.PostForm.Get("project[initialize_with_readme]") != "false" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			st := http.StatusFound
			if opts.createProjectStatus != 0 {
				st = opts.createProjectStatus
			}
			if st == http.StatusFound || st == http.StatusSeeOther || st == http.StatusOK {
				nsPath := opts.namespaceFullPath
				if nsPath == "" {
					nsPath = "gluser"
				}
				full := nsPath + "/" + r.PostForm.Get("project[path]")
				state.mu.Lock()
				state.createdProjects = append(state.createdProjects, full+":"+r.PostForm.Get("project[visibility_level]"))
				state.mu.Unlock()
				w.Header().Set("Location", prefix+"/"+full)
			}
			w.WriteHeader(st)
			return

		case r.Method == http.MethodPost && strings.HasSuffix(relPath, "/-/ci/lint"):
			if r.Header.Get("X-CSRF-Token") == "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			var rawLint map[string]any
			if err := json.Unmarshal(bodyBytes, &rawLint); err != nil || rawLint["dry_run"] != false {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			var lintReq ciLintRequest
			_ = json.Unmarshal(bodyBytes, &lintReq)
			state.mu.Lock()
			state.ciLintContents = append(state.ciLintContents, lintReq.Content)
			state.mu.Unlock()

			st := http.StatusOK
			if opts.ciLintStatus != 0 {
				st = opts.ciLintStatus
			}
			ct := "application/json; charset=utf-8"
			if opts.ciLintContentType != "" {
				ct = opts.ciLintContentType
			}
			w.Header().Set("Content-Type", ct)
			w.WriteHeader(st)
			if opts.oversizedCILint {
				_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBytes+64)))
				return
			}
			if lintReq.Content == benignCIYAML {
				if opts.benignCILintRawBody != "" {
					_, _ = w.Write([]byte(opts.benignCILintRawBody))
					return
				}
				_, _ = w.Write([]byte(`{"valid":true,"errors":[],"jobs":[{"name":"tsunami_check"}]}`))
				return
			}
			if opts.probeCILintRawBody != "" {
				_, _ = w.Write([]byte(opts.probeCILintRawBody))
				return
			}
			if opts.patchedOnigmo {
				_, _ = w.Write([]byte(`{"valid":true,"errors":[],"jobs":[{"name":"tsunami_check"}]}`))
				return
			}
			if opts.unrelatedProbeError {
				_, _ = w.Write([]byte(`{"valid":false,"errors":["jobs:tsunami_check:rules:rule:exists:regexp is invalid: invalid perl operator: (?~","unrelated undefined error code"],"jobs":[]}`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`{"valid":false,"errors":[%q],"jobs":[]}`, vulnerableCILintError)))
			return

		case r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("_method") == "delete" && r.PostForm.Get("authenticity_token") != "" {
				state.mu.Lock()
				state.deletedProjects = append(state.deletedProjects, strings.TrimPrefix(relPath, "/"))
				state.mu.Unlock()
				w.WriteHeader(http.StatusFound)
				return
			}
		}

		http.NotFound(w, r)
	})

	var srv *httptest.Server
	if useTLS {
		srv = httptest.NewTLSServer(handler)
	} else {
		srv = httptest.NewServer(handler)
	}
	t.Cleanup(srv.Close)
	return srv, state
}

func newWebServiceForServer(t *testing.T, srv *httptest.Server, serviceName string, httpMethods, sslVersions []string, appRoot string) *nspb.NetworkService {
	t.Helper()
	host, portStr, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) unexpected error: %v", srv.Listener.Addr().String(), err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) unexpected error: %v", portStr, err)
	}
	builder := nspb.NetworkService_builder{
		ServiceName:          serviceName,
		TransportProtocol:    npb.TransportProtocol_TCP,
		SupportedHttpMethods: httpMethods,
		SupportedSslVersions: sslVersions,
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
	return builder.Build()
}

func wantVerifiedReport(service *nspb.NetworkService, fixedTime time.Time, baseURL, projectPath, authMode string) *dpb.DetectionReportList {
	vuln := baseVulnerability()
	detail := fmt.Sprintf(
		"Verified GitLab CVE-2026-97229 Onigmo 32-bit quantifier length overflow on %s/%s/-/ci/lint (mode=%s): %s",
		baseURL,
		projectPath,
		authMode,
		vulnerableCILintError,
	)
	vuln.SetAdditionalDetails([]*vpb.AdditionalDetail{
		vpb.AdditionalDetail_builder{
			Description: "Differential CI Lint Onigmo Regex Compilation Verification",
			TextData: vpb.TextData_builder{
				Text: detail,
			}.Build(),
		}.Build(),
	})
	return dpb.DetectionReportList_builder{
		DetectionReports: []*dpb.DetectionReport{
			dpb.DetectionReport_builder{
				TargetInfo: rpb.TargetInfo_builder{
					NetworkEndpoints: []*npb.NetworkEndpoint{service.GetNetworkEndpoint()},
				}.Build(),
				NetworkService:     service,
				DetectionTimestamp: tspb.New(fixedTime),
				DetectionStatus:    dpb.DetectionStatus_VULNERABILITY_VERIFIED,
				Vulnerability:      vuln,
			}.Build(),
		},
	}.Build()
}

func TestAllDetectorsRegistration(t *testing.T) {
	wantAdvisory := []*vpb.Vulnerability{
		vpb.Vulnerability_builder{
			MainId: vpb.VulnerabilityId_builder{
				Publisher: vulnReportPublisher,
				Value:     vulnReportID,
			}.Build(),
			RelatedId: []*vpb.VulnerabilityId{
				vpb.VulnerabilityId_builder{
					Publisher: "CVE",
					Value:     "CVE-2026-97229",
				}.Build(),
			},
			Severity:       vpb.Severity_CRITICAL,
			Title:          vulnReportTitle,
			Description:    vulnDescription,
			Recommendation: vulnRecommendation,
		}.Build(),
	}

	tests := []struct {
		name     string
		wantName string
	}{
		{
			name:     "when_package_imported_registers_detector_and_isolated_advisory",
			wantName: moduleName,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			detectors, err := module.AllDetectors(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("module.AllDetectors() unexpected error: %v", err)
			}
			var found module.VulnDetector
			for _, d := range detectors {
				if d.Name() == tc.wantName {
					found = d
					break
				}
			}
			if found == nil {
				t.Fatalf("module.AllDetectors() missing %q", tc.wantName)
			}

			got := found.Advisories()
			if diff := cmp.Diff(wantAdvisory, got, protocmp.Transform()); diff != "" {
				t.Errorf("Advisories() diff (-want +got):\n%s", diff)
			}

			got[0].SetTitle("mutated")
			if second := found.Advisories(); second[0].GetTitle() == "mutated" {
				t.Errorf("Advisories()[0].GetTitle() = %q, want isolated clone %q", second[0].GetTitle(), vulnReportTitle)
			}
		})
	}
}

func TestNew(t *testing.T) {
	origFlag := *EnableSelfRegistrationFlag
	t.Cleanup(func() {
		*EnableSelfRegistrationFlag = origFlag
	})

	tests := []struct {
		name        string
		cfg         *config.Config
		flagVal     bool
		wantSelfReg bool
	}{
		{
			name:        "when_nil_config_defaults_config_and_disables_self_registration",
			cfg:         nil,
			flagVal:     false,
			wantSelfReg: false,
		},
		{
			name:        "when_flag_disabled_constructs_module_with_self_registration_false",
			cfg:         config.Default(),
			flagVal:     false,
			wantSelfReg: false,
		},
		{
			name:        "when_flag_enabled_constructs_module_with_self_registration_true",
			cfg:         config.Default(),
			flagVal:     true,
			wantSelfReg: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			*EnableSelfRegistrationFlag = tc.flagVal
			det, err := New(t.Context(), tc.cfg)
			if err != nil {
				t.Fatalf("New(%v) unexpected error: %v", tc.cfg, err)
			}
			mod := det.(*Module)
			if mod.coreConfig == nil {
				t.Errorf("New(%v) coreConfig = nil, want non-nil config", tc.cfg)
			}
			if mod.enableSelfRegistration != tc.wantSelfReg {
				t.Errorf("New(%v) enableSelfRegistration = %t, want %t", tc.cfg, mod.enableSelfRegistration, tc.wantSelfReg)
			}
			if nonce := mod.nonceFn(); len(nonce) != 8 {
				t.Errorf("nonceFn() = %q (len=%d), want 8-char hex nonce", nonce, len(nonce))
			}
		})
	}
}

func TestDetect_ServiceFilteringAndRootSelection(t *testing.T) {
	fixedTime := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name           string
		nilService     bool
		useTLS         bool
		serviceName    string
		httpMethods    []string
		sslVersions    []string
		appRoot        string
		subpathPrefix  string
		wantFindings   bool
		wantZeroProbes bool
	}{
		{
			name:           "when_nil_service_returns_no_findings",
			nilService:     true,
			wantFindings:   false,
			wantZeroProbes: true,
		},
		{
			name:           "when_non_web_service_without_supported_http_methods_skips_without_probing",
			serviceName:    "http",
			httpMethods:    nil,
			wantFindings:   false,
			wantZeroProbes: true,
		},
		{
			name:         "when_unknown_service_name_with_supported_http_methods_on_ephemeral_port_returns_finding",
			serviceName:  "unknown",
			httpMethods:  []string{"GET"},
			wantFindings: true,
		},
		{
			name:         "when_tls_web_service_with_supported_ssl_versions_returns_finding",
			useTLS:       true,
			serviceName:  "tcpwrapped",
			httpMethods:  []string{"GET"},
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: true,
		},
		{
			name:          "when_application_root_subpath_set_probes_subpath_and_returns_finding",
			serviceName:   "unknown",
			httpMethods:   []string{"GET"},
			appRoot:       "/gitlab",
			subpathPrefix: "/gitlab",
			wantFindings:  true,
		},
		{
			name:         "when_unsafe_application_root_with_traversal_ignores_subpath_and_uses_web_root",
			serviceName:  "unknown",
			httpMethods:  []string{"GET"},
			appRoot:      "/../admin",
			wantFindings: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, state := newFakeGitLabServer(t, tc.useTLS, fakeGitLabOptions{
				subpathPrefix:    tc.subpathPrefix,
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				projects: []fakeProjectNode{
					{FullPath: "root/ci-app", CreatePipeline: true},
				},
			})

			var svc *nspb.NetworkService
			if !tc.nilService {
				svc = newWebServiceForServer(t, srv, tc.serviceName, tc.httpMethods, tc.sslVersions, tc.appRoot)
			}

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			mod.nowFn = func() time.Time { return fixedTime }

			got, err := mod.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}

			totalReqs, _, _, _, _, _, _ := state.snapshot()
			if tc.wantZeroProbes && totalReqs != 0 {
				t.Errorf("Detect(%v) server requests = %d, want 0", svc, totalReqs)
			}

			if !tc.wantFindings {
				if len(got.GetDetectionReports()) != 0 {
					t.Errorf("Detect(%v) = %v, want no findings", svc, got)
				}
				return
			}

			scheme := "http"
			if tc.useTLS {
				scheme = "https"
			}
			wantBaseURL := fmt.Sprintf("%s://%s%s", scheme, srv.Listener.Addr().String(), tc.subpathPrefix)
			want := wantVerifiedReport(svc, fixedTime, wantBaseURL, "root/ci-app", "default_credentials")
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Detect(%v) diff (-want +got):\n%s", svc, diff)
			}
		})
	}
}

func TestDetect_DefaultCredentialsAndDifferentialCILint(t *testing.T) {
	fixedTime := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name               string
		enableSelfReg      bool
		opts               fakeGitLabOptions
		wantFindings       bool
		wantProjectPath    string
		wantLoginCount     int
		wantCreatedProject []string
		wantDeletedProject []string
	}{
		{
			name:          "when_default_root_credentials_and_writable_project_vulnerable_returns_finding",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "password",
				projects: []fakeProjectNode{
					{FullPath: "group/readonly-proj", CreatePipeline: false},
					{FullPath: "group/writable-proj", CreatePipeline: true},
				},
			},
			wantFindings:    true,
			wantProjectPath: "group/writable-proj",
			wantLoginCount:  2,
		},
		{
			name:          "when_third_default_credential_has_no_projects_and_self_reg_enabled_creates_and_cleans_up_project",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:  "admin",
				acceptedPassword:  "5iveL!fe",
				namespaceGID:      "gid://gitlab/Namespaces::UserNamespace/7",
				namespaceFullPath: "admin",
			},
			wantFindings:       true,
			wantProjectPath:    "admin/glcheck-aabbccdd",
			wantLoginCount:     3,
			wantCreatedProject: []string{"admin/glcheck-aabbccdd:0"},
			wantDeletedProject: []string{"admin/glcheck-aabbccdd"},
		},
		{
			name:          "when_admin_authenticated_without_projects_and_self_reg_disabled_skips_project_creation",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
			},
			wantFindings:   false,
			wantLoginCount: 1,
		},
		{
			name:          "when_patched_gitlab_compiles_overflow_probe_validly_stops_after_first_admin_login",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:      "root",
				acceptedPassword:      "5iveL!fe",
				allowSelfRegistration: true,
				patchedOnigmo:         true,
				projects: []fakeProjectNode{
					{FullPath: "root/patched-proj", CreatePipeline: true},
				},
			},
			wantFindings:   false,
			wantLoginCount: 1,
		},
		{
			name:          "when_patched_gitlab_uses_ephemeral_admin_project_deletes_project_and_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				patchedOnigmo:     true,
				namespaceFullPath: "root",
			},
			wantFindings:       false,
			wantLoginCount:     1,
			wantCreatedProject: []string{"root/glcheck-aabbccdd:0"},
			wantDeletedProject: []string{"root/glcheck-aabbccdd"},
		},
		{
			name:          "when_pre_19_2_gitlab_rejects_benign_exists_regexp_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				benignCILintRawBody: `{"valid":false,"errors":["jobs:tsunami_check:rules:rule:exists config contains unknown keys: regexp"],"jobs":[]}`,
				projects: []fakeProjectNode{
					{FullPath: "root/legacy-proj", CreatePipeline: true},
				},
			},
			wantFindings:   false,
			wantLoginCount: 1,
		},
		{
			name:          "when_benign_ci_lint_omits_expected_job_name_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				benignCILintRawBody: `{"valid":true,"errors":[],"jobs":[{"name":"other_job"}]}`,
				projects: []fakeProjectNode{
					{FullPath: "root/other-proj", CreatePipeline: true},
				},
			},
			wantFindings:   false,
			wantLoginCount: 1,
		},
		{
			name:          "when_overflow_probe_returns_unrelated_validation_error_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				unrelatedProbeError: true,
				projects: []fakeProjectNode{
					{FullPath: "root/unrelated-proj", CreatePipeline: true},
				},
			},
			wantFindings:   false,
			wantLoginCount: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, state := newFakeGitLabServer(t, false, tc.opts)
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			mod.enableSelfRegistration = tc.enableSelfReg
			mod.nowFn = func() time.Time { return fixedTime }
			mod.nonceFn = func() string { return "aabbccdd" }

			got, err := mod.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}

			_, logins, regUsers, _, createdProjs, delProjs, _ := state.snapshot()
			if len(logins) != tc.wantLoginCount {
				t.Errorf("Detect(%v) login attempts = %v (len=%d), want len %d", svc, logins, len(logins), tc.wantLoginCount)
			}
			if len(regUsers) != 0 {
				t.Errorf("Detect(%v) registered users = %v, want empty", svc, regUsers)
			}
			if diff := cmp.Diff(tc.wantCreatedProject, createdProjs); diff != "" {
				t.Errorf("Detect(%v) createdProjects diff (-want +got):\n%s", svc, diff)
			}
			if diff := cmp.Diff(tc.wantDeletedProject, delProjs); diff != "" {
				t.Errorf("Detect(%v) deletedProjects diff (-want +got):\n%s", svc, diff)
			}

			if !tc.wantFindings {
				if len(got.GetDetectionReports()) != 0 {
					t.Errorf("Detect(%v) = %v, want no findings", svc, got)
				}
				return
			}

			baseURL := "http://" + srv.Listener.Addr().String()
			want := wantVerifiedReport(svc, fixedTime, baseURL, tc.wantProjectPath, "default_credentials")
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Detect(%v) diff (-want +got):\n%s", svc, diff)
			}
		})
	}
}

func TestDetect_SelfRegistrationAndCleanup(t *testing.T) {
	fixedTime := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name               string
		enableSelfReg      bool
		opts               fakeGitLabOptions
		wantFindings       bool
		wantRegisteredUser []string
		wantDeletedUser    []string
		wantCreatedProject []string
		wantDeletedProject []string
	}{
		{
			name:          "when_self_registration_succeeds_on_vulnerable_gitlab_deletes_project_and_user_and_returns_finding",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				namespaceGID:          "gid://gitlab/Namespaces::UserNamespace/99",
				namespaceFullPath:     "glcheck_11223344",
			},
			wantFindings:       true,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
			wantCreatedProject: []string{"glcheck_11223344/glcheck-11223344:0"},
			wantDeletedProject: []string{"glcheck_11223344/glcheck-11223344"},
		},
		{
			name:          "when_self_registration_succeeds_on_patched_gitlab_deletes_project_and_user_and_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				patchedOnigmo:         true,
				namespaceGID:          "gid://gitlab/Namespaces::UserNamespace/99",
				namespaceFullPath:     "glcheck_11223344",
			},
			wantFindings:       false,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
			wantCreatedProject: []string{"glcheck_11223344/glcheck-11223344:0"},
			wantDeletedProject: []string{"glcheck_11223344/glcheck-11223344"},
		},
		{
			name:          "when_self_registration_disabled_does_not_register_user",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
			},
			wantFindings: false,
		},
		{
			name:          "when_sign_up_requires_admin_approval_almost_there_redirect_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration:  true,
				signUpRedirectLocation: "/users/almost_there",
			},
			wantFindings:       false,
			wantRegisteredUser: []string{"glcheck_11223344"},
		},
		{
			name:          "when_project_creation_fails_after_self_registration_still_deletes_ephemeral_user",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				createProjectStatus:   http.StatusUnprocessableEntity,
				namespaceFullPath:     "glcheck_11223344",
			},
			wantFindings:       false,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
		},
		{
			name:          "when_dashboard_missing_csrf_after_self_registration_still_deletes_ephemeral_user",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				omitDashboardCSRF:     true,
			},
			wantFindings:       false,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
		},
		{
			name:          "when_account_deletion_page_unavailable_completes_gracefully_and_returns_finding",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				accountPageStatus:     http.StatusForbidden,
				namespaceFullPath:     "glcheck_11223344",
			},
			wantFindings:       true,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantCreatedProject: []string{"glcheck_11223344/glcheck-11223344:0"},
			wantDeletedProject: []string{"glcheck_11223344/glcheck-11223344"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, state := newFakeGitLabServer(t, false, tc.opts)
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			mod.enableSelfRegistration = tc.enableSelfReg
			mod.nowFn = func() time.Time { return fixedTime }
			mod.nonceFn = func() string { return "11223344" }

			got, err := mod.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}

			_, _, regUsers, delUsers, createdProjs, delProjs, _ := state.snapshot()
			if diff := cmp.Diff(tc.wantRegisteredUser, regUsers); diff != "" {
				t.Errorf("Detect(%v) registeredUsers diff (-want +got):\n%s", svc, diff)
			}
			if diff := cmp.Diff(tc.wantDeletedUser, delUsers); diff != "" {
				t.Errorf("Detect(%v) deletedUsers diff (-want +got):\n%s", svc, diff)
			}
			if diff := cmp.Diff(tc.wantCreatedProject, createdProjs); diff != "" {
				t.Errorf("Detect(%v) createdProjects diff (-want +got):\n%s", svc, diff)
			}
			if diff := cmp.Diff(tc.wantDeletedProject, delProjs); diff != "" {
				t.Errorf("Detect(%v) deletedProjects diff (-want +got):\n%s", svc, diff)
			}

			if !tc.wantFindings {
				if len(got.GetDetectionReports()) != 0 {
					t.Errorf("Detect(%v) = %v, want no findings", svc, got)
				}
				return
			}

			baseURL := "http://" + srv.Listener.Addr().String()
			want := wantVerifiedReport(svc, fixedTime, baseURL, "glcheck_11223344/glcheck-11223344", "self_registration")
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Detect(%v) diff (-want +got):\n%s", svc, diff)
			}
		})
	}
}

func TestDetect_NegativesEdgeCasesAndTokenVariants(t *testing.T) {
	fixedTime := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name            string
		enableSelfReg   bool
		opts            fakeGitLabOptions
		wantFindings    bool
		wantProjectPath string
	}{
		{
			name:         "when_echo_server_reflects_requests_returns_no_findings",
			opts:         fakeGitLabOptions{echoMode: true},
			wantFindings: false,
		},
		{
			name:         "when_non_gitlab_html_page_has_csrf_meta_without_gitlab_markers_returns_no_findings",
			opts:         fakeGitLabOptions{notGitLab: true},
			wantFindings: false,
		},
		{
			name:         "when_gitlab_sign_in_page_omits_csrf_tokens_returns_no_findings",
			opts:         fakeGitLabOptions{omitSignInCSRF: true},
			wantFindings: false,
		},
		{
			name: "when_login_redirects_to_password_reset_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:      "root",
				acceptedPassword:      "5iveL!fe",
				loginRedirectLocation: "/users/password/edit?reset_password_token=abc",
			},
			wantFindings: false,
		},
		{
			name: "when_ci_lint_returns_html_instead_of_json_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				ciLintContentType: "text/html; charset=utf-8",
				projects:          []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
			wantFindings: false,
		},
		{
			name: "when_ci_lint_returns_malformed_json_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				benignCILintRawBody: `{not-valid-json`,
				projects:            []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
			wantFindings: false,
		},
		{
			name: "when_ci_lint_returns_oversized_response_exceeding_max_bytes_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				oversizedCILint:  true,
				projects:         []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
			wantFindings: false,
		},
		{
			name: "when_graphql_projects_contains_unsafe_paths_skips_unsafe_nodes_and_picks_valid_project",
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				projects: []fakeProjectNode{
					{FullPath: "../admin/evil", CreatePipeline: true},
					{FullPath: "/leading/slash", CreatePipeline: true},
					{FullPath: "bad?query=1", CreatePipeline: true},
					{FullPath: "nonascii\u0080path", CreatePipeline: true},
					{FullPath: "safe-group/safe-proj", CreatePipeline: true},
				},
			},
			wantFindings:    true,
			wantProjectPath: "safe-group/safe-proj",
		},
		{
			name:          "when_graphql_current_user_has_invalid_namespace_gid_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				projectsRawBody:  `{malformed`,
				namespaceGID:     "invalid_gid_without_slash/",
			},
			wantFindings: false,
		},
		{
			name: "when_custom_cookie_prefix_content_first_meta_and_value_first_input_used_returns_finding",
			opts: fakeGitLabOptions{
				cookieOnlyMarker:   true,
				customCookieName:   "corp_gitlab_session",
				metaContentFirst:   true,
				reversedInputAttrs: true,
				acceptedUsername:   "root",
				acceptedPassword:   "5iveL!fe",
				projects:           []fakeProjectNode{{FullPath: "root/alt-html", CreatePipeline: true}},
			},
			wantFindings:    true,
			wantProjectPath: "root/alt-html",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newFakeGitLabServer(t, false, tc.opts)
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			mod.enableSelfRegistration = tc.enableSelfReg
			mod.nowFn = func() time.Time { return fixedTime }

			got, err := mod.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}

			if !tc.wantFindings {
				if len(got.GetDetectionReports()) != 0 {
					t.Errorf("Detect(%v) = %v, want no findings", svc, got)
				}
				return
			}

			baseURL := "http://" + srv.Listener.Addr().String()
			want := wantVerifiedReport(svc, fixedTime, baseURL, tc.wantProjectPath, "default_credentials")
			if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Detect(%v) diff (-want +got):\n%s", svc, diff)
			}
		})
	}
}

func TestDetect_EndpointAndClientErrors(t *testing.T) {
	srv, _ := newFakeGitLabServer(t, false, fakeGitLabOptions{})
	validSvc := newWebServiceForServer(t, srv, "http", []string{"GET"}, nil, "")
	missingAddrSvc := nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET"},
		NetworkEndpoint:      &npb.NetworkEndpoint{},
	}.Build()
	badCfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			HttpClient: new("unregistered_http_client"),
		}.Build(),
	}.Build())

	tests := []struct {
		name        string
		cfg         *config.Config
		svc         *nspb.NetworkService
		wantMissing bool
	}{
		{
			name:        "when_web_service_missing_endpoint_address_returns_missing_address_error",
			cfg:         config.Default(),
			svc:         missingAddrSvc,
			wantMissing: true,
		},
		{
			name: "when_unregistered_http_client_configured_returns_error",
			cfg:  badCfg,
			svc:  validSvc,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			det, err := New(t.Context(), tc.cfg)
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			got, err := det.Detect(t.Context(), tc.svc)
			if err == nil {
				t.Errorf("Detect(%v) = (%v, nil), want non-nil error", tc.svc, got)
			}
			if tc.wantMissing && !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
				t.Errorf("Detect(%v) error = %v, want errors.Is(_, %v)", tc.svc, err, netendpoint.ErrEndpointMissingAddress)
			}
			if got != nil {
				t.Errorf("Detect(%v) = %v, want nil", tc.svc, got)
			}
		})
	}
}

func TestDetect_ContextCancellation(t *testing.T) {
	cancelTests := []struct {
		name               string
		preCancel          bool
		cancelOnPathSuffix string
		enableSelfReg      bool
		wantCleanedUp      bool
	}{
		{
			name:      "when_context_canceled_before_detect_returns_context_canceled",
			preCancel: true,
		},
		{
			name:               "when_context_canceled_during_sign_in_probe_returns_context_canceled",
			cancelOnPathSuffix: "/users/sign_in",
		},
		{
			name:               "when_context_canceled_during_ci_lint_still_cleans_up_ephemeral_project_and_user",
			cancelOnPathSuffix: "/-/ci/lint",
			enableSelfReg:      true,
			wantCleanedUp:      true,
		},
	}

	for _, tc := range cancelTests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.preCancel {
				cancel()
			}

			srv, state := newFakeGitLabServer(t, false, fakeGitLabOptions{
				allowSelfRegistration: tc.enableSelfReg,
				namespaceFullPath:     "glcheck_cancel01",
				cancelOnPathSuffix:    tc.cancelOnPathSuffix,
				cancelFn:              cancel,
			})
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			mod.enableSelfRegistration = tc.enableSelfReg
			mod.nonceFn = func() string { return "cancel01" }

			got, err := mod.Detect(ctx, svc)
			if !errors.Is(err, context.Canceled) {
				t.Errorf("Detect(%v) error = %v, want errors.Is(_, %v)", svc, err, context.Canceled)
			}
			if got != nil {
				t.Errorf("Detect(%v) = %v, want nil", svc, got)
			}

			if tc.wantCleanedUp {
				_, _, _, delUsers, _, delProjs, _ := state.snapshot()
				if diff := cmp.Diff([]string{"glcheck_cancel01"}, delUsers); diff != "" {
					t.Errorf("Detect(%v) deletedUsers on cancel diff (-want +got):\n%s", svc, diff)
				}
				if diff := cmp.Diff([]string{"glcheck_cancel01/glcheck-cancel01"}, delProjs); diff != "" {
					t.Errorf("Detect(%v) deletedProjects on cancel diff (-want +got):\n%s", svc, diff)
				}
			}
		})
	}
}

func TestDetect_ClosedPort(t *testing.T) {
	tests := []struct {
		name string
	}{
		{name: "when_target_port_closed_returns_no_findings_and_nil_error"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newFakeGitLabServer(t, false, fakeGitLabOptions{})
			svc := newWebServiceForServer(t, srv, "http", []string{"GET"}, nil, "")
			srv.Close()

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			got, err := det.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error on closed port: %v", svc, err)
			}
			if len(got.GetDetectionReports()) != 0 {
				t.Errorf("Detect(%v) = %v, want no findings", svc, got)
			}
		})
	}
}

func TestDetect_HTTPFailureStatuses(t *testing.T) {
	failureTests := []struct {
		name          string
		enableSelfReg bool
		opts          fakeGitLabOptions
	}{
		{
			name: "when_sign_in_page_returns_service_unavailable_returns_no_findings",
			opts: fakeGitLabOptions{signInStatus: http.StatusServiceUnavailable},
		},
		{
			name: "when_sign_in_post_returns_200_without_redirect_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				loginPostStatus:  http.StatusOK,
			},
		},
		{
			name: "when_sign_in_post_returns_302_without_location_header_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				omitLoginLocation: true,
			},
		},
		{
			name: "when_admin_dashboard_returns_500_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				dashboardStatus:  http.StatusInternalServerError,
			},
		},
		{
			name: "when_admin_dashboard_omits_csrf_meta_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				omitDashboardCSRF: true,
			},
		},
		{
			name:          "when_graphql_projects_and_current_user_return_500_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				projectsStatus:    http.StatusInternalServerError,
				currentUserStatus: http.StatusInternalServerError,
			},
		},
		{
			name:          "when_graphql_current_user_is_null_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:   "root",
				acceptedPassword:   "5iveL!fe",
				currentUserRawBody: `{"data":{"currentUser":null}}`,
			},
		},
		{
			name: "when_ci_lint_endpoint_returns_403_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				ciLintStatus:     http.StatusForbidden,
				projects:         []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
		},
		{
			name:          "when_sign_up_page_omits_form_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				omitSignUpForm:        true,
			},
		},
		{
			name:          "when_sign_up_page_omits_csrf_token_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				omitSignUpCSRF:        true,
			},
		},
		{
			name:          "when_self_registered_dashboard_returns_500_and_account_omits_token_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				dashboardStatus:       http.StatusInternalServerError,
				omitAccountToken:      true,
			},
		},
	}

	for _, tc := range failureTests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newFakeGitLabServer(t, false, tc.opts)
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			mod.enableSelfRegistration = tc.enableSelfReg

			got, err := mod.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}
			if len(got.GetDetectionReports()) != 0 {
				t.Errorf("Detect(%v) = %v, want no findings", svc, got)
			}
		})
	}
}
