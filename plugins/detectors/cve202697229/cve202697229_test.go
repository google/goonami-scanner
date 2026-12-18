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
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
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
	vulnerableCILintError          = "jobs:tsunami_check:rules:rule:exists:regexp is invalid: undefined error code: /(?~(?:Ā[[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})/"
	sanitizedVulnerableCILintError = "jobs:tsunami_check:rules:rule:exists:regexp is invalid: undefined error code: /(?~(?: [[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})/"
	testSessionCookieVal           = "sess_valid_token"
)

type fakeProjectNode struct {
	FullPath       string
	CreatePipeline bool
}

type fakeGitLabOptions struct {
	subpathPrefix                 string
	notGitLab                     bool
	notGitLabOnHostPrefix         string
	echoMode                      bool
	signInStatus                  int
	customSignInBody              string
	customDashboardCSRF           string
	customVulnerableError         string
	omitSignInCSRF                bool
	omitSignUpCSRF                bool
	omitSignUpForm                bool
	cookieOnlyMarker              bool
	customCookieName              string
	metaContentFirst              bool
	reversedInputAttrs            bool
	acceptedUsername              string
	acceptedPassword              string
	loginPostStatus               int
	hijackLoginAttempts           int
	oversizedLoginBody            bool
	omitLoginLocation             bool
	loginRedirectLocation         string
	dashboardStatus               int
	omitDashboardCSRF             bool
	projectsStatus                int
	projectsRawBody               string
	projects                      []fakeProjectNode
	allowSelfRegistration         bool
	legacySignUpFieldName         bool
	signUpRedirectLocation        string
	currentUserStatus             int
	currentUserRawBody            string
	namespaceGID                  string
	namespaceFullPath             string
	newProjectPageStatus          int
	omitNewProjectToken           bool
	createProjectStatus           int
	forceCreateProjectLocation    bool
	omitCreateProjectLocation     bool
	createProjectRedirectLocation string
	createProjectRedirectQuery    string
	accountPageStatus             int
	omitAccountToken              bool
	deleteProjectStatus           int
	deleteProjectRedirectLocation string
	deleteUserStatus              int
	deleteUserRedirectLocation    string
	ciLintStatus                  int
	probeCILintStatus             int
	ciLintContentType             string
	benignCILintRawBody           string
	probeCILintRawBody            string
	oversizedCILint               bool
	oversizedProbeOnly            bool
	oversizedPadLen               int
	patchedOnigmo                 bool
	unrelatedProbeError           bool
	cancelOnPathSuffix            string
	cancelFn                      context.CancelFunc
}

type fakeGitLabState struct {
	mu                     sync.Mutex
	totalRequests          int
	requestedPaths         []string
	loginAttempts          []string
	submittedSignInTokens  []string
	submittedProjectTokens []string
	registeredUsers        []string
	registeredPasswords    []string
	deletedUsers           []string
	deletedPasswords       []string
	createdProjects        []string
	deletedProjects        []string
	ciLintContents         []string
	observedHosts          []string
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
		state.requestedPaths = append(state.requestedPaths, r.URL.Path)
		state.observedHosts = append(state.observedHosts, r.Host)
		state.mu.Unlock()

		if opts.cancelOnPathSuffix != "" && opts.cancelFn != nil && strings.HasSuffix(r.URL.Path, opts.cancelOnPathSuffix) {
			opts.cancelFn()
			select {
			case <-r.Context().Done():
			case <-time.After(time.Second):
			}
			return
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

		if opts.notGitLab || (opts.notGitLabOnHostPrefix != "" && strings.HasPrefix(r.Host, opts.notGitLabOnHostPrefix)) {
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
			if opts.customSignInBody != "" {
				_, _ = w.Write([]byte(opts.customSignInBody))
				return
			}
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
			state.submittedSignInTokens = append(state.submittedSignInTokens, tok)
			attemptNum := len(state.loginAttempts)
			state.mu.Unlock()

			if opts.hijackLoginAttempts > 0 && attemptNum <= opts.hijackLoginAttempts {
				if hj, ok := w.(http.Hijacker); ok {
					conn, _, hijackErr := hj.Hijack()
					if hijackErr == nil {
						_ = conn.Close()
						return
					}
				}
			}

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
			if opts.oversizedLoginBody {
				_, _ = w.Write([]byte(strings.Repeat("x", maxResponseBytes+64)))
			}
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
			signUpUserField := "new_user[username]"
			if opts.legacySignUpFieldName {
				signUpUserField = "user[username]"
			}
			_, _ = w.Write([]byte(fmt.Sprintf(
				`<html><head>%s</head><body><form action="%s/users" method="post">%s<input name="%s"></form></body></html>`,
				metaTag, prefix, formInput, signUpUserField,
			)))
			return

		case r.Method == http.MethodPost && relPath == "/users":
			_ = r.ParseForm()
			if r.PostForm.Get("_method") == "delete" {
				delPass := r.PostForm.Get("password")
				if r.PostForm.Get("authenticity_token") != "" && delPass != "" {
					state.mu.Lock()
					state.deletedUsers = append(state.deletedUsers, r.PostForm.Get("username"))
					state.deletedPasswords = append(state.deletedPasswords, delPass)
					state.mu.Unlock()
				}
				delStatus := http.StatusSeeOther
				if opts.deleteUserStatus != 0 {
					delStatus = opts.deleteUserStatus
				}
				delLoc := prefix + "/users/sign_in"
				if opts.deleteUserRedirectLocation != "" {
					delLoc = opts.deleteUserRedirectLocation
				}
				w.Header().Set("Location", delLoc)
				w.WriteHeader(delStatus)
				return
			}
			if !opts.allowSelfRegistration {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			username := r.PostForm.Get("new_user[username]")
			email := r.PostForm.Get("new_user[email]")
			password := r.PostForm.Get("new_user[password]")
			if username == "" || !strings.HasSuffix(email, "@example.invalid") || password == "" {
				w.WriteHeader(http.StatusUnprocessableEntity)
				return
			}
			state.mu.Lock()
			state.registeredUsers = append(state.registeredUsers, username)
			state.registeredPasswords = append(state.registeredPasswords, password)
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
			dashMeta := metaTag
			if opts.customDashboardCSRF != "" {
				dashMeta = fmt.Sprintf(`<meta name="csrf-token" content="%s">`, opts.customDashboardCSRF)
			}
			_, _ = w.Write([]byte(fmt.Sprintf(`<html><head>%s</head><body>Dashboard</body></html>`, dashMeta)))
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
			if opts.omitNewProjectToken {
				_, _ = w.Write([]byte(`<html><body>New project</body></html>`))
				return
			}
			_, _ = w.Write([]byte(fmt.Sprintf(
				`<html><head>%s</head><body><form action="%s/projects" method="post">%s</form></body></html>`,
				metaTag, prefix, formInput,
			)))
			return

		case r.Method == http.MethodPost && relPath == "/projects":
			_ = r.ParseForm()
			state.mu.Lock()
			state.submittedProjectTokens = append(state.submittedProjectTokens, r.PostForm.Get("authenticity_token"))
			state.mu.Unlock()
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
			if st == http.StatusFound || st == http.StatusSeeOther || opts.forceCreateProjectLocation {
				nsPath := opts.namespaceFullPath
				if nsPath == "" {
					nsPath = "gluser"
				}
				full := nsPath + "/" + r.PostForm.Get("project[path]")
				loc := prefix + "/" + full
				if opts.createProjectRedirectLocation != "" {
					loc = opts.createProjectRedirectLocation
				} else if !opts.omitCreateProjectLocation {
					state.mu.Lock()
					state.createdProjects = append(state.createdProjects, full+":"+r.PostForm.Get("project[visibility_level]"))
					state.mu.Unlock()
				}
				if opts.createProjectRedirectQuery != "" {
					loc += opts.createProjectRedirectQuery
				}
				if !opts.omitCreateProjectLocation {
					w.Header().Set("Location", loc)
				}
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
			padLen := maxResponseBytes + 64
			if opts.oversizedPadLen > 0 {
				padLen = opts.oversizedPadLen
			}
			if lintReq.Content == benignCIYAML {
				w.WriteHeader(st)
				if opts.oversizedCILint && !opts.oversizedProbeOnly {
					_, _ = w.Write([]byte(`{"valid":true,"errors":[],"jobs":[{"name":"tsunami_check"}],"padding":"` + strings.Repeat("a", padLen) + `"}`))
					return
				}
				if opts.benignCILintRawBody != "" {
					_, _ = w.Write([]byte(opts.benignCILintRawBody))
					return
				}
				_, _ = w.Write([]byte(`{"valid":true,"errors":[],"jobs":[{"name":"tsunami_check"}]}`))
				return
			}
			probeSt := st
			if opts.probeCILintStatus != 0 {
				probeSt = opts.probeCILintStatus
			}
			w.WriteHeader(probeSt)
			if opts.oversizedCILint {
				errText := vulnerableCILintError
				if opts.customVulnerableError != "" {
					errText = opts.customVulnerableError
				}
				errJSON, _ := json.Marshal(errText)
				_, _ = w.Write([]byte(`{"valid":false,"errors":[` + string(errJSON) + `],"jobs":[],"padding":"` + strings.Repeat("a", padLen) + `"}`))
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
			errText := vulnerableCILintError
			if opts.customVulnerableError != "" {
				errText = opts.customVulnerableError
			}
			errJSON, _ := json.Marshal(errText)
			_, _ = w.Write([]byte(`{"valid":false,"errors":[` + string(errJSON) + `],"jobs":[]}`))
			return

		case r.Method == http.MethodPost:
			_ = r.ParseForm()
			if r.PostForm.Get("_method") == "delete" && r.PostForm.Get("authenticity_token") != "" {
				state.mu.Lock()
				state.deletedProjects = append(state.deletedProjects, strings.TrimPrefix(relPath, "/"))
				state.mu.Unlock()
				delStatus := http.StatusFound
				if opts.deleteProjectStatus != 0 {
					delStatus = opts.deleteProjectStatus
				}
				if opts.deleteProjectRedirectLocation != "" {
					w.Header().Set("Location", opts.deleteProjectRedirectLocation)
				}
				w.WriteHeader(delStatus)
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

func newWebServiceForServer(t *testing.T, srv *httptest.Server, serviceName string, httpMethods, sslVersions []string, appRoot string) *netservice.NetworkService {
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
	return netservice.FromProto(builder.Build())
}

func wantVerifiedReport(service *netservice.NetworkService, fixedTime time.Time, baseURL, projectPath, authMode string) *dpb.DetectionReportList {
	vuln := baseVulnerability()
	detail := fmt.Sprintf(
		"Verified GitLab CVE-2026-97229 Onigmo 32-bit quantifier length overflow on %s/%s/-/ci/lint (mode=%s): %s",
		baseURL,
		projectPath,
		authMode,
		sanitizedVulnerableCILintError,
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
					NetworkEndpoints: []*npb.NetworkEndpoint{service.Proto().GetNetworkEndpoint()},
				}.Build(),
				NetworkService:     service.Proto(),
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

	badCfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				Client: new("unregistered_http_client"),
			}.Build(),
		}.Build(),
	}.Build())

	tests := []struct {
		name        string
		cfg         *config.Config
		flagVal     bool
		wantErr     error
		wantAnyErr  bool
		wantSelfReg bool
	}{
		{
			name:    "when_nil_config_returns_err_config_nil",
			cfg:     nil,
			flagVal: false,
			wantErr: errConfigNil,
		},
		{
			name:       "when_unregistered_http_client_configured_returns_error",
			cfg:        badCfg,
			flagVal:    false,
			wantAnyErr: true,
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
			if tc.wantErr != nil || tc.wantAnyErr {
				if err == nil {
					t.Fatalf("New(%v) = (%v, nil), want error", tc.cfg, det)
				}
				if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
					t.Errorf("New(%v) error = %v, want errors.Is(_, %v)", tc.cfg, err, tc.wantErr)
				}
				if det != nil {
					t.Errorf("New(%v) = %v, want nil", tc.cfg, det)
				}
				return
			}
			if err != nil {
				t.Fatalf("New(%v) unexpected error: %v", tc.cfg, err)
			}
			mod := det.(*Module)
			if mod.coreConfig == nil || mod.httpClient == nil {
				t.Errorf("New(%v) coreConfig=%v httpClient=%v, want non-nil", tc.cfg, mod.coreConfig, mod.httpClient)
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
		name                   string
		nilService             bool
		useTLS                 bool
		serviceName            string
		httpMethods            []string
		sslVersions            []string
		appRoot                string
		subpathPrefix          string
		notGitLab              bool
		duplicateHostnameAndIP bool
		wantFindings           bool
		wantZeroProbes         bool
		wantExactProbes        int
		wantNoUnsafePaths      bool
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
			name:              "when_unsafe_application_root_with_traversal_ignores_subpath_and_uses_web_root",
			serviceName:       "unknown",
			httpMethods:       []string{"GET"},
			appRoot:           "/../admin",
			wantFindings:      true,
			wantNoUnsafePaths: true,
		},
		{
			name:              "when_application_root_is_forbidden_delete_path_ignores_subpath_and_uses_web_root",
			serviceName:       "unknown",
			httpMethods:       []string{"GET"},
			appRoot:           "/delete",
			wantFindings:      true,
			wantNoUnsafePaths: true,
		},
		{
			name:              "when_application_root_has_percent_encoded_forbidden_traversal_ignores_subpath_and_uses_web_root",
			serviceName:       "unknown",
			httpMethods:       []string{"GET"},
			appRoot:           "/%2e%2e/%6b%69%6c%6c",
			wantFindings:      true,
			wantNoUnsafePaths: true,
		},
		{
			name:              "when_application_root_has_external_host_prefix_ignores_subpath_and_uses_web_root",
			serviceName:       "unknown",
			httpMethods:       []string{"GET"},
			appRoot:           "//evil.example/gitlab",
			wantFindings:      true,
			wantNoUnsafePaths: true,
		},
		{
			name:                   "when_hostname_and_ip_produce_duplicate_web_roots_probes_once",
			serviceName:            "http",
			httpMethods:            []string{"GET"},
			notGitLab:              true,
			duplicateHostnameAndIP: true,
			wantFindings:           false,
			wantExactProbes:        1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, state := newFakeGitLabServer(t, tc.useTLS, fakeGitLabOptions{
				subpathPrefix:    tc.subpathPrefix,
				notGitLab:        tc.notGitLab,
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				projects: []fakeProjectNode{
					{FullPath: "root/ci-app", CreatePipeline: true},
				},
			})

			var svc *netservice.NetworkService
			if !tc.nilService {
				svc = newWebServiceForServer(t, srv, tc.serviceName, tc.httpMethods, tc.sslVersions, tc.appRoot)
				if tc.duplicateHostnameAndIP {
					ep := svc.Proto().GetNetworkEndpoint()
					ep.SetType(npb.NetworkEndpoint_IP_HOSTNAME_PORT)
					ep.SetHostname(npb.Hostname_builder{
						Name: ep.GetIpAddress().GetAddress(),
					}.Build())
					svc.SetEndpoint(ep)
				}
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
			if tc.wantExactProbes > 0 && totalReqs != tc.wantExactProbes {
				t.Errorf("Detect(%v) server requests = %d, want %d", svc, totalReqs, tc.wantExactProbes)
			}
			if tc.wantNoUnsafePaths {
				state.mu.Lock()
				reqPaths := append([]string(nil), state.requestedPaths...)
				state.mu.Unlock()
				for _, p := range reqPaths {
					lowerP := strings.ToLower(p)
					if strings.Contains(lowerP, "..") || strings.Contains(lowerP, "/admin") || strings.Contains(lowerP, "delete") || strings.Contains(lowerP, "kill") || strings.Contains(lowerP, "evil.example") {
						t.Errorf("Detect(%v) requested unsafe path %q, want no forbidden or traversal paths", svc, p)
					}
				}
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
		name                    string
		enableSelfReg           bool
		opts                    fakeGitLabOptions
		wantFindings            bool
		wantProjectPath         string
		wantLoginCount          int
		wantCILintCount         int
		wantCreatedProject      []string
		wantDeletedProject      []string
		wantProjectSubmitTokens []string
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
			wantCILintCount: 2,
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
			wantFindings:            true,
			wantProjectPath:         "admin/glcheck-aabbccdd",
			wantLoginCount:          3,
			wantCILintCount:         2,
			wantCreatedProject:      []string{"admin/glcheck-aabbccdd:0"},
			wantDeletedProject:      []string{"admin/glcheck-aabbccdd"},
			wantProjectSubmitTokens: []string{"form-csrf-tok"},
		},
		{
			name:          "when_new_project_page_omits_form_token_falls_back_to_dashboard_csrf_token",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				namespaceFullPath:   "root",
				omitNewProjectToken: true,
			},
			wantFindings:            true,
			wantProjectPath:         "root/glcheck-aabbccdd",
			wantLoginCount:          1,
			wantCILintCount:         2,
			wantCreatedProject:      []string{"root/glcheck-aabbccdd:0"},
			wantDeletedProject:      []string{"root/glcheck-aabbccdd"},
			wantProjectSubmitTokens: []string{"meta-csrf-tok"},
		},
		{
			name:          "when_admin_authenticated_without_projects_and_self_reg_disabled_skips_project_creation",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
			},
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 0,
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
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 2,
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
			wantCILintCount:    2,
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
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 1,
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
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 1,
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
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 2,
		},
		{
			name:          "when_benign_ci_lint_omits_errors_field_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				benignCILintRawBody: `{"valid":true,"jobs":[{"name":"tsunami_check"}]}`,
				projects: []fakeProjectNode{
					{FullPath: "root/missing-errors-proj", CreatePipeline: true},
				},
			},
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 1,
		},
		{
			name:          "when_benign_ci_lint_has_non_empty_errors_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				benignCILintRawBody: `{"valid":true,"errors":["unexpected warning"],"jobs":[{"name":"tsunami_check"}]}`,
				projects: []fakeProjectNode{
					{FullPath: "root/warn-errors-proj", CreatePipeline: true},
				},
			},
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 1,
		},
		{
			name:          "when_benign_ci_lint_valid_is_false_with_expected_job_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:    "root",
				acceptedPassword:    "5iveL!fe",
				benignCILintRawBody: `{"valid":false,"errors":[],"jobs":[{"name":"tsunami_check"}]}`,
				projects: []fakeProjectNode{
					{FullPath: "root/invalid-benign-proj", CreatePipeline: true},
				},
			},
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 1,
		},
		{
			name:          "when_overflow_probe_returns_server_error_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				probeCILintStatus: http.StatusInternalServerError,
				projects: []fakeProjectNode{
					{FullPath: "root/probe-500-proj", CreatePipeline: true},
				},
			},
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 2,
		},
		{
			name:          "when_overflow_probe_returns_malformed_json_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:   "root",
				acceptedPassword:   "5iveL!fe",
				probeCILintRawBody: `<html>502 Bad Gateway</html>`,
				projects: []fakeProjectNode{
					{FullPath: "root/probe-html-proj", CreatePipeline: true},
				},
			},
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 2,
		},
		{
			name:          "when_overflow_probe_omits_valid_field_returns_no_findings",
			enableSelfReg: false,
			opts: fakeGitLabOptions{
				acceptedUsername:   "root",
				acceptedPassword:   "5iveL!fe",
				probeCILintRawBody: `{"errors":["` + vulnerableCILintError + `"],"jobs":[]}`,
				projects: []fakeProjectNode{
					{FullPath: "root/probe-missing-valid-proj", CreatePipeline: true},
				},
			},
			wantFindings:    false,
			wantLoginCount:  1,
			wantCILintCount: 2,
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

			_, logins, regUsers, _, createdProjs, delProjs, lints := state.snapshot()
			if len(logins) != tc.wantLoginCount {
				t.Errorf("Detect(%v) login attempts = %v (len=%d), want len %d", svc, logins, len(logins), tc.wantLoginCount)
			}
			if len(lints) != tc.wantCILintCount {
				t.Errorf("Detect(%v) ciLint requests = %d, want %d", svc, len(lints), tc.wantCILintCount)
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
			if tc.wantProjectSubmitTokens != nil {
				state.mu.Lock()
				gotProjTokens := append([]string(nil), state.submittedProjectTokens...)
				state.mu.Unlock()
				if diff := cmp.Diff(tc.wantProjectSubmitTokens, gotProjTokens); diff != "" {
					t.Errorf("Detect(%v) submittedProjectTokens diff (-want +got):\n%s", svc, diff)
				}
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
		name                    string
		enableSelfReg           bool
		opts                    fakeGitLabOptions
		wantFindings            bool
		wantRegisteredUser      []string
		wantDeletedUser         []string
		wantCreatedProject      []string
		wantDeletedProject      []string
		wantProjectSubmitTokens []string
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
		{
			name:          "when_sign_up_uses_legacy_user_field_name_does_not_submit_registration",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				legacySignUpFieldName: true,
			},
			wantFindings: false,
		},
		{
			name:          "when_create_project_returns_ok_form_rerender_aborts_and_deletes_user",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				createProjectStatus:   http.StatusOK,
				namespaceFullPath:     "glcheck_11223344",
			},
			wantFindings:       false,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
		},
		{
			name:          "when_create_project_redirects_to_unexpected_location_aborts_and_deletes_user",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration:         true,
				createProjectRedirectLocation: "/projects/new",
				namespaceFullPath:             "glcheck_11223344",
			},
			wantFindings:       false,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
		},
		{
			name:          "when_create_project_redirects_without_location_aborts_and_deletes_user",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration:     true,
				omitCreateProjectLocation: true,
				namespaceFullPath:         "glcheck_11223344",
			},
			wantFindings:       false,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
		},
		{
			name:          "when_create_project_returns_see_other_to_new_project_detects_and_cleans_up",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				createProjectStatus:   http.StatusSeeOther,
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
			name:          "when_create_project_redirects_with_query_params_detects_and_cleans_up",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration:      true,
				createProjectRedirectQuery: "?created=1",
				namespaceGID:               "gid://gitlab/Namespaces::UserNamespace/99",
				namespaceFullPath:          "glcheck_11223344",
			},
			wantFindings:       true,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
			wantCreatedProject: []string{"glcheck_11223344/glcheck-11223344:0"},
			wantDeletedProject: []string{"glcheck_11223344/glcheck-11223344"},
		},
		{
			name:          "when_cleanup_endpoints_return_http_errors_still_reports_finding",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				deleteProjectStatus:   http.StatusForbidden,
				deleteUserStatus:      http.StatusUnprocessableEntity,
				namespaceFullPath:     "glcheck_11223344",
			},
			wantFindings:       true,
			wantRegisteredUser: []string{"glcheck_11223344"},
			wantDeletedUser:    []string{"glcheck_11223344"},
			wantCreatedProject: []string{"glcheck_11223344/glcheck-11223344:0"},
			wantDeletedProject: []string{"glcheck_11223344/glcheck-11223344"},
		},
		{
			name:          "when_account_page_redirects_during_cleanup_still_reports_finding",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				accountPageStatus:     http.StatusFound,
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

			_, _, regUsers, delUsers, createdProjs, delProjs, lints := state.snapshot()
			if len(tc.wantDeletedProject) == 0 && len(lints) != 0 {
				t.Errorf("Detect(%v) ciLint requests = %d, want 0 when no project created", svc, len(lints))
			}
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
			if tc.wantProjectSubmitTokens != nil {
				state.mu.Lock()
				gotProjTokens := append([]string(nil), state.submittedProjectTokens...)
				state.mu.Unlock()
				if diff := cmp.Diff(tc.wantProjectSubmitTokens, gotProjTokens); diff != "" {
					t.Errorf("Detect(%v) submittedProjectTokens diff (-want +got):\n%s", svc, diff)
				}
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
		name              string
		enableSelfReg     bool
		opts              fakeGitLabOptions
		wantFindings      bool
		wantProjectPath   string
		wantExactRequests int
	}{
		{
			name:              "when_echo_server_reflects_requests_returns_no_findings",
			opts:              fakeGitLabOptions{echoMode: true},
			wantFindings:      false,
			wantExactRequests: 1,
		},
		{
			name:              "when_non_gitlab_html_page_has_csrf_meta_without_gitlab_markers_returns_no_findings",
			opts:              fakeGitLabOptions{notGitLab: true},
			wantFindings:      false,
			wantExactRequests: 1,
		},
		{
			name: "when_non_gitlab_html_page_has_content_gitlab_without_og_site_name_returns_no_findings",
			opts: fakeGitLabOptions{
				customCookieName: "other_session",
				customSignInBody: `<html><head><meta name="csrf-token" content="generic-csrf"><meta name="description" content="GitLab"></head><body>Generic App</body></html>`,
			},
			wantFindings:      false,
			wantExactRequests: 1,
		},
		{
			name:              "when_gitlab_sign_in_page_omits_csrf_tokens_returns_no_findings",
			opts:              fakeGitLabOptions{omitSignInCSRF: true},
			wantFindings:      false,
			wantExactRequests: 1,
		},
		{
			name: "when_login_redirects_to_password_reset_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:      "root",
				acceptedPassword:      "5iveL!fe",
				loginRedirectLocation: "/users/password/edit?reset_password_token=abc",
				projects:              []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
			wantFindings: false,
		},
		{
			name: "when_login_redirects_to_almost_there_pending_approval_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:      "root",
				acceptedPassword:      "5iveL!fe",
				loginRedirectLocation: "/users/almost_there",
				projects:              []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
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
				acceptedUsername:   "root",
				acceptedPassword:   "5iveL!fe",
				oversizedCILint:    true,
				oversizedProbeOnly: true,
				projects:           []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
			wantFindings: false,
		},
		{
			name: "when_post_form_returns_oversized_body_skips_body_read_and_detects_finding",
			opts: fakeGitLabOptions{
				acceptedUsername:   "root",
				acceptedPassword:   "5iveL!fe",
				oversizedLoginBody: true,
				projects:           []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
			wantFindings:    true,
			wantProjectPath: "root/proj",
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
					{FullPath: "ctrl\x01char/proj", CreatePipeline: true},
					{FullPath: "nonascii\u0080path", CreatePipeline: true},
					{FullPath: "group/delete", CreatePipeline: true},
					{FullPath: "group/quitquitquit", CreatePipeline: true},
					{FullPath: "group/%6b%69%6c%6c", CreatePipeline: true},
					{FullPath: "%2e%2e/delete", CreatePipeline: true},
					{FullPath: "org/" + strings.Repeat("a", maxRelativePathLength), CreatePipeline: true},
					{FullPath: "safe-group/safe-proj", CreatePipeline: true},
				},
			},
			wantFindings:    true,
			wantProjectPath: "safe-group/safe-proj",
		},
		{
			name:          "when_graphql_current_user_namespace_is_forbidden_path_skips_project_creation",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				namespaceFullPath: "%6b%69%6c%6c",
			},
			wantFindings: false,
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
			srv, state := newFakeGitLabServer(t, false, tc.opts)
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

			if tc.wantExactRequests > 0 {
				totalReqs, _, _, _, _, _, _ := state.snapshot()
				if totalReqs != tc.wantExactRequests {
					t.Errorf("Detect(%v) server requests = %d, want %d", svc, totalReqs, tc.wantExactRequests)
				}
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
	missingAddrSvc := netservice.FromProto(nspb.NetworkService_builder{
		ServiceName:          "http",
		SupportedHttpMethods: []string{"GET"},
		NetworkEndpoint:      &npb.NetworkEndpoint{},
	}.Build())

	tests := []struct {
		name        string
		cfg         *config.Config
		svc         *netservice.NetworkService
		wantMissing bool
	}{
		{
			name:        "when_web_service_missing_endpoint_address_returns_missing_address_error",
			cfg:         config.Default(),
			svc:         missingAddrSvc,
			wantMissing: true,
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

func TestDetect_ConfiguredMaxResponseBodySizeBytes(t *testing.T) {
	srv, _ := newFakeGitLabServer(t, false, fakeGitLabOptions{
		acceptedUsername:   "root",
		acceptedPassword:   "5iveL!fe",
		oversizedCILint:    true,
		oversizedProbeOnly: true,
		oversizedPadLen:    2048,
		projects:           []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
	})
	svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")
	cfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				MaxResponseBodySizeBytes: new(int32(1024)),
			}.Build(),
		}.Build(),
	}.Build())

	det, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	got, err := det.Detect(t.Context(), svc)
	if err != nil {
		t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
	}
	if len(got.GetDetectionReports()) != 0 {
		t.Errorf("Detect(%v) = %v, want no findings when probe exceeds configured max body size", svc, got)
	}
}

func TestDetect_IPHostnamePortEarlyStopAndFallback(t *testing.T) {
	fixedTime := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	tests := []struct {
		name               string
		opts               fakeGitLabOptions
		enableSelfReg      bool
		wantFindings       bool
		wantLoginCount     int
		wantHostPrefixOnly string
	}{
		{
			name: "when_ip_hostname_port_matches_patched_gitlab_on_first_root_stops_without_probing_second_root",
			opts: fakeGitLabOptions{
				acceptedUsername:      "root",
				acceptedPassword:      "5iveL!fe",
				allowSelfRegistration: true,
				patchedOnigmo:         true,
				projects:              []fakeProjectNode{{FullPath: "root/patched", CreatePipeline: true}},
			},
			enableSelfReg:      true,
			wantFindings:       false,
			wantLoginCount:     1,
			wantHostPrefixOnly: "localhost:",
		},
		{
			name: "when_ip_hostname_port_first_root_not_gitlab_falls_back_to_second_root",
			opts: fakeGitLabOptions{
				notGitLabOnHostPrefix: "localhost",
				acceptedUsername:      "root",
				acceptedPassword:      "5iveL!fe",
				projects:              []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
			},
			wantFindings:   true,
			wantLoginCount: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, state := newFakeGitLabServer(t, false, tc.opts)
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")
			ep := svc.Proto().GetNetworkEndpoint()
			ep.SetType(npb.NetworkEndpoint_IP_HOSTNAME_PORT)
			ep.SetHostname(npb.Hostname_builder{Name: "localhost"}.Build())
			svc.SetEndpoint(ep)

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
			_, logins, regUsers, _, _, _, _ := state.snapshot()
			if len(logins) != tc.wantLoginCount {
				t.Errorf("Detect(%v) loginAttempts = %d (%v), want %d", svc, len(logins), logins, tc.wantLoginCount)
			}
			if len(regUsers) != 0 {
				t.Errorf("Detect(%v) registeredUsers = %v, want empty", svc, regUsers)
			}
			if tc.wantHostPrefixOnly != "" {
				state.mu.Lock()
				hosts := append([]string(nil), state.observedHosts...)
				state.mu.Unlock()
				for _, h := range hosts {
					if !strings.HasPrefix(h, tc.wantHostPrefixOnly) {
						t.Errorf("Detect(%v) observed unexpected host %q after GitLab matched on first root", svc, h)
					}
				}
			}
			if tc.wantFindings {
				if len(got.GetDetectionReports()) != 1 {
					t.Fatalf("Detect(%v) reports = %d, want 1", svc, len(got.GetDetectionReports()))
				}
			} else if len(got.GetDetectionReports()) != 0 {
				t.Errorf("Detect(%v) = %v, want no findings", svc, got)
			}
		})
	}
}

func TestDetect_RateLimitAndTransportErrorCaps(t *testing.T) {
	tests := []struct {
		name           string
		opts           fakeGitLabOptions
		enableSelfReg  bool
		wantFindings   bool
		wantLoginCount int
		wantRegCount   int
	}{
		{
			name: "when_login_returns_429_aborts_immediately_without_remaining_creds_or_self_reg",
			opts: fakeGitLabOptions{
				loginPostStatus:       http.StatusTooManyRequests,
				allowSelfRegistration: true,
			},
			enableSelfReg:  true,
			wantLoginCount: 1,
		},
		{
			name: "when_dashboard_returns_429_aborts_immediately_without_remaining_creds_or_self_reg",
			opts: fakeGitLabOptions{
				acceptedUsername:      "root",
				acceptedPassword:      "5iveL!fe",
				dashboardStatus:       http.StatusTooManyRequests,
				allowSelfRegistration: true,
			},
			enableSelfReg:  true,
			wantLoginCount: 1,
		},
		{
			name: "when_consecutive_transport_errors_reach_cap_aborts_before_third_cred_and_self_reg",
			opts: fakeGitLabOptions{
				hijackLoginAttempts:   3,
				allowSelfRegistration: true,
			},
			enableSelfReg:  true,
			wantLoginCount: 2,
		},
		{
			name: "when_single_transport_error_followed_by_auth_rejection_resets_cap_and_succeeds",
			opts: fakeGitLabOptions{
				hijackLoginAttempts: 1,
				acceptedUsername:    "admin",
				acceptedPassword:    "5iveL!fe",
				projects:            []fakeProjectNode{{FullPath: "admin/proj", CreatePipeline: true}},
			},
			wantFindings:   true,
			wantLoginCount: 3,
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

			got, err := mod.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}
			_, logins, regUsers, _, _, _, _ := state.snapshot()
			if len(logins) != tc.wantLoginCount {
				t.Errorf("Detect(%v) loginAttempts = %d (%v), want %d", svc, len(logins), logins, tc.wantLoginCount)
			}
			if len(regUsers) != tc.wantRegCount {
				t.Errorf("Detect(%v) registeredUsers = %d, want %d", svc, len(regUsers), tc.wantRegCount)
			}
			if tc.wantFindings {
				if len(got.GetDetectionReports()) != 1 {
					t.Errorf("Detect(%v) reports = %d, want 1", svc, len(got.GetDetectionReports()))
				}
			} else if len(got.GetDetectionReports()) != 0 {
				t.Errorf("Detect(%v) = %v, want no findings", svc, got)
			}
		})
	}
}

func TestDoRequest_BlocksDisallowedAuthorityAndForbiddenPaths(t *testing.T) {
	srv, state := newFakeGitLabServer(t, false, fakeGitLabOptions{})
	svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")
	opts := goohttp.DefaultClientOptions()
	if err := opts.LoadAuthorities(svc); err != nil {
		t.Fatalf("LoadAuthorities() unexpected error: %v", err)
	}
	det, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	mod := det.(*Module)
	baseURL := "http://" + srv.Listener.Addr().String()

	blockedURLs := []string{
		"http://169.254.169.254/latest/meta-data",
		baseURL + "/delete",
		baseURL + "/%6b%69%6c%6c",
		baseURL + "/%2e%2e/quitquitquit",
	}
	for _, targetURL := range blockedURLs {
		status, _, body, reqErr := mod.doRequest(t.Context(), opts, nil, http.MethodGet, targetURL, nil, "", bodyReadOn200)
		if !errors.Is(reqErr, errTargetBlocked) || status != 0 || body != "" {
			t.Errorf("doRequest(%q) = (%d, %q, %v), want (0, \"\", errTargetBlocked)", targetURL, status, body, reqErr)
		}
	}
	totalReqs, _, _, _, _, _, _ := state.snapshot()
	if totalReqs != 0 {
		t.Errorf("server received %d requests for blocked URLs, want 0", totalReqs)
	}
}

func TestDetect_PerRequestTimeout(t *testing.T) {
	var requestsMu sync.Mutex
	requests := 0
	stalledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestsMu.Lock()
		requests++
		requestsMu.Unlock()
		select {
		case <-r.Context().Done():
		case <-t.Context().Done():
		}
	}))
	t.Cleanup(stalledSrv.Close)

	svc := newWebServiceForServer(t, stalledSrv, "http", []string{"GET"}, nil, "")
	cfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Performance: cpb.GlobalConfig_Performance_builder{
				TimeoutPerRequestSeconds: new(int32(1)),
			}.Build(),
		}.Build(),
	}.Build())

	det, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	got, err := det.Detect(t.Context(), svc)
	if err != nil {
		t.Fatalf("Detect(%v) error = %v, want nil on per-request timeout", svc, err)
	}
	if got != nil {
		t.Errorf("Detect(%v) = %v, want nil", svc, got)
	}
	requestsMu.Lock()
	gotReqs := requests
	requestsMu.Unlock()
	if gotReqs != 1 {
		t.Errorf("stalled server requests = %d, want 1", gotReqs)
	}
}

func TestDetect_ContextCancellation(t *testing.T) {
	cancelTests := []struct {
		name                    string
		preCancel               bool
		cancelOnPathSuffix      string
		enableSelfReg           bool
		useDefaultCreds         bool
		wantZeroRequests        bool
		wantLoginCount          int
		wantCILintCount         int
		wantForbiddenPathSuffix string
		wantDeletedUser         bool
		wantDeletedProject      bool
	}{
		{
			name:             "when_context_canceled_before_detect_returns_context_canceled",
			preCancel:        true,
			wantZeroRequests: true,
			wantLoginCount:   0,
			wantCILintCount:  0,
		},
		{
			name:                    "when_context_canceled_during_sign_in_probe_returns_context_canceled",
			cancelOnPathSuffix:      "/users/sign_in",
			wantLoginCount:          0,
			wantCILintCount:         0,
			wantForbiddenPathSuffix: "/api/graphql",
		},
		{
			name:                    "when_context_canceled_during_default_cred_dashboard_returns_context_canceled",
			cancelOnPathSuffix:      "/dashboard/projects",
			useDefaultCreds:         true,
			wantLoginCount:          1,
			wantCILintCount:         0,
			wantForbiddenPathSuffix: "/api/graphql",
		},
		{
			name:                    "when_context_canceled_during_self_reg_dashboard_cleans_up_user_and_returns_context_canceled",
			cancelOnPathSuffix:      "/dashboard/projects",
			enableSelfReg:           true,
			wantLoginCount:          3,
			wantCILintCount:         0,
			wantForbiddenPathSuffix: "/api/graphql",
			wantDeletedUser:         true,
		},
		{
			name:               "when_context_canceled_during_default_cred_ci_lint_returns_context_canceled",
			cancelOnPathSuffix: "/-/ci/lint",
			useDefaultCreds:    true,
			wantLoginCount:     1,
			wantCILintCount:    1,
		},
		{
			name:               "when_context_canceled_during_ci_lint_still_cleans_up_ephemeral_project_and_user",
			cancelOnPathSuffix: "/-/ci/lint",
			enableSelfReg:      true,
			wantLoginCount:     3,
			wantCILintCount:    1,
			wantDeletedUser:    true,
			wantDeletedProject: true,
		},
	}

	for _, tc := range cancelTests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.preCancel {
				cancel()
			}

			opts := fakeGitLabOptions{
				allowSelfRegistration: tc.enableSelfReg,
				namespaceFullPath:     "glcheck_cancel01",
				cancelOnPathSuffix:    tc.cancelOnPathSuffix,
				cancelFn:              cancel,
			}
			if tc.useDefaultCreds {
				opts.acceptedUsername = "root"
				opts.acceptedPassword = "5iveL!fe"
				opts.projects = []fakeProjectNode{{FullPath: "root/ci-app", CreatePipeline: true}}
			}
			srv, state := newFakeGitLabServer(t, false, opts)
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

			totalReqs, logins, _, delUsers, _, delProjs, _ := state.snapshot()
			if tc.wantZeroRequests && totalReqs != 0 {
				t.Errorf("Detect(%v) totalRequests = %d, want 0", svc, totalReqs)
			}
			if len(logins) != tc.wantLoginCount {
				t.Errorf("Detect(%v) loginAttempts = %d (%v), want %d", svc, len(logins), logins, tc.wantLoginCount)
			}
			state.mu.Lock()
			ciLintReqs := 0
			for _, p := range state.requestedPaths {
				if strings.HasSuffix(p, "/-/ci/lint") {
					ciLintReqs++
				}
				if tc.wantForbiddenPathSuffix != "" && strings.HasSuffix(p, tc.wantForbiddenPathSuffix) {
					t.Errorf("Detect(%v) unexpectedly requested %q after cancellation", svc, p)
				}
			}
			state.mu.Unlock()
			if ciLintReqs != tc.wantCILintCount {
				t.Errorf("Detect(%v) ciLintRequests = %d, want %d", svc, ciLintReqs, tc.wantCILintCount)
			}
			if tc.wantDeletedUser {
				if diff := cmp.Diff([]string{"glcheck_cancel01"}, delUsers); diff != "" {
					t.Errorf("Detect(%v) deletedUsers on cancel diff (-want +got):\n%s", svc, diff)
				}
			}
			if tc.wantDeletedProject {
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
		name                    string
		enableSelfReg           bool
		opts                    fakeGitLabOptions
		wantForbiddenPathSuffix string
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
			wantForbiddenPathSuffix: "/dashboard/projects",
		},
		{
			name: "when_sign_in_post_returns_302_without_location_header_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				omitLoginLocation: true,
			},
			wantForbiddenPathSuffix: "/dashboard/projects",
		},
		{
			name: "when_sign_in_post_redirects_to_sign_in_with_query_returns_no_findings",
			opts: fakeGitLabOptions{
				loginRedirectLocation: "/users/sign_in?tab=login",
			},
			wantForbiddenPathSuffix: "/dashboard/projects",
		},
		{
			name: "when_sign_in_post_redirects_to_malformed_sign_in_location_returns_no_findings",
			opts: fakeGitLabOptions{
				loginRedirectLocation: "://bad/users/sign_in",
			},
			wantForbiddenPathSuffix: "/dashboard/projects",
		},
		{
			name: "when_admin_dashboard_returns_500_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				dashboardStatus:  http.StatusInternalServerError,
			},
			wantForbiddenPathSuffix: "/api/graphql",
		},
		{
			name: "when_admin_dashboard_omits_csrf_meta_returns_no_findings",
			opts: fakeGitLabOptions{
				acceptedUsername:  "root",
				acceptedPassword:  "5iveL!fe",
				omitDashboardCSRF: true,
			},
			wantForbiddenPathSuffix: "/api/graphql",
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
			wantForbiddenPathSuffix: "/-/ci/lint",
		},
		{
			name:          "when_graphql_current_user_is_null_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				acceptedUsername:   "root",
				acceptedPassword:   "5iveL!fe",
				currentUserRawBody: `{"data":{"currentUser":null}}`,
			},
			wantForbiddenPathSuffix: "/-/ci/lint",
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
			name:          "when_create_project_returns_200_even_with_location_header_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration:      true,
				createProjectStatus:        http.StatusOK,
				forceCreateProjectLocation: true,
			},
			wantForbiddenPathSuffix: "/-/ci/lint",
		},
		{
			name:          "when_sign_up_post_redirects_back_to_sign_up_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration:  true,
				signUpRedirectLocation: "/users/sign_up",
			},
			wantForbiddenPathSuffix: "/dashboard/projects",
		},
		{
			name:          "when_self_registered_dashboard_returns_500_and_account_omits_token_returns_no_findings",
			enableSelfReg: true,
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				dashboardStatus:       http.StatusInternalServerError,
				omitAccountToken:      true,
			},
			wantForbiddenPathSuffix: "/api/graphql",
		},
	}

	for _, tc := range failureTests {
		t.Run(tc.name, func(t *testing.T) {
			srv, state := newFakeGitLabServer(t, false, tc.opts)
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
			if tc.wantForbiddenPathSuffix != "" {
				state.mu.Lock()
				reqPaths := append([]string(nil), state.requestedPaths...)
				state.mu.Unlock()
				for _, p := range reqPaths {
					if strings.HasSuffix(p, tc.wantForbiddenPathSuffix) {
						t.Errorf("Detect(%v) requested forbidden path %q (suffix %q)", svc, p, tc.wantForbiddenPathSuffix)
					}
				}
			}
		})
	}
}

func TestDetect_PerRegistrationRandomPasswordAndSanitization(t *testing.T) {
	t.Run("when_self_registration_runs_twice_uses_unique_random_password_and_deletes_user", func(t *testing.T) {
		srv, state := newFakeGitLabServer(t, false, fakeGitLabOptions{
			allowSelfRegistration: true,
			patchedOnigmo:         true,
			namespaceFullPath:     "glcheck_rand",
		})
		svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

		det, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New() unexpected error: %v", err)
		}
		mod := det.(*Module)
		mod.enableSelfRegistration = true

		if _, err := mod.Detect(t.Context(), svc); err != nil {
			t.Fatalf("first Detect() unexpected error: %v", err)
		}
		if _, err := mod.Detect(t.Context(), svc); err != nil {
			t.Fatalf("second Detect() unexpected error: %v", err)
		}

		state.mu.Lock()
		regPasses := append([]string(nil), state.registeredPasswords...)
		delPasses := append([]string(nil), state.deletedPasswords...)
		state.mu.Unlock()

		if len(regPasses) != 2 {
			t.Fatalf("registeredPasswords = %v, want 2 entries", regPasses)
		}
		if len(regPasses[0]) < 16 || regPasses[0] == regPasses[1] {
			t.Errorf("registeredPasswords = %v, want distinct >=16-char random passwords", regPasses)
		}
		if diff := cmp.Diff(regPasses, delPasses); diff != "" {
			t.Errorf("deletedPasswords diff (-want +got):\n%s", diff)
		}
	})

	t.Run("when_ci_lint_error_has_control_chars_and_excess_length_sanitizes_and_truncates", func(t *testing.T) {
		srv, _ := newFakeGitLabServer(t, false, fakeGitLabOptions{
			acceptedUsername:      "root",
			acceptedPassword:      "5iveL!fe",
			projects:              []fakeProjectNode{{FullPath: "root/hostile", CreatePipeline: true}},
			customVulnerableError: "jobs:tsunami_check:regexp is invalid:\r\n\x1b[31m\x00 undefined error code " + strings.Repeat("x", 400),
		})
		svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

		det, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New() unexpected error: %v", err)
		}
		got, err := det.Detect(t.Context(), svc)
		if err != nil {
			t.Fatalf("Detect() unexpected error: %v", err)
		}
		if len(got.GetDetectionReports()) != 1 {
			t.Fatalf("Detect() reports = %d, want 1", len(got.GetDetectionReports()))
		}
		detail := got.GetDetectionReports()[0].GetVulnerability().GetAdditionalDetails()[0].GetTextData().GetText()
		if strings.ContainsAny(detail, "\r\n\x1b\x00") || !strings.HasSuffix(detail, "...") {
			t.Errorf("sanitized detail = %q, want stripped control chars and '...' suffix", detail)
		}
	})

	markerCases := []struct {
		name   string
		marker string
		single bool
	}{
		{name: "when_window_gon_marker_and_hyphenated_data_attrs_used_detects", marker: `<script>window.gon={};</script>`},
		{name: "when_og_site_name_gitlab_marker_used_detects", marker: `<meta property="og:site_name" content="GitLab">`},
		{name: "when_sessions_new_marker_used_detects", marker: `<div data-page="sessions:new"></div>`},
		{name: "when_initial_setup_marker_and_single_quoted_meta_attrs_used_detects", marker: `<meta id='csrf' name='csrf-token' content='meta-csrf-tok'><div data-page="initial_setup:new"></div>`, single: true},
	}
	for _, mc := range markerCases {
		t.Run(mc.name, func(t *testing.T) {
			formHTML := `<form data-track-action="submit" action="/users/sign_in" method="post">` +
				`<input type="hidden" data-name="authenticity_token" value="decoy-tok">` +
				`<input type="hidden" data-name="other" data-value="stale" name="authenticity_token" value="form-csrf-tok">` +
				`</form>`
			if mc.single {
				formHTML = `<form action='/users/sign_in' method='post'><input type='hidden' name='authenticity_token' value='form-csrf-tok'></form>`
			}
			srv, state := newFakeGitLabServer(t, false, fakeGitLabOptions{
				customCookieName: "proxy_session",
				acceptedUsername: "root",
				acceptedPassword: "5iveL!fe",
				projects:         []fakeProjectNode{{FullPath: "root/marker", CreatePipeline: true}},
				customSignInBody: `<html><head>` + mc.marker + `</head><body>` + formHTML + `</body></html>`,
			})
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")
			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			got, err := det.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect() unexpected error: %v", err)
			}
			if len(got.GetDetectionReports()) != 1 {
				t.Errorf("Detect() reports = %d, want 1", len(got.GetDetectionReports()))
			}
			state.mu.Lock()
			gotTokens := append([]string(nil), state.submittedSignInTokens...)
			state.mu.Unlock()
			if diff := cmp.Diff([]string{"form-csrf-tok"}, gotTokens); diff != "" {
				t.Errorf("Detect() submittedSignInTokens diff (-want +got):\n%s", diff)
			}
		})
	}

	t.Run("when_dashboard_csrf_contains_control_chars_rejects_safely", func(t *testing.T) {
		srv, _ := newFakeGitLabServer(t, false, fakeGitLabOptions{
			acceptedUsername:    "root",
			acceptedPassword:    "5iveL!fe",
			customDashboardCSRF: "tok\r\nInjected: bad",
			projects:            []fakeProjectNode{{FullPath: "root/proj", CreatePipeline: true}},
		})
		svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")
		det, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New() unexpected error: %v", err)
		}
		got, err := det.Detect(t.Context(), svc)
		if err != nil || len(got.GetDetectionReports()) != 0 {
			t.Errorf("Detect() = (%v, %v), want (nil, nil)", got, err)
		}
	})
}

type recordingWarnLogger struct {
	mu       sync.Mutex
	warnings []string
}

func (l *recordingWarnLogger) ErrorContextf(context.Context, string, ...any)                 {}
func (l *recordingWarnLogger) ErrorContext(context.Context, ...any)                          {}
func (l *recordingWarnLogger) InfoContextf(context.Context, string, ...any)                  {}
func (l *recordingWarnLogger) InfoContext(context.Context, ...any)                           {}
func (l *recordingWarnLogger) VulnContextf(context.Context, string, ...any)                  {}
func (l *recordingWarnLogger) VulnContext(context.Context, ...any)                           {}
func (l *recordingWarnLogger) DebugContextf(context.Context, log.DebugLevel, string, ...any) {}
func (l *recordingWarnLogger) DebugContext(context.Context, log.DebugLevel, ...any)          {}
func (l *recordingWarnLogger) WarnContextf(_ context.Context, format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warnings = append(l.warnings, fmt.Sprintf(format, args...))
}
func (l *recordingWarnLogger) WarnContext(_ context.Context, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warnings = append(l.warnings, fmt.Sprint(args...))
}

func TestDetect_CleanupFailuresEmitWarnings(t *testing.T) {
	tests := []struct {
		name               string
		opts               fakeGitLabOptions
		wantDeletedProject []string
		wantDeletedUser    []string
		wantWarnings       []string
	}{
		{
			name: "when_project_and_user_cleanup_return_2xx_statuses_emits_no_warnings",
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				deleteProjectStatus:   http.StatusAccepted,
				deleteUserStatus:      http.StatusOK,
				namespaceFullPath:     "glcheck_warn",
			},
			wantDeletedProject: []string{"glcheck_warn/glcheck-warn01"},
			wantDeletedUser:    []string{"glcheck_warn01"},
			wantWarnings:       nil,
		},
		{
			name: "when_project_and_user_cleanup_return_303_non_rejected_redirects_emits_no_warnings",
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				deleteProjectStatus:   http.StatusSeeOther,
				deleteUserStatus:      http.StatusSeeOther,
				namespaceFullPath:     "glcheck_warn",
			},
			wantDeletedProject: []string{"glcheck_warn/glcheck-warn01"},
			wantDeletedUser:    []string{"glcheck_warn01"},
			wantWarnings:       nil,
		},
		{
			name: "when_project_and_user_cleanup_return_http_errors_logs_warnings",
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				deleteProjectStatus:   http.StatusForbidden,
				deleteUserStatus:      http.StatusUnprocessableEntity,
				namespaceFullPath:     "glcheck_warn",
			},
			wantDeletedProject: []string{"glcheck_warn/glcheck-warn01"},
			wantDeletedUser:    []string{"glcheck_warn01"},
			wantWarnings: []string{
				"Ephemeral project cleanup POST returned HTTP 403 for glcheck_warn/glcheck-warn01",
				"Ephemeral user cleanup POST /users returned HTTP 422 for glcheck_warn01",
			},
		},
		{
			name: "when_project_and_user_cleanup_redirect_to_rejected_paths_logs_warnings",
			opts: fakeGitLabOptions{
				allowSelfRegistration:         true,
				deleteProjectStatus:           http.StatusFound,
				deleteProjectRedirectLocation: "/users/sign_in",
				deleteUserStatus:              http.StatusSeeOther,
				deleteUserRedirectLocation:    "/-/profile/account",
				namespaceFullPath:             "glcheck_warn",
			},
			wantDeletedProject: []string{"glcheck_warn/glcheck-warn01"},
			wantDeletedUser:    []string{"glcheck_warn01"},
			wantWarnings: []string{
				"Ephemeral project cleanup POST returned HTTP 302 for glcheck_warn/glcheck-warn01",
				"Ephemeral user cleanup POST /users returned HTTP 303 for glcheck_warn01",
			},
		},
		{
			name: "when_account_page_redirects_and_omits_token_logs_warning",
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				accountPageStatus:     http.StatusFound,
				namespaceFullPath:     "glcheck_warn",
			},
			wantDeletedProject: []string{"glcheck_warn/glcheck-warn01"},
			wantWarnings: []string{
				"Ephemeral user cleanup GET /-/profile/account returned HTTP 302 for glcheck_warn01",
			},
		},
		{
			name: "when_account_page_omits_form_token_logs_warning",
			opts: fakeGitLabOptions{
				allowSelfRegistration: true,
				omitAccountToken:      true,
				namespaceFullPath:     "glcheck_warn",
			},
			wantDeletedProject: []string{"glcheck_warn/glcheck-warn01"},
			wantWarnings: []string{
				"Ephemeral user cleanup could not find /users form token for glcheck_warn01",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingWarnLogger{}
			log.SetLogger(rec)
			t.Cleanup(func() {
				log.SetLogger(&log.DefaultLogger{})
			})

			srv, state := newFakeGitLabServer(t, false, tc.opts)
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			mod.enableSelfRegistration = true
			mod.nonceFn = func() string { return "warn01" }

			got, err := mod.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}
			if len(got.GetDetectionReports()) != 1 {
				t.Fatalf("Detect(%v) reports = %d, want 1", svc, len(got.GetDetectionReports()))
			}

			_, _, _, delUsers, _, delProjs, _ := state.snapshot()
			if diff := cmp.Diff(tc.wantDeletedProject, delProjs); diff != "" {
				t.Errorf("Detect(%v) deletedProjects diff (-want +got):\n%s", svc, diff)
			}
			if diff := cmp.Diff(tc.wantDeletedUser, delUsers); diff != "" {
				t.Errorf("Detect(%v) deletedUsers diff (-want +got):\n%s", svc, diff)
			}

			rec.mu.Lock()
			gotWarnings := append([]string(nil), rec.warnings...)
			rec.mu.Unlock()
			if diff := cmp.Diff(tc.wantWarnings, gotWarnings); diff != "" {
				t.Errorf("Detect(%v) warnings diff (-want +got):\n%s", svc, diff)
			}
		})
	}
}

func TestCleanupRequestTimeout(t *testing.T) {
	tests := []struct {
		name           string
		timeoutSeconds int32
		want           time.Duration
	}{
		{
			name:           "when_configured_zero_falls_back_to_default_cleanup_timeout",
			timeoutSeconds: 0,
			want:           defaultCleanupTimeout,
		},
		{
			name:           "when_configured_positive_honors_per_request_timeout",
			timeoutSeconds: 25,
			want:           25 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: new(tc.timeoutSeconds),
					}.Build(),
				}.Build(),
			}.Build())
			det, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			mod := det.(*Module)
			if got := mod.cleanupRequestTimeout(); got != tc.want {
				t.Errorf("cleanupRequestTimeout() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestIsValidRelativePath(t *testing.T) {
	tests := []struct {
		name string
		path string
		want bool
	}{
		{name: "valid_nested_path", path: "group/sub-group/proj_1", want: true},
		{name: "empty_path", path: "", want: false},
		{name: "too_long", path: strings.Repeat("a", maxRelativePathLength+1), want: false},
		{name: "leading_slash", path: "/group/proj", want: false},
		{name: "dot_dot_traversal", path: "group/../proj", want: false},
		{name: "query_separator", path: "group/proj?a=1", want: false},
		{name: "fragment_separator", path: "group/proj#frag", want: false},
		{name: "backslash", path: `group\proj`, want: false},
		{name: "space_char", path: "group/my proj", want: false},
		{name: "control_char", path: "group/proj\x01", want: false},
		{name: "non_ascii_char", path: "group/proj\u0080", want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isValidRelativePath(tc.path); got != tc.want {
				t.Errorf("isValidRelativePath(%q) = %t, want %t", tc.path, got, tc.want)
			}
		})
	}
}

func TestDetect_PathologicalUnclosedFormHTML(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{
			name: "when_unclosed_angle_bracket_form_tags_repeated_returns_no_findings",
			body: strings.Repeat(`<form action="" `, 20000),
		},
		{
			name: "when_matching_open_form_tags_repeated_with_single_closing_tag_returns_no_findings",
			body: strings.Repeat(`<form action="/users/sign_in">`, 20000) + `</form>`,
		},
		{
			name: "when_matching_open_form_tags_repeated_without_closing_tag_returns_no_findings",
			body: strings.Repeat(`<form action="/users/sign_in">`, 20000),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := newFakeGitLabServer(t, false, fakeGitLabOptions{
				customSignInBody: tc.body,
			})
			svc := newWebServiceForServer(t, srv, "http", []string{"GET", "POST"}, nil, "")

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			got, err := det.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) unexpected error: %v", svc, err)
			}
			if len(got.GetDetectionReports()) != 0 {
				t.Errorf("Detect(%v) = %v, want no findings", svc, got)
			}
		})
	}
}
