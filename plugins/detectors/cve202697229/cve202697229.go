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

// Package cve202697229 detects the GitLab CI/CD Onigmo regular expression
// compiler signed 32-bit integer overflow RCE vulnerability (CVE-2026-97229).
package cve202697229

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/net/netservice"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
	tspb "google.golang.org/protobuf/types/known/timestamppb"
)

const (
	moduleName = "dt/cve202697229"

	vulnReportPublisher = "GOOGLE"
	vulnReportID        = "CVE-2026-97229"
	vulnReportTitle     = "GitLab CI/CD Onigmo Regex Compiler Integer Overflow RCE (CVE-2026-97229)"
	vulnDescription     = "GitLab Community Edition (CE) and Enterprise Edition (EE) versions 19.2.0 through 19.2.7, 19.3.0 through 19.3.4, and 19.4.0 through 19.4.1 bundle a Ruby 3.3.12 Onigmo regular expression engine vulnerable to a signed 32-bit integer overflow in compile_length_quantifier_node and compile_quantifier_node (CVE-2026-97229). GitLab's CI/CD rule validator (Gitlab::Ci::Build::Rules::Rule::Clause.compile_regexp) restricts repeat counts via REPEAT_BOUND, which can be bypassed using Onigmo inline comments inside quantifier braces (for example, {0,100000(?#)}), allowing an attacker who can lint or evaluate a CI/CD configuration to trigger memory corruption and arbitrary code execution on the GitLab server."
	vulnRecommendation  = "Upgrade GitLab CE/EE to version 19.4.2, 19.3.5, 19.2.8, or later. For installations using a system-managed Ruby runtime rather than Omnibus packages, also upgrade Ruby to 3.3.13, 3.4.12, 4.0.9, or later, and enable administrator approval for new user sign-ups if open registration is not required."

	maxResponseBytes = 256 * 1024

	ciJobName = "tsunami_check"

	// benignCIYAML validates that the target GitLab instance supports rules:exists:regexp (>= 19.2)
	// and compiles benign patterns into a structured valid CI Lint result.
	benignCIYAML = "tsunami_check:\n  script: echo ok\n  rules:\n    - exists:\n        regexp: '^README\\.md$'\n"

	// overflowProbeCIYAML wraps a ~25 KB Unicode character-class group inside Onigmo's absent
	// operator (?~...) with an inline quantifier comment {0,100000(?#)} that bypasses GitLab's
	// Clause::REPEAT_BOUND regex. On unpatched Onigmo, compile_length_tree runs before bytecode
	// allocation and overflows signed 32-bit int (25185 * 100000 = -1776467296 < 0), immediately
	// returning RegexpError "undefined error code" in <2ms with zero crash or memory spike. On
	// patched Onigmo (IS_EXPAND_LIMIT_OK safe division), it compiles cleanly into a 25 KB OP_REPEAT
	// loop and returns valid:true.
	overflowProbeCIYAML = "tsunami_check:\n  script: echo ok\n  rules:\n    - exists:\n        regexp: '(?~(?:Ā[[:word:]][[:word:]][[:word:]][[:word:]]){0,100000(?#)})'\n"

	ephemeralUserPassword = "Xq9#mK2$vP7!zR4w"
)

// EnableSelfRegistrationFlag controls whether the detector may create and delete ephemeral GitLab
// verification resources: (1) an ephemeral private empty project under authenticated default admin
// credentials when no writable project exists, and (2) an ephemeral self-registered user and
// private empty project when open registration without admin approval is enabled.
var EnableSelfRegistrationFlag = flag.Bool(
	"cve_2026_97229_enable_self_registration",
	false,
	"allow ephemeral GitLab project/user creation and cleanup during CVE-2026-97229 detection",
)

type credentialPair struct {
	username string
	password string
}

// defaultGitLabCredentials stays capped at 3 well-known GitLab default admin pairs so
// scanning never approaches Devise's default 10-attempt account lockout threshold.
var defaultGitLabCredentials = []credentialPair{
	{username: "root", password: "5iveL!fe"},
	{username: "root", password: "password"},
	{username: "admin", password: "5iveL!fe"},
}

var (
	metaCSRFPattern1     = regexp.MustCompile(`<meta\s+name="csrf-token"\s+content="([^"]+)"`)
	metaCSRFPattern2     = regexp.MustCompile(`<meta\s+content="([^"]+)"\s+name="csrf-token"`)
	inputTagPattern      = regexp.MustCompile(`(?i)<input\b[^>]*>`)
	inputAuthNamePattern = regexp.MustCompile(`(?i)\bname="authenticity_token"`)
	inputValuePattern    = regexp.MustCompile(`(?i)\bvalue="([^"]+)"`)
	formBlockPattern     = regexp.MustCompile(`(?s)<form\b[^>]*action="([^"]*)"[^>]*>(.*?)</form>`)
)

// Module implements the module.VulnDetector interface for CVE-2026-97229.
type Module struct {
	*module.BaseModule
	coreConfig             *config.Config
	enableSelfRegistration bool
	nowFn                  func() time.Time
	nonceFn                func() string
}

func init() {
	module.RegisterDetector(moduleName, New)
}

// New returns a new instance of the CVE-2026-97229 detector module.
func New(ctx context.Context, cfg *config.Config) (module.VulnDetector, error) {
	if cfg == nil {
		cfg = config.Default()
	}
	enableSelfReg := false
	if EnableSelfRegistrationFlag != nil {
		enableSelfReg = *EnableSelfRegistrationFlag
	}
	return &Module{
		BaseModule:             module.NewBaseModule(moduleName),
		coreConfig:             cfg,
		enableSelfRegistration: enableSelfReg,
		nowFn:                  time.Now,
		nonceFn:                randomHexNonce,
	}, nil
}

// Advisories returns the vulnerability advisory reported by this module.
func (m *Module) Advisories() []*vpb.Vulnerability {
	return []*vpb.Vulnerability{baseVulnerability()}
}

func baseVulnerability() *vpb.Vulnerability {
	return vpb.Vulnerability_builder{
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
	}.Build()
}

type detectionEvidence struct {
	authMode    string
	projectPath string
	errorDetail string
}

// Detect probes web services for the GitLab CI/CD Onigmo integer overflow (CVE-2026-97229)
// using a non-destructive two-probe regex compilation differential.
func (m *Module) Detect(ctx context.Context, service *nspb.NetworkService) (*dpb.DetectionReportList, error) {
	ctx = log.ContextForModuleAndService(ctx, m.Name(), service) // NOMUTANTS -- diagnostic logging context
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !netservice.IsWebService(service) {
		return nil, nil
	}

	roots, err := candidateWebRoots(service)
	if err != nil {
		return nil, err
	}

	seenRoots := make(map[string]bool, len(roots))
	for _, rawRoot := range roots {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		baseURL := strings.TrimRight(rawRoot, "/")
		if baseURL == "" || seenRoots[baseURL] {
			continue
		}
		seenRoots[baseURL] = true

		evidence, err := m.probeGitLabRoot(ctx, service, baseURL)
		if err != nil {
			return nil, err
		}
		if evidence != nil {
			return m.buildDetectionReport(service, baseURL, evidence), nil
		}
	}

	return nil, nil
}

func candidateWebRoots(service *nspb.NetworkService) ([]string, error) {
	roots, err := netservice.BuildAllWebRoots(service)
	if err != nil {
		return nil, err
	}
	appRoot := strings.Trim(strings.TrimSpace(service.GetServiceContext().GetWebServiceContext().GetApplicationRoot()), "/")
	if appRoot == "" || !isValidRelativePath(appRoot) {
		return roots, nil
	}
	candidates := make([]string, 0, len(roots)*2)
	for _, rawRoot := range roots {
		trimmedRoot := strings.TrimRight(rawRoot, "/")
		candidates = append(candidates, trimmedRoot+"/"+appRoot, trimmedRoot)
	}
	return candidates, nil
}

func (m *Module) newSessionClient(service *nspb.NetworkService) (goohttp.Client, error) {
	opts := goohttp.DefaultClientOptions()
	opts.StoreCookies = true
	opts.DisableFollowRedirects = true
	if err := opts.LoadAuthorities(service); err != nil {
		return nil, err
	}
	return goohttp.NewClient(m.coreConfig, opts)
}

func (m *Module) probeGitLabRoot(ctx context.Context, service *nspb.NetworkService, baseURL string) (*detectionEvidence, error) {
	checkClient, err := m.newSessionClient(service)
	if err != nil {
		return nil, err
	}

	isGitLab, err := m.isGitLabSignInPage(ctx, checkClient, baseURL)
	if err != nil {
		return nil, err
	}
	if !isGitLab {
		return nil, nil
	}

	// Path 1: Check well-known default admin credentials.
	for _, cred := range defaultGitLabCredentials {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		ev, authOK, err := m.tryDefaultCredential(ctx, service, baseURL, cred)
		if err != nil {
			return nil, err
		}
		if ev != nil {
			return ev, nil
		}
		if authOK {
			// Authenticated successfully as admin on a patched or non-vulnerable instance;
			// no need to try other credentials or self-register.
			return nil, nil
		}
	}

	// Path 2: Optional ephemeral self-registration + private empty project + immediate cleanup.
	if !m.enableSelfRegistration {
		return nil, nil
	}
	return m.trySelfRegistration(ctx, service, baseURL)
}

func (m *Module) isGitLabSignInPage(ctx context.Context, client goohttp.Client, baseURL string) (bool, error) {
	status, hdrs, body, err := m.doRequest(ctx, client, http.MethodGet, baseURL+"/users/sign_in", nil, "")
	if err != nil {
		return false, err
	}
	if status != http.StatusOK {
		return false, nil
	}
	if extractCSRFToken(body) == "" && extractFormToken(body, "/users/sign_in") == "" {
		return false, nil
	}
	return hasGitLabCookie(hdrs) || hasGitLabHTMLMarkers(body), nil
}

func hasGitLabCookie(hdrs http.Header) bool {
	for _, cookie := range hdrs.Values("Set-Cookie") {
		lower := strings.ToLower(cookie)
		if strings.Contains(lower, "_gitlab_session=") {
			return true
		}
	}
	return false
}

func hasGitLabHTMLMarkers(body string) bool {
	lower := strings.ToLower(body)
	hasOGGitLab := strings.Contains(lower, `property="og:site_name"`) && strings.Contains(lower, `content="gitlab"`)
	hasSessionPage := strings.Contains(lower, `data-page="sessions:new"`) || strings.Contains(lower, `data-page="initial_setup:new"`)
	return strings.Contains(lower, "window.gon={}") || hasOGGitLab || hasSessionPage
}

type gitLabSession struct {
	mod       *Module
	client    goohttp.Client
	baseURL   string
	csrfToken string
}

func (m *Module) newGitLabSession(service *nspb.NetworkService, baseURL string) (*gitLabSession, error) {
	client, err := m.newSessionClient(service)
	if err != nil {
		return nil, err
	}
	return &gitLabSession{
		mod:     m,
		client:  client,
		baseURL: baseURL,
	}, nil
}

func (m *Module) tryDefaultCredential(ctx context.Context, service *nspb.NetworkService, baseURL string, cred credentialPair) (*detectionEvidence, bool, error) {
	sess, err := m.newGitLabSession(service, baseURL)
	if err != nil {
		return nil, false, err
	}

	status, _, signInHTML, err := sess.get(ctx, "/users/sign_in")
	if err != nil {
		return nil, false, err
	}
	if status != http.StatusOK {
		return nil, false, nil
	}
	token := extractFormToken(signInHTML, "/users/sign_in")
	if token == "" {
		return nil, false, nil
	}

	form := url.Values{
		"authenticity_token": {token},
		"user[login]":        {cred.username},
		"user[password]":     {cred.password},
	}
	postStatus, hdrs, _, err := sess.postForm(ctx, "/users/sign_in", form)
	if err != nil {
		return nil, false, err
	}
	if !isSuccessfulAuthRedirect(postStatus, hdrs.Get("Location")) {
		return nil, false, nil
	}

	dashStatus, _, dashHTML, err := sess.get(ctx, "/dashboard/projects")
	if err != nil {
		return nil, false, err
	}
	if dashStatus != http.StatusOK {
		return nil, false, nil
	}
	sess.csrfToken = extractCSRFToken(dashHTML)
	if sess.csrfToken == "" {
		return nil, false, nil
	}

	projectPath, err := sess.findWritableProject(ctx)
	if err != nil {
		return nil, true, err
	}
	if projectPath == "" {
		if !m.enableSelfRegistration {
			return nil, true, nil
		}
		var cleanupFn func()
		projectPath, cleanupFn, err = sess.createEphemeralProject(ctx)
		if cleanupFn != nil {
			defer cleanupFn() // NOMUTANTS -- best-effort cleanup of ephemeral project
		}
		if err != nil || projectPath == "" {
			return nil, true, err
		}
	}

	errMsg, err := sess.verifyDifferentialCILint(ctx, projectPath)
	if err != nil || errMsg == "" {
		return nil, true, err
	}
	return &detectionEvidence{
		authMode:    "default_credentials",
		projectPath: projectPath,
		errorDetail: errMsg,
	}, true, nil
}

func (m *Module) trySelfRegistration(ctx context.Context, service *nspb.NetworkService, baseURL string) (*detectionEvidence, error) {
	sess, err := m.newGitLabSession(service, baseURL)
	if err != nil {
		return nil, err
	}

	status, _, signUpHTML, err := sess.get(ctx, "/users/sign_up")
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK || !hasSignUpForm(signUpHTML) {
		return nil, nil
	}
	signUpToken := extractFormToken(signUpHTML, "/users")
	if signUpToken == "" {
		return nil, nil
	}

	nonce := m.nonceFn()
	username := "glcheck_" + nonce
	email := username + "@example.org"
	form := url.Values{
		"authenticity_token":   {signUpToken},
		"new_user[first_name]": {"Security"},
		"new_user[last_name]":  {"Verifier"},
		"new_user[username]":   {username},
		"new_user[email]":      {email},
		"new_user[password]":   {ephemeralUserPassword},
	}

	regStatus, hdrs, _, err := sess.postForm(ctx, "/users", form)
	if err != nil {
		return nil, err
	}
	if !isSuccessfulAuthRedirect(regStatus, hdrs.Get("Location")) {
		return nil, nil
	}

	// Ensure ephemeral self-registered account is deleted even if a later step fails.
	defer sess.deleteSelfRegisteredUser(ctx, username, ephemeralUserPassword) // NOMUTANTS -- best-effort cleanup of ephemeral user

	dashStatus, _, dashHTML, err := sess.get(ctx, "/dashboard/projects")
	if err != nil {
		return nil, err
	}
	if dashStatus != http.StatusOK {
		return nil, nil
	}
	sess.csrfToken = extractCSRFToken(dashHTML)
	if sess.csrfToken == "" {
		return nil, nil
	}

	ephemeralPath, cleanupProject, err := sess.createEphemeralProject(ctx)
	if cleanupProject != nil {
		defer cleanupProject() // NOMUTANTS -- best-effort cleanup of ephemeral project
	}
	if err != nil || ephemeralPath == "" {
		return nil, err
	}

	errMsg, err := sess.verifyDifferentialCILint(ctx, ephemeralPath)
	if err != nil || errMsg == "" {
		return nil, err
	}
	return &detectionEvidence{
		authMode:    "self_registration",
		projectPath: ephemeralPath,
		errorDetail: errMsg,
	}, nil
}

func hasSignUpForm(html string) bool {
	return strings.Contains(html, `name="new_user[username]"`) || strings.Contains(html, `name="user[username]"`)
}

func isSuccessfulAuthRedirect(status int, location string) bool {
	if status != http.StatusFound && status != http.StatusSeeOther {
		return false
	}
	if location == "" {
		return false
	}
	parsed, err := url.Parse(location)
	path := location
	if err == nil && parsed.Path != "" {
		path = parsed.Path
	}
	lower := strings.ToLower(strings.TrimRight(path, "/"))
	isAuthForm := strings.HasSuffix(lower, "/users/sign_in") || strings.HasSuffix(lower, "/users/sign_up")
	isPendingChallenge := strings.Contains(lower, "/users/password/") || strings.Contains(lower, "/users/almost_there")
	return !isAuthForm && !isPendingChallenge
}

type graphQLProjectsResponse struct {
	Data struct {
		Projects struct {
			Nodes []struct {
				FullPath        string `json:"fullPath"`
				UserPermissions struct {
					CreatePipeline bool `json:"createPipeline"`
				} `json:"userPermissions"`
			} `json:"nodes"`
		} `json:"projects"`
	} `json:"data"`
}

func (s *gitLabSession) findWritableProject(ctx context.Context) (string, error) {
	payload := `{"query":"query { projects(first: 10) { nodes { fullPath userPermissions { createPipeline } } } }"}`
	status, _, body, err := s.postJSON(ctx, "/api/graphql", payload)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", nil
	}
	var parsed graphQLProjectsResponse
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return "", nil
	}
	for _, node := range parsed.Data.Projects.Nodes {
		if node.UserPermissions.CreatePipeline && isValidRelativePath(node.FullPath) {
			return node.FullPath, nil
		}
	}
	return "", nil
}

type graphQLCurrentUserResponse struct {
	Data struct {
		CurrentUser *struct {
			Username  string `json:"username"`
			Namespace struct {
				ID       string `json:"id"`
				FullPath string `json:"fullPath"`
			} `json:"namespace"`
		} `json:"currentUser"`
	} `json:"data"`
}

func (s *gitLabSession) createEphemeralProject(ctx context.Context) (string, func(), error) {
	mePayload := `{"query":"query { currentUser { username namespace { id fullPath } } }"}`
	status, _, meBody, err := s.postJSON(ctx, "/api/graphql", mePayload)
	if err != nil {
		return "", nil, err
	}
	if status != http.StatusOK {
		return "", nil, nil
	}
	var me graphQLCurrentUserResponse
	if err := json.Unmarshal([]byte(meBody), &me); err != nil || me.Data.CurrentUser == nil {
		return "", nil, nil
	}
	nsGID := me.Data.CurrentUser.Namespace.ID
	nsFullPath := me.Data.CurrentUser.Namespace.FullPath
	slashIdx := strings.LastIndex(nsGID, "/")
	if slashIdx < 0 || slashIdx+1 >= len(nsGID) || !isValidRelativePath(nsFullPath) {
		return "", nil, nil
	}
	nsID := nsGID[slashIdx+1:]

	newStatus, _, newHTML, err := s.get(ctx, "/projects/new")
	if err != nil {
		return "", nil, err
	}
	formToken := s.csrfToken
	if newStatus == http.StatusOK {
		if extracted := extractFormToken(newHTML, "/projects"); extracted != "" {
			formToken = extracted
		}
	}

	projSlug := "glcheck-" + s.mod.nonceFn()
	projForm := url.Values{
		"authenticity_token":              {formToken},
		"project[name]":                   {projSlug},
		"project[path]":                   {projSlug},
		"project[namespace_id]":           {nsID},
		"project[visibility_level]":       {"0"},
		"project[initialize_with_readme]": {"false"},
	}
	createStatus, _, _, err := s.postForm(ctx, "/projects", projForm)
	if err != nil {
		return "", nil, err
	}
	if createStatus != http.StatusFound && createStatus != http.StatusSeeOther && createStatus != http.StatusOK {
		return "", nil, nil
	}

	fullPath := nsFullPath + "/" + projSlug
	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second) // NOMUTANTS -- defensive cleanup timeout
		defer cancel()                                                                        // NOMUTANTS -- defensive resource release
		delForm := url.Values{
			"_method":            {"delete"},
			"authenticity_token": {s.csrfToken},
		}
		_, _, _, _ = s.postForm(cleanupCtx, "/"+fullPath, delForm)
	}
	return fullPath, cleanup, nil
}

func (s *gitLabSession) deleteSelfRegisteredUser(ctx context.Context, username, password string) {
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second) // NOMUTANTS -- defensive cleanup timeout
	defer cancel()                                                                        // NOMUTANTS -- defensive resource release

	status, _, acctHTML, err := s.get(cleanupCtx, "/-/profile/account")
	if err != nil || status != http.StatusOK {
		return
	}
	token := extractFormToken(acctHTML, "/users")
	if token == "" {
		return
	}
	delForm := url.Values{
		"_method":            {"delete"},
		"authenticity_token": {token},
		"password":           {password},
		"username":           {username},
	}
	_, _, _, _ = s.postForm(cleanupCtx, "/users", delForm)
}

type ciLintRequest struct {
	Content string `json:"content"`
	DryRun  bool   `json:"dry_run"`
}

type ciLintResponse struct {
	Valid  *bool    `json:"valid"`
	Errors []string `json:"errors"`
	Jobs   []struct {
		Name string `json:"name"`
	} `json:"jobs"`
}

func (s *gitLabSession) verifyDifferentialCILint(ctx context.Context, projectPath string) (string, error) {
	// Step 1: Benign control regex must compile validly and emit the expected CI job entry.
	benignResp, ok, err := s.postCILint(ctx, projectPath, benignCIYAML)
	if err != nil || !ok {
		return "", err
	}
	if benignResp.Valid == nil || !*benignResp.Valid || len(benignResp.Errors) != 0 || !hasJobNamed(benignResp, ciJobName) {
		return "", nil
	}

	// Step 2: 64-byte absent-operator quantifier overflow probe.
	probeResp, ok, err := s.postCILint(ctx, projectPath, overflowProbeCIYAML)
	if err != nil || !ok {
		return "", err
	}
	if probeResp.Valid == nil || *probeResp.Valid {
		return "", nil
	}
	for _, msg := range probeResp.Errors {
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "regexp is invalid") && strings.Contains(lower, "undefined error code") {
			return msg, nil
		}
	}
	return "", nil
}

func hasJobNamed(resp *ciLintResponse, want string) bool {
	for _, j := range resp.Jobs {
		if j.Name == want {
			return true
		}
	}
	return false
}

func (s *gitLabSession) postCILint(ctx context.Context, projectPath, yamlContent string) (*ciLintResponse, bool, error) {
	reqBody, err := json.Marshal(ciLintRequest{
		Content: yamlContent,
		DryRun:  false,
	})
	if err != nil { // NOMUTANTS -- static struct marshaling cannot fail
		return nil, false, nil
	}
	status, hdrs, body, err := s.postJSON(ctx, "/"+projectPath+"/-/ci/lint", string(reqBody))
	if err != nil {
		return nil, false, err
	}
	if status != http.StatusOK {
		return nil, false, nil
	}
	if !strings.Contains(strings.ToLower(hdrs.Get("Content-Type")), "application/json") {
		return nil, false, nil
	}
	var parsed ciLintResponse
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return nil, false, nil
	}
	return &parsed, true, nil
}

func (s *gitLabSession) get(ctx context.Context, relPath string) (int, http.Header, string, error) {
	return s.mod.doRequest(ctx, s.client, http.MethodGet, s.baseURL+relPath, nil, "")
}

func (s *gitLabSession) postForm(ctx context.Context, relPath string, form url.Values) (int, http.Header, string, error) {
	return s.mod.doRequest(
		ctx,
		s.client,
		http.MethodPost,
		s.baseURL+relPath,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		form.Encode(),
	)
}

func (s *gitLabSession) postJSON(ctx context.Context, relPath, payload string) (int, http.Header, string, error) {
	return s.mod.doRequest(
		ctx,
		s.client,
		http.MethodPost,
		s.baseURL+relPath,
		map[string]string{
			"Content-Type": "application/json",
			"Accept":       "application/json",
			"X-CSRF-Token": s.csrfToken,
		},
		payload,
	)
}

func (m *Module) doRequest(ctx context.Context, client goohttp.Client, method, targetURL string, headers map[string]string, body string) (int, http.Header, string, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, "", err
	}
	var bodyReader io.Reader
	if body != "" {
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil {
		return 0, nil, "", nil
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, "", ctxErr
		}
		log.DebugContextf(ctx, log.DebugLevelRequest, "HTTP %s %q failed: %v", method, targetURL, err) // NOMUTANTS -- diagnostic logging
		return 0, nil, "", nil
	}
	defer resp.Body.Close()

	data, err := goohttp.ReadBody(resp, maxResponseBytes)
	if err != nil && !errors.Is(err, io.EOF) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, "", ctxErr
		}
		return resp.StatusCode, resp.Header, "", nil
	}
	return resp.StatusCode, resp.Header, string(data), nil
}

func extractCSRFToken(html string) string {
	if m := metaCSRFPattern1.FindStringSubmatch(html); len(m) == 2 {
		return m[1]
	}
	if m := metaCSRFPattern2.FindStringSubmatch(html); len(m) == 2 {
		return m[1]
	}
	return ""
}

func extractFormToken(html string, actionSuffix string) string {
	for _, match := range formBlockPattern.FindAllStringSubmatch(html, -1) {
		action, inner := match[1], match[2]
		if action == actionSuffix || strings.HasSuffix(action, actionSuffix) {
			for _, inputTag := range inputTagPattern.FindAllString(inner, -1) {
				if inputAuthNamePattern.MatchString(inputTag) {
					if vm := inputValuePattern.FindStringSubmatch(inputTag); len(vm) == 2 {
						return vm[1]
					}
				}
			}
		}
	}
	return extractCSRFToken(html)
}

func isValidRelativePath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, " \t\r\n?#\\") {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= 0x20 || p[i] >= 0x7f {
			return false
		}
	}
	return true
}

func randomHexNonce() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil { // NOMUTANTS -- crypto/rand fallback is unreachable in healthy OS
		return "7f9a2b1c"
	}
	return hex.EncodeToString(b[:])
}

func (m *Module) buildDetectionReport(service *nspb.NetworkService, baseURL string, evidence *detectionEvidence) *dpb.DetectionReportList {
	vuln := baseVulnerability()
	detail := fmt.Sprintf(
		"Verified GitLab CVE-2026-97229 Onigmo 32-bit quantifier length overflow on %s/%s/-/ci/lint (mode=%s): %s",
		baseURL,
		evidence.projectPath,
		evidence.authMode,
		evidence.errorDetail,
	)
	vuln.SetAdditionalDetails([]*vpb.AdditionalDetail{
		vpb.AdditionalDetail_builder{
			Description: "Differential CI Lint Onigmo Regex Compilation Verification",
			TextData: vpb.TextData_builder{
				Text: detail,
			}.Build(),
		}.Build(),
	})

	report := dpb.DetectionReport_builder{
		TargetInfo: rpb.TargetInfo_builder{
			NetworkEndpoints: []*npb.NetworkEndpoint{service.GetNetworkEndpoint()},
		}.Build(),
		NetworkService:     service,
		DetectionTimestamp: tspb.New(m.nowFn()),
		DetectionStatus:    dpb.DetectionStatus_VULNERABILITY_VERIFIED,
		Vulnerability:      vuln,
	}.Build()

	return dpb.DetectionReportList_builder{
		DetectionReports: []*dpb.DetectionReport{report},
	}.Build()
}
