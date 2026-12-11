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
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"golang.org/x/net/html"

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

	maxResponseBytes              = 256 * 1024
	maxDrainBytes                 = 4096
	maxConsecutiveTransportErrors = 2
	defaultCleanupTimeout         = 10 * time.Second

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

	maxErrorDetailLength  = 256
	maxRelativePathLength = 512
	maxTokenLength        = 256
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

// defaultGitLabCredentials is capped at 3 well-known default/seed GitLab admin credential pairs
// ("5iveL!fe" is GitLab's historical default initial root password from
// db/fixtures/production/001_admin.rb prior to 14.0 and common Omnibus/Docker seed scripts,
// paired with "root"/"password" and "admin"/"5iveL!fe") so scanning stays well below Devise's
// default 10-attempt account lockout threshold.
var defaultGitLabCredentials = []credentialPair{
	{username: "root", password: "5iveL!fe"},
	{username: "root", password: "password"},
	{username: "admin", password: "5iveL!fe"},
}

var (
	errConfigNil     = errors.New("config is nil")
	errTargetBlocked = errors.New("target URL blocked")
	errHTTPTransport = errors.New("http transport failure")
)

// Module implements the module.VulnDetector interface for CVE-2026-97229.
type Module struct {
	*module.BaseModule
	coreConfig             *config.Config
	httpClient             goohttp.Client
	enableSelfRegistration bool
	nowFn                  func() time.Time
	nonceFn                func() string
}

func init() {
	module.RegisterDetector(moduleName, New)
}

// New returns a new instance of the CVE-2026-97229 detector module, or errConfigNil if cfg is nil.
func New(ctx context.Context, cfg *config.Config) (module.VulnDetector, error) {
	if cfg == nil {
		return nil, errConfigNil
	}
	opts := goohttp.DefaultClientOptions()
	// StoreCookies stays false (default); gitLabSession isolates cookies per attempt.
	opts.DisableFollowRedirects = true
	client, err := goohttp.NewClient(cfg, opts)
	if err != nil {
		return nil, err
	}
	return &Module{
		BaseModule:             module.NewBaseModule(moduleName),
		coreConfig:             cfg,
		httpClient:             client,
		enableSelfRegistration: *EnableSelfRegistrationFlag,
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

	opts := goohttp.DefaultClientOptions()
	if err := opts.LoadAuthorities(service); err != nil {
		return nil, err
	}
	if len(opts.AllowedAuthorities) == 0 { // NOMUTANTS -- IsWebService and LoadAuthorities ensure non-empty AllowedAuthorities
		return nil, netendpoint.ErrEndpointMissingAddress
	}

	roots, err := candidateWebRoots(service, opts)
	if err != nil {
		return nil, err
	}

	for _, baseURL := range roots {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		evidence, matchedGitLab, err := m.probeGitLabRoot(ctx, opts, baseURL)
		if err != nil {
			return nil, err
		}
		if evidence != nil {
			return m.buildDetectionReport(service, baseURL, evidence), nil
		}
		if matchedGitLab {
			return nil, nil
		}
	}

	return nil, nil
}

func candidateWebRoots(service *nspb.NetworkService, opts *goohttp.ClientOptions) ([]string, error) {
	roots, err := netservice.BuildAllWebRoots(service)
	if err != nil {
		return nil, err
	}
	rawAppRoot := strings.TrimSpace(service.GetServiceContext().GetWebServiceContext().GetApplicationRoot())
	appRoot := strings.Trim(rawAppRoot, "/")
	hasSubpath := false
	if appRoot != "" && isValidRelativePath(appRoot) {
		if parsedAppRoot, parseErr := url.Parse(rawAppRoot); parseErr == nil &&
			parsedAppRoot.Scheme == "" &&
			parsedAppRoot.User == nil &&
			parsedAppRoot.Host == "" &&
			parsedAppRoot.RawQuery == "" &&
			!parsedAppRoot.ForceQuery &&
			parsedAppRoot.Fragment == "" {
			hasSubpath = true
		}
	}
	candidates := make([]string, 0, len(roots)*2)
	seen := make(map[string]bool, len(roots)*2)
	appendIfAllowed := func(raw string) {
		u := strings.TrimRight(raw, "/")
		if u != "" && !seen[u] && isAllowedTargetURL(u, opts) {
			seen[u] = true
			candidates = append(candidates, u)
		}
	}
	for _, rawRoot := range roots {
		trimmedRoot := strings.TrimRight(rawRoot, "/")
		if hasSubpath {
			appendIfAllowed(trimmedRoot + "/" + appRoot)
		}
		appendIfAllowed(trimmedRoot)
	}
	return candidates, nil
}

type credentialAttemptResult struct {
	evidence       *detectionEvidence
	authOK         bool
	rateLimited    bool
	transportError bool
}

func (m *Module) probeGitLabRoot(ctx context.Context, opts *goohttp.ClientOptions, baseURL string) (*detectionEvidence, bool, error) {
	isGitLab, err := m.isGitLabSignInPage(ctx, opts, baseURL)
	if err != nil {
		return nil, false, err
	}
	if !isGitLab {
		return nil, false, nil
	}

	// Path 1: Check well-known default admin credentials.
	consecutiveTransportErrs := 0
	for _, cred := range defaultGitLabCredentials {
		if err := ctx.Err(); err != nil {
			return nil, true, err
		}
		res, err := m.tryDefaultCredential(ctx, opts, baseURL, cred)
		if err != nil {
			return nil, true, err
		}
		if res.evidence != nil {
			return res.evidence, true, nil
		}
		if res.authOK || res.rateLimited {
			// Stop probing immediately if authenticated as admin or rate-limited (HTTP 429).
			return nil, true, nil
		}
		if res.transportError {
			consecutiveTransportErrs++
			if consecutiveTransportErrs >= maxConsecutiveTransportErrors {
				return nil, true, nil
			}
			continue
		}
		consecutiveTransportErrs = 0
	}

	// Path 2: Optional ephemeral self-registration + private empty project + immediate cleanup.
	if !m.enableSelfRegistration {
		return nil, true, nil
	}
	ev, err := m.trySelfRegistration(ctx, opts, baseURL)
	return ev, true, err
}

func (m *Module) isGitLabSignInPage(ctx context.Context, opts *goohttp.ClientOptions, baseURL string) (bool, error) {
	status, hdrs, body, err := m.doRequest(ctx, opts, nil, http.MethodGet, baseURL+"/users/sign_in", nil, "", bodyReadOn200)
	if err != nil {
		if errors.Is(err, errHTTPTransport) || errors.Is(err, errTargetBlocked) {
			return false, nil
		}
		return false, err
	}
	if status != http.StatusOK {
		return false, nil
	}
	if extractFormToken(body, "/users/sign_in") == "" {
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
	opts      *goohttp.ClientOptions
	jar       http.CookieJar
	baseURL   string
	csrfToken string
}

func (m *Module) newGitLabSession(opts *goohttp.ClientOptions, baseURL string) *gitLabSession {
	jar, _ := cookiejar.New(nil) // NOMUTANTS -- cookiejar.New(nil) never returns an error
	return &gitLabSession{
		mod:     m,
		opts:    opts,
		jar:     jar,
		baseURL: baseURL,
	}
}

func classifyAttemptErr(err error, status int) (credentialAttemptResult, bool, error) {
	if errors.Is(err, errHTTPTransport) {
		return credentialAttemptResult{transportError: true}, true, nil
	}
	if errors.Is(err, errTargetBlocked) {
		return credentialAttemptResult{}, true, nil
	}
	if err != nil {
		return credentialAttemptResult{}, true, err
	}
	if status == http.StatusTooManyRequests {
		return credentialAttemptResult{rateLimited: true}, true, nil
	}
	return credentialAttemptResult{}, false, nil
}

func (m *Module) tryDefaultCredential(ctx context.Context, opts *goohttp.ClientOptions, baseURL string, cred credentialPair) (credentialAttemptResult, error) {
	sess := m.newGitLabSession(opts, baseURL)

	status, _, signInHTML, err := sess.get(ctx, "/users/sign_in")
	if res, handled, retErr := classifyAttemptErr(err, status); handled {
		return res, retErr
	}
	if status != http.StatusOK {
		return credentialAttemptResult{}, nil
	}
	token := extractFormToken(signInHTML, "/users/sign_in")
	if token == "" {
		return credentialAttemptResult{}, nil
	}

	form := url.Values{
		"authenticity_token": {token},
		"user[login]":        {cred.username},
		"user[password]":     {cred.password},
	}
	postStatus, hdrs, _, err := sess.postForm(ctx, "/users/sign_in", form)
	if res, handled, retErr := classifyAttemptErr(err, postStatus); handled {
		return res, retErr
	}
	if !isSuccessfulAuthRedirect(postStatus, hdrs.Get("Location")) {
		return credentialAttemptResult{}, nil
	}

	ev, dashStatus, dashFound, err := sess.verifyAuthenticatedSession(ctx, "default_credentials", true, m.enableSelfRegistration)
	if !dashFound {
		if res, handled, retErr := classifyAttemptErr(err, dashStatus); handled {
			return res, retErr
		}
		return credentialAttemptResult{}, err
	}
	return credentialAttemptResult{
		evidence: ev,
		authOK:   true,
	}, err
}

func (m *Module) trySelfRegistration(ctx context.Context, opts *goohttp.ClientOptions, baseURL string) (*detectionEvidence, error) {
	sess := m.newGitLabSession(opts, baseURL)

	status, _, signUpHTML, err := sess.get(ctx, "/users/sign_up")
	if err != nil {
		if errors.Is(err, errHTTPTransport) || errors.Is(err, errTargetBlocked) {
			return nil, nil
		}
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
	// Use the RFC 2606 reserved .invalid TLD (guaranteed NXDOMAIN at the DNS root) so outbound
	// confirmation or notification mail can never be routed to a real domain while still passing
	// GitLab's email syntax validation.
	email := username + "@example.invalid"
	ephemeralPassword := generateEphemeralPassword()
	form := url.Values{
		"authenticity_token":   {signUpToken},
		"new_user[first_name]": {"Security"},
		"new_user[last_name]":  {"Verifier"},
		"new_user[username]":   {username},
		"new_user[email]":      {email},
		"new_user[password]":   {ephemeralPassword},
	}

	regStatus, hdrs, _, err := sess.postForm(ctx, "/users", form)
	if err != nil {
		if errors.Is(err, errHTTPTransport) || errors.Is(err, errTargetBlocked) {
			return nil, nil
		}
		return nil, err
	}
	if !isSuccessfulAuthRedirect(regStatus, hdrs.Get("Location")) {
		return nil, nil
	}

	// LIFO defer order: register deleteSelfRegisteredUser before verifyAuthenticatedSession's
	// deferred project cleanup so the ephemeral project is deleted while the user session is still valid.
	defer sess.deleteSelfRegisteredUser(ctx, username, ephemeralPassword) // NOMUTANTS -- best-effort cleanup of ephemeral user

	ev, _, dashFound, err := sess.verifyAuthenticatedSession(ctx, "self_registration", false, true)
	if !dashFound && (errors.Is(err, errHTTPTransport) || errors.Is(err, errTargetBlocked)) {
		return nil, nil
	}
	return ev, err
}

func (s *gitLabSession) verifyAuthenticatedSession(ctx context.Context, authMode string, searchExisting, allowCreate bool) (*detectionEvidence, int, bool, error) {
	ok, dashStatus, err := s.loadDashboardCSRFToken(ctx)
	if err != nil || !ok {
		return nil, dashStatus, false, err
	}

	var projectPath string
	if searchExisting {
		projectPath, err = s.findWritableProject(ctx)
		if err != nil {
			if errors.Is(err, errHTTPTransport) || errors.Is(err, errTargetBlocked) {
				return nil, dashStatus, true, nil
			}
			return nil, dashStatus, true, err
		}
	}
	if projectPath == "" {
		if !allowCreate {
			return nil, dashStatus, true, nil
		}
		var cleanupFn func()
		projectPath, cleanupFn, err = s.createEphemeralProject(ctx)
		if cleanupFn != nil {
			defer cleanupFn() // NOMUTANTS -- best-effort cleanup of ephemeral project
		}
		if err != nil {
			if errors.Is(err, errHTTPTransport) || errors.Is(err, errTargetBlocked) {
				return nil, dashStatus, true, nil
			}
			return nil, dashStatus, true, err
		}
		if projectPath == "" {
			return nil, dashStatus, true, nil
		}
	}

	errMsg, err := s.verifyDifferentialCILint(ctx, projectPath)
	if err != nil {
		if errors.Is(err, errHTTPTransport) || errors.Is(err, errTargetBlocked) {
			return nil, dashStatus, true, nil
		}
		return nil, dashStatus, true, err
	}
	if errMsg == "" {
		return nil, dashStatus, true, nil
	}
	return &detectionEvidence{
		authMode:    authMode,
		projectPath: projectPath,
		errorDetail: errMsg,
	}, dashStatus, true, nil
}

func hasSignUpForm(html string) bool {
	return strings.Contains(html, `name="new_user[username]"`)
}

func normalizedLocationPath(location string) string {
	parsed, err := url.Parse(location)
	path := location
	if err == nil {
		path = parsed.Path
	}
	return strings.ToLower(strings.TrimRight(path, "/"))
}

func isSuccessfulAuthRedirect(status int, location string) bool {
	if status != http.StatusFound && status != http.StatusSeeOther {
		return false
	}
	if location == "" {
		return false
	}
	lower := normalizedLocationPath(location)
	isAuthForm := strings.HasSuffix(lower, "/users/sign_in") || strings.HasSuffix(lower, "/users/sign_up")
	isPendingChallenge := strings.Contains(lower, "/users/password/") || strings.Contains(lower, "/users/almost_there")
	return !isAuthForm && !isPendingChallenge
}

func isRedirectToPathSuffix(status int, location, expectedPathSuffix string) bool {
	if status != http.StatusFound && status != http.StatusSeeOther {
		return false
	}
	return strings.HasSuffix(normalizedLocationPath(location), strings.ToLower(expectedPathSuffix))
}

func isCleanupSuccessStatus(status int, location, rejectedRedirectSuffix string) bool {
	if status >= 200 && status < 300 {
		return true
	}
	if status != http.StatusFound && status != http.StatusSeeOther {
		return false
	}
	return !strings.HasSuffix(normalizedLocationPath(location), rejectedRedirectSuffix)
}

func (s *gitLabSession) loadDashboardCSRFToken(ctx context.Context) (bool, int, error) {
	dashStatus, _, dashHTML, err := s.get(ctx, "/dashboard/projects")
	if err != nil {
		return false, 0, err
	}
	s.csrfToken = extractCSRFToken(dashHTML)
	return s.csrfToken != "", dashStatus, nil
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
	status, _, body, err := s.postJSON(ctx, "/api/graphql", payload, bodyReadOn200)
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
		if !node.UserPermissions.CreatePipeline || !isValidRelativePath(node.FullPath) {
			continue
		}
		if isAllowedTargetURL(s.baseURL+"/"+node.FullPath+"/-/ci/lint", s.opts) {
			return node.FullPath, nil
		}
	}
	return "", nil
}

type graphQLCurrentUserResponse struct {
	Data struct {
		CurrentUser *struct {
			Namespace struct {
				ID       string `json:"id"`
				FullPath string `json:"fullPath"`
			} `json:"namespace"`
		} `json:"currentUser"`
	} `json:"data"`
}

func (s *gitLabSession) createEphemeralProject(ctx context.Context) (string, func(), error) {
	mePayload := `{"query":"query { currentUser { namespace { id fullPath } } }"}`
	status, _, meBody, err := s.postJSON(ctx, "/api/graphql", mePayload, bodyReadOn200)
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

	projSlug := "glcheck-" + s.mod.nonceFn()
	fullPath := nsFullPath + "/" + projSlug
	if !isAllowedTargetURL(s.baseURL+"/"+fullPath, s.opts) || !isAllowedTargetURL(s.baseURL+"/"+fullPath+"/-/ci/lint", s.opts) {
		return "", nil, nil
	}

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

	projForm := url.Values{
		"authenticity_token":              {formToken},
		"project[name]":                   {projSlug},
		"project[path]":                   {projSlug},
		"project[namespace_id]":           {nsID},
		"project[visibility_level]":       {"0"},
		"project[initialize_with_readme]": {"false"},
	}
	createStatus, hdrs, _, err := s.postForm(ctx, "/projects", projForm)
	if err != nil {
		return "", nil, err
	}
	if !isRedirectToPathSuffix(createStatus, hdrs.Get("Location"), "/"+fullPath) {
		return "", nil, nil
	}

	cleanup := func() {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.mod.cleanupRequestTimeout()) // NOMUTANTS -- defensive cleanup timeout
		defer cancel()                                                                                       // NOMUTANTS -- defensive resource release
		delForm := url.Values{
			"_method":            {"delete"},
			"authenticity_token": {s.csrfToken},
		}
		delStatus, delHdrs, _, delErr := s.postForm(cleanupCtx, "/"+fullPath, delForm)
		if delErr != nil {
			log.WarnContextf(cleanupCtx, "Ephemeral project cleanup POST failed for %s", fullPath) // NOMUTANTS -- diagnostic logging
			return
		}
		if !isCleanupSuccessStatus(delStatus, delHdrs.Get("Location"), "/users/sign_in") { // NOMUTANTS -- diagnostic logging
			log.WarnContextf(cleanupCtx, "Ephemeral project cleanup POST returned HTTP %d for %s", delStatus, fullPath) // NOMUTANTS -- diagnostic logging
		}
	}
	return fullPath, cleanup, nil
}

func (m *Module) cleanupRequestTimeout() time.Duration {
	if t := m.coreConfig.TimeoutPerRequest(); t > 0 {
		return t
	}
	return defaultCleanupTimeout
}

func (s *gitLabSession) deleteSelfRegisteredUser(ctx context.Context, username, password string) {
	reqTimeout := s.mod.cleanupRequestTimeout()
	baseCtx := context.WithoutCancel(ctx)
	getCtx, cancelGet := context.WithTimeout(baseCtx, reqTimeout) // NOMUTANTS -- defensive per-request cleanup timeout
	defer cancelGet()                                             // NOMUTANTS -- defensive resource release

	status, _, acctHTML, err := s.get(getCtx, "/-/profile/account")
	if err != nil {
		log.WarnContextf(getCtx, "Ephemeral user cleanup GET /-/profile/account failed for %s", username) // NOMUTANTS -- diagnostic logging
		return
	}
	if status != http.StatusOK {
		log.WarnContextf(getCtx, "Ephemeral user cleanup GET /-/profile/account returned HTTP %d for %s", status, username) // NOMUTANTS -- diagnostic logging
		return
	}
	token := extractFormToken(acctHTML, "/users")
	if token == "" {
		log.WarnContextf(getCtx, "Ephemeral user cleanup could not find /users form token for %s", username) // NOMUTANTS -- diagnostic logging
		return
	}
	delForm := url.Values{
		"_method":            {"delete"},
		"authenticity_token": {token},
		"password":           {password},
		"username":           {username},
	}
	postCtx, cancelPost := context.WithTimeout(baseCtx, reqTimeout) // NOMUTANTS -- defensive per-request cleanup timeout
	defer cancelPost()                                              // NOMUTANTS -- defensive resource release
	delStatus, hdrs, _, delErr := s.postForm(postCtx, "/users", delForm)
	if delErr != nil {
		log.WarnContextf(postCtx, "Ephemeral user cleanup POST /users failed for %s", username) // NOMUTANTS -- diagnostic logging
		return
	}
	// Successful Devise RegistrationsController#destroy signs the deleted user out and redirects
	// (HTTP 303/302) to /users/sign_in; validation failure redirects back to /-/profile/account.
	if !isCleanupSuccessStatus(delStatus, hdrs.Get("Location"), "/-/profile/account") { // NOMUTANTS -- diagnostic logging
		log.WarnContextf(postCtx, "Ephemeral user cleanup POST /users returned HTTP %d for %s", delStatus, username) // NOMUTANTS -- diagnostic logging
	}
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
	if !ok {
		return "", err
	}
	if benignResp.Valid == nil || !*benignResp.Valid || benignResp.Errors == nil || len(benignResp.Errors) != 0 || !hasJobNamed(benignResp, ciJobName) {
		return "", nil
	}

	// Step 2: 64-byte absent-operator quantifier overflow probe.
	probeResp, ok, err := s.postCILint(ctx, projectPath, overflowProbeCIYAML)
	if !ok {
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
	status, _, body, err := s.postJSON(ctx, "/"+projectPath+"/-/ci/lint", string(reqBody), bodyReadOn200JSON)
	if err != nil {
		return nil, false, err
	}
	if status != http.StatusOK {
		return nil, false, nil
	}
	var parsed ciLintResponse
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		return nil, false, nil
	}
	return &parsed, true, nil
}

type bodyReadMode int

const (
	bodyDiscard bodyReadMode = iota
	bodyReadOn200
	bodyReadOn200JSON
)

func (s *gitLabSession) get(ctx context.Context, relPath string) (int, http.Header, string, error) {
	return s.mod.doRequest(ctx, s.opts, s.jar, http.MethodGet, s.baseURL+relPath, nil, "", bodyReadOn200)
}

func (s *gitLabSession) postForm(ctx context.Context, relPath string, form url.Values) (int, http.Header, string, error) {
	return s.mod.doRequest(
		ctx,
		s.opts,
		s.jar,
		http.MethodPost,
		s.baseURL+relPath,
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		form.Encode(),
		bodyDiscard,
	)
}

func (s *gitLabSession) postJSON(ctx context.Context, relPath, payload string, readMode bodyReadMode) (int, http.Header, string, error) {
	return s.mod.doRequest(
		ctx,
		s.opts,
		s.jar,
		http.MethodPost,
		s.baseURL+relPath,
		map[string]string{
			"Content-Type": "application/json",
			"Accept":       "application/json",
			"X-CSRF-Token": s.csrfToken,
		},
		payload,
		readMode,
	)
}

func isAllowedTargetURL(rawURL string, opts *goohttp.ClientOptions) bool {
	if opts == nil || len(opts.AllowedAuthorities) == 0 {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if (u.Scheme != "http" && u.Scheme != "https") ||
		u.Host == "" ||
		u.User != nil ||
		u.RawQuery != "" ||
		u.ForceQuery ||
		u.Fragment != "" ||
		strings.Contains(u.Path, "..") {
		return false
	}
	return opts.IsAuthorityAllowed(u) && !goohttp.IsURLPathForbidden(u, opts.ForbiddenPaths)
}

func (m *Module) effectiveMaxResponseBytes() int {
	limit := maxResponseBytes
	if cfgMax := m.coreConfig.MaxHTTPResponseBodySizeBytes(); cfgMax > 0 && cfgMax < limit {
		limit = cfgMax
	}
	return limit
}

func (m *Module) doRequest(ctx context.Context, opts *goohttp.ClientOptions, jar http.CookieJar, method, targetURL string, headers map[string]string, body string, readMode bodyReadMode) (int, http.Header, string, error) {
	if err := ctx.Err(); err != nil {
		return 0, nil, "", err
	}
	if !isAllowedTargetURL(targetURL, opts) {
		return 0, nil, "", errTargetBlocked
	}
	var bodyReader io.Reader
	if body != "" { // NOMUTANTS -- avoid empty buffer allocation on bodyless requests
		bodyReader = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, bodyReader)
	if err != nil { // NOMUTANTS -- isAllowedTargetURL already validates targetURL
		return 0, nil, "", errTargetBlocked
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if jar != nil {
		for _, c := range jar.Cookies(req.URL) {
			req.AddCookie(c)
		}
	}
	resp, err := m.httpClient.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, "", ctxErr
		}
		log.DebugContextf(ctx, log.DebugLevelRequest, "HTTP %s %q failed: %v", method, targetURL, err) // NOMUTANTS -- diagnostic logging
		return 0, nil, "", errHTTPTransport
	}
	defer resp.Body.Close()

	if jar != nil {
		if cookies := resp.Cookies(); len(cookies) > 0 {
			jar.SetCookies(req.URL, cookies)
		}
	}

	needBody := false
	switch readMode {
	case bodyReadOn200:
		needBody = resp.StatusCode == http.StatusOK
	case bodyReadOn200JSON:
		needBody = resp.StatusCode == http.StatusOK &&
			strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json")
	}
	if !needBody {
		_, _ = io.CopyN(io.Discard, resp.Body, maxDrainBytes) // NOMUTANTS -- keep-alive connection drain
		return resp.StatusCode, resp.Header, "", nil
	}

	data, err := goohttp.ReadBody(resp, m.effectiveMaxResponseBytes())
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, nil, "", ctxErr
		}
		return resp.StatusCode, resp.Header, "", nil
	}
	return resp.StatusCode, resp.Header, string(data), nil
}

func attrVal(tok html.Token, key string) string {
	for _, a := range tok.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val
		}
	}
	return ""
}

func isValidHeaderToken(v string) bool {
	if v == "" || len(v) > maxTokenLength {
		return false
	}
	for i := 0; i < len(v); i++ {
		if v[i] <= 0x20 || v[i] >= 0x7f || v[i] == '"' {
			return false
		}
	}
	return true
}

func extractTokens(rawHTML, actionSuffix string) (formTok, metaTok string) {
	z := html.NewTokenizer(strings.NewReader(rawHTML))
	inMatchingForm := false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return formTok, metaTok
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			switch tok.Data {
			case "meta":
				if metaTok == "" && strings.EqualFold(attrVal(tok, "name"), "csrf-token") {
					if v := attrVal(tok, "content"); isValidHeaderToken(v) {
						metaTok = v
					}
				}
			case "form":
				act := attrVal(tok, "action")
				inMatchingForm = actionSuffix != "" && (act == actionSuffix || strings.HasSuffix(act, actionSuffix))
			case "input":
				if inMatchingForm && formTok == "" && strings.EqualFold(attrVal(tok, "name"), "authenticity_token") {
					if v := attrVal(tok, "value"); isValidHeaderToken(v) {
						formTok = v
					}
				}
			}
		case html.EndTagToken:
			if name, _ := z.TagName(); strings.EqualFold(string(name), "form") {
				inMatchingForm = false
			}
		}
	}
}

func extractCSRFToken(rawHTML string) string {
	_, metaTok := extractTokens(rawHTML, "")
	return metaTok
}

func extractFormToken(rawHTML, actionSuffix string) string {
	formTok, metaTok := extractTokens(rawHTML, actionSuffix)
	if formTok != "" {
		return formTok
	}
	return metaTok
}

func isValidRelativePath(p string) bool {
	if p == "" || len(p) > maxRelativePathLength || strings.HasPrefix(p, "/") || strings.Contains(p, "..") || strings.ContainsAny(p, "?#\\") {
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

// generateEphemeralPassword generates a fresh per-registration random password (16 random bytes
// encoded as URL-safe Base64 with a fixed mixed-class prefix to satisfy GitLab password complexity
// rules) so self-registered accounts never share a hardcoded static password if cleanup fails.
func generateEphemeralPassword() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // NOMUTANTS -- crypto/rand.Read never fails in Go >= 1.24
	return "Ts9!" + base64.RawURLEncoding.EncodeToString(b[:])
}

func truncateWithEllipsis(s string, maxLen int) string {
	if len(s) > maxLen {
		return s[:maxLen-3] + "..."
	}
	return s
}

func sanitizeErrorDetail(raw string) string {
	var b strings.Builder
	b.Grow(len(raw)) // NOMUTANTS -- preallocate builder capacity
	for _, r := range raw {
		if r >= ' ' && r <= '~' {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	return truncateWithEllipsis(strings.TrimSpace(b.String()), maxErrorDetailLength)
}

func (m *Module) buildDetectionReport(service *nspb.NetworkService, baseURL string, evidence *detectionEvidence) *dpb.DetectionReportList {
	vuln := baseVulnerability()
	detail := fmt.Sprintf(
		"Verified GitLab CVE-2026-97229 Onigmo 32-bit quantifier length overflow on %s/%s/-/ci/lint (mode=%s): %s",
		baseURL,
		truncateWithEllipsis(evidence.projectPath, maxRelativePathLength),
		evidence.authMode,
		sanitizeErrorDetail(evidence.errorDetail),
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
