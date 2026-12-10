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

// Package cve2026110264 provides a Goonami detector for CVE-2026-110264
// (GitLab CE/EE Org-mode Onigmo 16-bit MemNumType range-repeat integer overflow RCE).
package cve2026110264

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/net/netservice"
	"golang.org/x/net/html"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
	tpb "google.golang.org/protobuf/types/known/timestamppb"
)

const (
	moduleName = "dt/cve2026110264"

	// rangeRepeatCount (32,768) exceeds the maximum positive value (32,767) of Onigmo's signed
	// 16-bit MemNumType (short) repeat index in compile_range_repeat_node (regcomp.c), wrapping
	// (MemNumType)reg->num_repeat to -32,768 while staying under the CVE-2026-97229 bytecode
	// expansion limit.
	rangeRepeatCount = 32768
	rangeRepeatAtom  = "a{,9}"
	verifiedCanary   = "TSUNAMI_VERIFIED"
	headingSuffix    = "HeadingEnd"

	defaultBranchName           = "main"
	maxDiscoveredProjects       = 5
	maxProjectPathLength        = 512
	maxBranchNameLength         = 256
	maxCSRFTokenLength          = 256
	maxConsecutiveTransportErrs = 2
	maxResponseBytes            = 512 * 1024
	// Bounded drain on non-200 responses lets Go's HTTP transport reuse keep-alive
	// connections for small error bodies without buffering arbitrarily large payloads.
	maxErrorDrainBytes = 4096
)

var (
	errConfigNil = errors.New("config is nil")
	orgProbeBody = buildOrgProbePayload()
)

type gitlabProject struct {
	PathWithNamespace string `json:"path_with_namespace"`
	DefaultBranch     string `json:"default_branch"`
}

type targetRoot struct {
	baseURL       string
	appRootPrefix string
}

type signInSession struct {
	csrfToken string
	cookies   []*http.Cookie
}

type httpResponseData struct {
	statusCode int
	cookies    []*http.Cookie
	body       []byte
}

type probeOutcome int

const (
	probeOutcomeNotFound probeOutcome = iota
	probeOutcomeVulnerable
	probeOutcomePatched
	probeOutcomeStop
	probeOutcomeTransportError
)

// Module implements the dt/cve2026110264 vulnerability detector.
type Module struct {
	*module.BaseModule
	httpClient goohttp.Client
}

func init() {
	module.RegisterDetector(moduleName, New)
}

// New returns a new instance of the CVE-2026-110264 detector module, or errConfigNil if cfg is nil.
func New(ctx context.Context, cfg *config.Config) (module.VulnDetector, error) {
	if cfg == nil {
		return nil, errConfigNil
	}
	opts := goohttp.DefaultClientOptions()
	// Disable redirects so 3xx responses never follow off-target or replay the ~704 KiB POST body.
	opts.DisableFollowRedirects = true
	// Reuse one client/transport across Detect calls without a shared cookie jar; session cookies
	// from /users/sign_in are forwarded explicitly per Detect invocation.
	client, err := goohttp.NewClient(cfg, opts)
	if err != nil {
		return nil, err
	}
	return &Module{
		BaseModule: module.NewBaseModule(moduleName),
		httpClient: client,
	}, nil
}

// Advisories returns the vulnerability advisory detected by this module.
func (m *Module) Advisories() []*vpb.Vulnerability {
	return []*vpb.Vulnerability{baseVulnerability()}
}

func baseVulnerability() *vpb.Vulnerability {
	return vpb.Vulnerability_builder{
		MainId: vpb.VulnerabilityId_builder{
			Publisher: "GOOGLE",
			Value:     "CVE-2026-110264",
		}.Build(),
		RelatedId: []*vpb.VulnerabilityId{
			vpb.VulnerabilityId_builder{
				Publisher: "CVE",
				Value:     "CVE-2026-110264",
			}.Build(),
		},
		Severity: vpb.Severity_CRITICAL,
		Title:    "GitLab CE/EE & Onigmo Regular Expression Range Repeat 16-bit Integer Overflow RCE (CVE-2026-110264)",
		Description: "The target GitLab instance is vulnerable to CVE-2026-110264. When rendering " +
			"or previewing an Org-mode (.org) document, org-ruby (<= 0.9.12) interpolates " +
			"user-defined #+TODO: keywords directly into Regexp.new(\"^#{@keyword}\\\\s*\") in " +
			"Orgmode::Headline#parse_keywords without Regexp.escape. In Ruby's Onigmo regular " +
			"expression engine prior to the CVE-2026-110264 fix, compile_range_repeat_node " +
			"increments reg->num_repeat and truncates the repeat index to a signed 16-bit " +
			"MemNumType (short, max 32,767) without checking for 16-bit signed integer overflow. " +
			"Supplying 32,768 range-repeat quantifiers overflows the repeat index negative, " +
			"enabling out-of-bounds memory indexing before repeat_stk in match_at and remote code " +
			"execution.",
		Recommendation: "Upgrade GitLab CE/EE to version 19.3.6, 19.4.3, 19.5.1, or later, which " +
			"rejects regular expressions when (MemNumType)reg->num_repeat <= 0 with " +
			"ONIGERR_TOO_MANY_RANGE_REPEAT. For installations using a system-managed Ruby runtime " +
			"rather than Omnibus packages, also upgrade Ruby to 3.3.13, 3.4.12, 4.0.9, or later.",
	}.Build()
}

// Detect probes the target web service for CVE-2026-110264 by discovering a public GitLab project
// and sending a zero-side-effect 32,768-quantifier Org-mode #+TODO: preview request.
func (m *Module) Detect(ctx context.Context, service *nspb.NetworkService) (*dpb.DetectionReportList, error) {
	ctx = log.ContextForModuleAndService(ctx, m.Name(), service) // NOMUTANTS -- diagnostic logging context
	if !netservice.IsWebService(service) {
		return nil, nil
	}

	webRoot, err := netservice.BuildWebRoot(service)
	if err != nil {
		return nil, err
	}

	opts := goohttp.DefaultClientOptions()
	if err := opts.LoadAuthorities(service); err != nil {
		return nil, err // NOMUTANTS -- BuildWebRoot already validates the endpoint address.
	}

	rawAppRoot := service.GetServiceContext().GetWebServiceContext().GetApplicationRoot()
	root, ok := validateTargetRoot(webRoot, rawAppRoot, opts)
	if !ok {
		return nil, nil
	}

	session, ok := fetchSignInSession(ctx, m.httpClient, root.baseURL+"/users/sign_in")
	if !ok {
		return nil, ctx.Err()
	}

	projects := discoverPublicProjects(ctx, m.httpClient, root.baseURL, root.appRootPrefix)
	consecutiveTransportErrs := 0
	for _, proj := range projects {
		previewURL := fmt.Sprintf(
			"%s/%s/-/preview/%s/README.org?file_path=README.org",
			root.baseURL,
			proj.PathWithNamespace,
			url.PathEscape(proj.DefaultBranch),
		)
		if !isAllowedPreviewURL(previewURL, opts) {
			continue
		}
		outcome := probeOrgPreview(ctx, m.httpClient, previewURL, session)
		if ctx.Err() != nil { // NOMUTANTS -- short-circuits remaining projects on cancellation; client.Do also aborts when ctx is canceled.
			return nil, ctx.Err()
		}
		switch outcome {
		case probeOutcomeVulnerable:
			return buildDetectionReport(service, previewURL), nil
		case probeOutcomeStop, probeOutcomePatched:
			return nil, nil
		case probeOutcomeTransportError:
			consecutiveTransportErrs++
			if consecutiveTransportErrs >= maxConsecutiveTransportErrs {
				return nil, nil
			}
		case probeOutcomeNotFound:
			consecutiveTransportErrs = 0
		}
	}

	return nil, ctx.Err()
}

func validateTargetRoot(webRoot, rawAppRoot string, opts *goohttp.ClientOptions) (targetRoot, bool) {
	baseURL, err := url.Parse(strings.TrimRight(webRoot, "/"))
	if err != nil {
		return targetRoot{}, false
	}
	if (baseURL.Scheme != "http" && baseURL.Scheme != "https") ||
		baseURL.Host == "" ||
		baseURL.User != nil ||
		baseURL.Path != "" ||
		baseURL.RawQuery != "" ||
		baseURL.ForceQuery ||
		baseURL.Fragment != "" ||
		!opts.IsAuthorityAllowed(baseURL) {
		return targetRoot{}, false
	}

	fallback := targetRoot{baseURL: baseURL.String()}
	trimmedRoot := strings.TrimSpace(rawAppRoot)
	if trimmedRoot == "" {
		return fallback, true
	}
	parsedAppRoot, err := url.Parse(trimmedRoot)
	if err != nil {
		return fallback, true
	}
	if (parsedAppRoot.Scheme != "" && !strings.EqualFold(parsedAppRoot.Scheme, baseURL.Scheme)) ||
		parsedAppRoot.User != nil ||
		(parsedAppRoot.Host != "" && !opts.IsAuthorityAllowed(parsedAppRoot)) {
		return fallback, true
	}
	rawPath := parsedAppRoot.Path
	if unescaped, err := url.PathUnescape(rawPath); err == nil {
		rawPath = unescaped
	}
	cleaned := path.Clean("/" + rawPath)
	if cleaned == "/" {
		return fallback, true
	}
	candidate := &url.URL{
		Scheme: baseURL.Scheme,
		Host:   baseURL.Host,
		Path:   cleaned,
	}
	if goohttp.IsURLPathForbidden(candidate, opts.ForbiddenPaths) {
		return fallback, true
	}
	return targetRoot{
		baseURL:       candidate.String(),
		appRootPrefix: strings.TrimPrefix(cleaned, "/") + "/",
	}, true
}

func sendRequest(ctx context.Context, client goohttp.Client, req *http.Request) (httpResponseData, error) {
	resp, err := client.Do(req)
	if err != nil {
		log.DebugContextf(ctx, log.DebugLevelService, "failed to %s %s: %v", req.Method, req.URL, err) // NOMUTANTS -- diagnostic logging
		return httpResponseData{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		_, _ = io.CopyN(io.Discard, resp.Body, maxErrorDrainBytes)
		return httpResponseData{statusCode: resp.StatusCode}, nil
	}

	bodyBytes, err := goohttp.ReadBody(resp, maxResponseBytes)
	if err != nil {
		return httpResponseData{}, err
	}
	return httpResponseData{
		statusCode: resp.StatusCode,
		cookies:    resp.Cookies(),
		body:       bodyBytes,
	}, nil
}

func fetchGET(ctx context.Context, client goohttp.Client, targetURL string) (httpResponseData, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return httpResponseData{}, false
	}
	data, err := sendRequest(ctx, client, req)
	if err != nil || data.statusCode != http.StatusOK {
		return httpResponseData{}, false
	}
	return data, true
}

func fetchSignInSession(ctx context.Context, client goohttp.Client, signInURL string) (signInSession, bool) {
	data, ok := fetchGET(ctx, client, signInURL)
	if !ok {
		return signInSession{}, false
	}

	hasGitLabCookie := false
	for _, c := range data.cookies {
		if c.Name == "_gitlab_session" || strings.HasPrefix(c.Name, "gitlab_") {
			hasGitLabCookie = true
			break
		}
	}
	hasGitLabMarker := hasGitLabCookie || bytes.Contains(bytes.ToLower(data.body), []byte("gitlab"))
	if !hasGitLabMarker {
		return signInSession{}, false
	}

	token, ok := parseCSRFToken(data.body)
	if !ok {
		return signInSession{}, false
	}
	return signInSession{
		csrfToken: token,
		cookies:   data.cookies,
	}, true
}

func parseCSRFToken(body []byte) (string, bool) {
	z := html.NewTokenizer(bytes.NewReader(body))
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return "", false
		case html.StartTagToken, html.SelfClosingTagToken:
			t := z.Token()
			if t.Data != "meta" {
				continue
			}
			var metaName, metaContent string
			for _, attr := range t.Attr {
				switch attr.Key {
				case "name":
					metaName = attr.Val
				case "content":
					metaContent = attr.Val
				}
			}
			if metaName == "csrf-token" && isValidCSRFToken(metaContent) {
				return metaContent, true
			}
		}
	}
}

func isValidCSRFToken(token string) bool {
	if len(token) == 0 || len(token) > maxCSRFTokenLength {
		return false
	}
	for i := 0; i < len(token); i++ {
		b := token[i]
		if b <= 0x20 || b >= 0x7f {
			return false
		}
	}
	return true
}

func discoverPublicProjects(ctx context.Context, client goohttp.Client, rootURL, appRootPrefix string) []gitlabProject {
	apiURL := rootURL + "/api/v4/projects?simple=true&per_page=" + strconv.Itoa(maxDiscoveredProjects)
	if projects := discoverAPIProjects(ctx, client, apiURL); len(projects) > 0 || ctx.Err() != nil {
		return projects
	}
	return discoverExploreProjects(ctx, client, rootURL+"/explore/projects", appRootPrefix)
}

func isValidProjectPath(projectPath string) bool {
	if len(projectPath) == 0 || len(projectPath) > maxProjectPathLength {
		return false
	}
	segments := strings.Split(projectPath, "/")
	if len(segments) < 2 {
		return false
	}
	for _, seg := range segments {
		if len(seg) == 0 || seg == "." || seg == ".." {
			return false
		}
		for i := 0; i < len(seg); i++ {
			b := seg[i]
			if !((b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '.' || b == '-') {
				return false
			}
		}
	}
	return true
}

func isValidBranchName(branch string) bool {
	if len(branch) == 0 || len(branch) > maxBranchNameLength {
		return false
	}
	allDots := true
	for i := 0; i < len(branch); i++ {
		b := branch[i]
		if b <= 0x20 || b >= 0x7f || b == '\\' {
			return false
		}
		if b != '.' {
			allDots = false
		}
	}
	return !allDots
}

func isAllowedPreviewURL(previewURL string, opts *goohttp.ClientOptions) bool {
	parsedURL, err := url.Parse(previewURL)
	if err != nil {
		return false
	}
	return opts.IsAuthorityAllowed(parsedURL) && !goohttp.IsURLPathForbidden(parsedURL, opts.ForbiddenPaths)
}

func discoverAPIProjects(ctx context.Context, client goohttp.Client, apiURL string) []gitlabProject {
	data, ok := fetchGET(ctx, client, apiURL)
	if !ok {
		return nil
	}

	var raw []gitlabProject
	if err := json.Unmarshal(data.body, &raw); err != nil {
		return nil
	}

	var projects []gitlabProject
	seen := make(map[string]bool)
	for _, item := range raw {
		if !isValidProjectPath(item.PathWithNamespace) || seen[item.PathWithNamespace] {
			continue
		}
		if item.DefaultBranch == "" {
			item.DefaultBranch = defaultBranchName
		}
		if !isValidBranchName(item.DefaultBranch) {
			continue
		}
		seen[item.PathWithNamespace] = true
		projects = append(projects, item)
		if len(projects) >= maxDiscoveredProjects {
			break
		}
	}
	return projects
}

func discoverExploreProjects(ctx context.Context, client goohttp.Client, exploreURL, appRootPrefix string) []gitlabProject {
	data, ok := fetchGET(ctx, client, exploreURL)
	if !ok {
		return nil
	}

	var projects []gitlabProject
	seen := make(map[string]bool)
	z := html.NewTokenizer(bytes.NewReader(data.body))
	for len(projects) < maxDiscoveredProjects {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		t := z.Token()
		if t.Data != "a" {
			continue
		}
		var classAttr, hrefAttr string
		for _, attr := range t.Attr {
			switch attr.Key {
			case "class":
				classAttr = attr.Val
			case "href":
				hrefAttr = attr.Val
			}
		}
		if !hasClassToken(classAttr, "project") || !strings.HasPrefix(hrefAttr, "/") {
			continue
		}
		trimmed := strings.TrimPrefix(hrefAttr, "/")
		if !strings.HasPrefix(trimmed, appRootPrefix) {
			continue
		}
		projectPath := strings.TrimPrefix(trimmed, appRootPrefix)
		if !isValidProjectPath(projectPath) || seen[projectPath] {
			continue
		}
		seen[projectPath] = true
		projects = append(projects, gitlabProject{
			PathWithNamespace: projectPath,
			DefaultBranch:     defaultBranchName,
		})
	}
	return projects
}

func hasClassToken(classAttr, target string) bool {
	for _, tok := range strings.Fields(classAttr) {
		if tok == target {
			return true
		}
	}
	return false
}

func probeOrgPreview(ctx context.Context, client goohttp.Client, previewURL string, session signInSession) probeOutcome {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, previewURL, strings.NewReader(orgProbeBody))
	if err != nil {
		return probeOutcomeNotFound // NOMUTANTS -- previewURL is constructed from a validated root.
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-CSRF-Token", session.csrfToken)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")
	for _, c := range session.cookies {
		req.AddCookie(c)
	}

	data, err := sendRequest(ctx, client, req)
	if err != nil {
		return probeOutcomeTransportError
	}
	switch data.statusCode {
	case http.StatusTooManyRequests, http.StatusRequestEntityTooLarge:
		return probeOutcomeStop
	case http.StatusOK:
		if isVulnerableOrgPreviewResponse(data.body) {
			return probeOutcomeVulnerable
		}
		return probeOutcomePatched
	default:
		return probeOutcomeNotFound
	}
}

// isVulnerableOrgPreviewResponse verifies the 3-way differential outcome of buildOrgProbePayload:
//   - Unpatched Onigmo + unescaped org-ruby compiles "^.+:|a{,9}{32768}:TSUNAMI_VERIFIED\s*" without
//     error; at match time, the leading "^.+:" alternation branch greedily strips up to the final ":"
//     without executing the overflowed range-repeat opcodes, rendering "<h1 ...>TSUNAMI_VERIFIED HeadingEnd...</h1>".
//   - Patched Onigmo rejects compilation with ONIGERR_TOO_MANY_RANGE_REPEAT (HTTP 500).
//   - Patched org-ruby (Regexp.escape) strips the entire literal keyword, rendering "<h1>HeadingEnd</h1>".
//   - Generic echo servers reflect the raw "a{,9}" quantifiers unchanged.
func isVulnerableOrgPreviewResponse(body []byte) bool {
	if bytes.Contains(body, []byte(rangeRepeatAtom)) {
		return false
	}
	wantText := verifiedCanary + " " + headingSuffix
	z := html.NewTokenizer(bytes.NewReader(body))
	inH1 := false
	var h1Text strings.Builder
	for {
		tt := z.Next()
		switch tt {
		case html.ErrorToken:
			return false
		case html.StartTagToken:
			name, _ := z.TagName()
			if string(name) == "h1" {
				inH1 = true
				h1Text.Reset()
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if string(name) == "h1" && inH1 {
				inH1 = false
				if strings.Contains(h1Text.String(), wantText) {
					return true
				}
			}
		case html.TextToken:
			if inH1 {
				h1Text.Write(z.Text())
			}
		}
	}
}

// buildOrgProbePayload constructs an Org-mode document whose #+TODO: keyword places 32,768 "a{,9}"
// quantifiers in the second branch of an alternation (".+:|a{,9}...:TSUNAMI_VERIFIED") so Onigmo
// compiles all 32,768 range repeats while match_at short-circuits on the leading "^.+:" branch.
func buildOrgProbePayload() string {
	keyword := ".+:|" + strings.Repeat(rangeRepeatAtom, rangeRepeatCount) + ":" + verifiedCanary
	content := fmt.Sprintf("#+TODO: %s\n* %s %s\n", keyword, keyword, headingSuffix)
	form := url.Values{"content": {content}}
	return form.Encode()
}

func buildDetectionReport(service *nspb.NetworkService, verifiedURL string) *dpb.DetectionReportList {
	vuln := baseVulnerability()
	vuln.SetAdditionalDetails([]*vpb.AdditionalDetail{
		vpb.AdditionalDetail_builder{
			TextData: vpb.TextData_builder{
				Text: fmt.Sprintf(
					"Verified CVE-2026-110264 on %s via Org-mode #+TODO: 32,768-quantifier range-repeat MemNumType overflow.",
					verifiedURL,
				),
			}.Build(),
		}.Build(),
	})

	return dpb.DetectionReportList_builder{
		DetectionReports: []*dpb.DetectionReport{
			dpb.DetectionReport_builder{
				TargetInfo: rpb.TargetInfo_builder{
					NetworkEndpoints: []*npb.NetworkEndpoint{
						service.GetNetworkEndpoint(),
					},
				}.Build(),
				NetworkService:     service,
				DetectionTimestamp: tpb.Now(),
				DetectionStatus:    dpb.DetectionStatus_VULNERABILITY_VERIFIED,
				Vulnerability:      vuln,
			}.Build(),
		},
	}.Build()
}
