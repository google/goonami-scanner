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
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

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

	defaultBranchName     = "main"
	maxDiscoveredProjects = 5
	maxResponseBytes      = 512 * 1024
)

var (
	csrfMetaRegexp    = regexp.MustCompile(`name="csrf-token"\s+content="([^"]+)"`)
	projectPathRegexp = regexp.MustCompile(`^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+$`)
	exploreRegexp     = regexp.MustCompile(`<a[^>]*class="[^"]*\bproject\b[^"]*"[^>]*href="/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+)"`)
	orgProbeBody      = buildOrgProbePayload()
)

type gitlabProject struct {
	PathWithNamespace string `json:"path_with_namespace"`
	DefaultBranch     string `json:"default_branch"`
}

// Module implements the dt/cve2026110264 vulnerability detector.
type Module struct {
	*module.BaseModule
	coreConfig *config.Config
}

func init() {
	module.RegisterDetector(moduleName, New)
}

// New returns a new instance of the CVE-2026-110264 detector module.
func New(ctx context.Context, cfg *config.Config) (module.VulnDetector, error) {
	return &Module{
		BaseModule: module.NewBaseModule(moduleName),
		coreConfig: cfg,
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
		return nil, nil
	}

	opts := goohttp.DefaultClientOptions()
	opts.StoreCookies = true
	_ = opts.LoadAuthorities(service)
	client, err := goohttp.NewClient(m.coreConfig, opts)
	if err != nil {
		return nil, err // NOMUTANTS -- DefaultClientOptions with valid service cannot fail.
	}

	csrfToken, ok := fetchCSRFToken(ctx, client, webRoot+"/users/sign_in")
	if !ok {
		return nil, nil
	}

	projects := discoverPublicProjects(ctx, client, webRoot)
	for _, proj := range projects {
		previewURL := fmt.Sprintf(
			"%s/%s/-/preview/%s/README.org?file_path=README.org",
			webRoot,
			proj.PathWithNamespace,
			url.PathEscape(proj.DefaultBranch),
		)
		if probeOrgPreview(ctx, client, previewURL, csrfToken) {
			return buildDetectionReport(service, previewURL), nil
		}
	}

	return nil, nil
}

func fetchOKBody(ctx context.Context, client goohttp.Client, targetURL string) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, false // NOMUTANTS -- targetURL is constructed from a validated webRoot.
	}

	resp, err := client.Do(req)
	if err != nil {
		log.DebugContextf(ctx, log.DebugLevelService, "failed to GET %s: %v", targetURL, err) // NOMUTANTS -- diagnostic logging
		return nil, false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, false
	}

	bodyBytes, err := goohttp.ReadBody(resp, maxResponseBytes)
	if err != nil {
		return nil, false
	}
	return bodyBytes, true
}

func fetchCSRFToken(ctx context.Context, client goohttp.Client, signInURL string) (string, bool) {
	bodyBytes, ok := fetchOKBody(ctx, client, signInURL)
	if !ok {
		return "", false
	}

	match := csrfMetaRegexp.FindStringSubmatch(string(bodyBytes))
	if len(match) < 2 {
		return "", false
	}
	return match[1], true
}

func discoverPublicProjects(ctx context.Context, client goohttp.Client, webRoot string) []gitlabProject {
	if projects := discoverAPIProjects(ctx, client, webRoot+"/api/v4/projects?simple=true&per_page=5"); len(projects) > 0 {
		return projects
	}
	return discoverExploreProjects(ctx, client, webRoot+"/explore/projects")
}

func isValidProjectPath(path string) bool {
	return projectPathRegexp.MatchString(path) && !strings.Contains(path, "..")
}

func discoverAPIProjects(ctx context.Context, client goohttp.Client, apiURL string) []gitlabProject {
	bodyBytes, ok := fetchOKBody(ctx, client, apiURL)
	if !ok {
		return nil
	}

	var raw []gitlabProject
	if err := json.Unmarshal(bodyBytes, &raw); err != nil {
		return nil
	}

	var projects []gitlabProject
	for _, item := range raw {
		if !isValidProjectPath(item.PathWithNamespace) {
			continue
		}
		if item.DefaultBranch == "" {
			item.DefaultBranch = defaultBranchName
		}
		projects = append(projects, item)
		if len(projects) >= maxDiscoveredProjects {
			break
		}
	}
	return projects
}

func discoverExploreProjects(ctx context.Context, client goohttp.Client, exploreURL string) []gitlabProject {
	bodyBytes, ok := fetchOKBody(ctx, client, exploreURL)
	if !ok {
		return nil
	}

	matches := exploreRegexp.FindAllStringSubmatch(string(bodyBytes), -1)
	var projects []gitlabProject
	seen := make(map[string]bool)
	for _, m := range matches {
		path := m[1]
		if !isValidProjectPath(path) || seen[path] {
			continue
		}
		seen[path] = true
		projects = append(projects, gitlabProject{
			PathWithNamespace: path,
			DefaultBranch:     defaultBranchName,
		})
		if len(projects) >= maxDiscoveredProjects {
			break
		}
	}
	return projects
}

func probeOrgPreview(ctx context.Context, client goohttp.Client, previewURL string, csrfToken string) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, previewURL, strings.NewReader(orgProbeBody))
	if err != nil {
		return false // NOMUTANTS -- previewURL is constructed from a validated webRoot.
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.Header.Set("X-Requested-With", "XMLHttpRequest")

	resp, err := client.Do(req)
	if err != nil {
		log.DebugContextf(ctx, log.DebugLevelService, "failed to POST %s: %v", previewURL, err) // NOMUTANTS -- diagnostic logging
		return false
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false
	}

	bodyBytes, err := goohttp.ReadBody(resp, maxResponseBytes)
	if err != nil {
		return false
	}

	return isVulnerableOrgPreviewResponse(string(bodyBytes))
}

// isVulnerableOrgPreviewResponse verifies the 3-way differential outcome of buildOrgProbePayload:
//   - Unpatched Onigmo + unescaped org-ruby compiles "^.+:|a{,9}{32768}:TSUNAMI_VERIFIED\s*" without
//     error; at match time, the leading "^.+:" alternation branch greedily strips up to the final ":"
//     without executing the overflowed range-repeat opcodes, rendering "<h1 ...>TSUNAMI_VERIFIED HeadingEnd...</h1>".
//   - Patched Onigmo rejects compilation with ONIGERR_TOO_MANY_RANGE_REPEAT (HTTP 500).
//   - Patched org-ruby (Regexp.escape) strips the entire literal keyword, rendering "<h1>HeadingEnd</h1>".
//   - Generic echo servers reflect the raw "a{,9}" quantifiers unchanged.
func isVulnerableOrgPreviewResponse(body string) bool {
	return strings.Contains(body, "<h1") &&
		strings.Contains(body, ">"+verifiedCanary+" "+headingSuffix) &&
		!strings.Contains(body, rangeRepeatAtom)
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
