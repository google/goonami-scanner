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

package cve2026110264

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/testing/protocmp"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

const (
	testSignInHTML     = `<html><head><meta name="csrf-token" content="test-csrf-token-123" /></head><body>GitLab</body></html>`
	testVulnerableHTML = `<div class="file-content md"><h1 id="user-content-tsunami_verified-headingend">TSUNAMI_VERIFIED HeadingEnd<a class="anchor" href="#tsunami_verified-headingend"></a></h1></div>`
)

func TestNew(t *testing.T) {
	cfg := config.Default()
	mod, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New() returned unexpected error: %v", err)
	}
	if mod.Name() != moduleName {
		t.Errorf("mod.Name() = %q, want %q", mod.Name(), moduleName)
	}
	if got := len(mod.Advisories()); got != 1 {
		t.Fatalf("len(mod.Advisories()) = %d, want 1", got)
	}
	if got := mod.Advisories()[0].GetMainId().GetValue(); got != "CVE-2026-110264" {
		t.Errorf("Advisories()[0].MainId.Value = %q, want %q", got, "CVE-2026-110264")
	}

	detectors, err := module.AllDetectors(t.Context(), cfg)
	if err != nil {
		t.Fatalf("module.AllDetectors() returned unexpected error: %v", err)
	}
	found := false
	for _, d := range detectors {
		if d.Name() == moduleName {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("module %q was not registered in module.DefaultRegistry", moduleName)
	}

	if nilMod, err := New(t.Context(), nil); nilMod != nil || !errors.Is(err, errConfigNil) {
		t.Errorf("New(nil) = (%v, %v), want (nil, errConfigNil)", nilMod, err)
	}

	badCfg := config.Default()
	if err := badCfg.ApplyOverrides(t.Context(), []string{"globalcfg.http.client=missing"}); err != nil {
		t.Fatalf("ApplyOverrides() failed: %v", err)
	}
	if badMod, err := New(t.Context(), badCfg); badMod != nil || err == nil {
		t.Errorf("New(bad http.client) = (%v, %v), want (nil, non-nil error)", badMod, err)
	}
}

func TestDetect(t *testing.T) {
	offTargetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, testSignInHTML)
	}))
	defer offTargetSrv.Close()

	tests := []struct {
		name        string
		handler     http.HandlerFunc
		appRoot     string
		overrideURL func(*nspb.NetworkService)
		nonWeb      bool
		badEndpoint bool
		wantFinding bool
		wantErr     bool
	}{
		{
			name: "when_api_project_is_vulnerable_returns_verified_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					http.SetCookie(w, &http.Cookie{Name: "_gitlab_session", Value: "sess123", Path: "/"})
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					if r.URL.Query().Get("simple") != "true" || r.URL.Query().Get("per_page") != "5" {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":""},{"path_with_namespace":"../traversal/proj"},{"path_with_namespace":"root/p1","default_branch":"main"},{"path_with_namespace":"root/p2","default_branch":"main"},{"path_with_namespace":"root/p3","default_branch":"main"},{"path_with_namespace":"root/p4","default_branch":"main"},{"path_with_namespace":"root/org-preview-target","default_branch":"release#1"},{"path_with_namespace":"root/p6","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/release#1/README.org":
					cookie, cookieErr := r.Cookie("_gitlab_session")
					if r.Method != http.MethodPost ||
						cookieErr != nil ||
						cookie.Value != "sess123" ||
						r.URL.Query().Get("file_path") != "README.org" ||
						r.Header.Get("Accept") != "text/html" ||
						r.Header.Get("X-CSRF-Token") != "test-csrf-token-123" ||
						r.Header.Get("X-Requested-With") != "XMLHttpRequest" ||
						!strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
						w.WriteHeader(http.StatusNotAcceptable)
						return
					}
					if err := r.ParseForm(); err != nil {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					content := r.FormValue("content")
					if strings.Count(content, rangeRepeatAtom) != rangeRepeatCount*2 ||
						!strings.HasPrefix(content, "#+TODO: .+:|") ||
						!strings.HasSuffix(content, ":TSUNAMI_VERIFIED HeadingEnd\n") {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: true,
		},
		{
			name: "when_api_project_has_empty_default_branch_falls_back_to_main_and_detects",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"group/no-branch-proj","default_branch":""}]`)
				case "/group/no-branch-proj/-/preview/main/README.org":
					if r.Header.Get("Cookie") != "" {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: true,
		},
		{
			name:    "when_application_root_subpath_is_valid_strips_prefix_and_detects",
			appRoot: "/gitlab/",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/gitlab/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/gitlab/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[]`)
				case "/gitlab/explore/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<html><a class="project" href="/other/sub/ignored"></a><a href="/gitlab/group/subproj" class="nav-link project"></a></html>`)
				case "/gitlab/group/subproj/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: true,
		},
		{
			name:    "when_application_root_is_untrusted_falls_back_to_bare_origin_and_detects",
			appRoot: "http://evil.example.com/gitlab",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/p","default_branch":"main"}]`)
				case "/root/p/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: true,
		},
		{
			name: "when_sign_in_has_reordered_escaped_csrf_and_gitlab_cookie_without_body_marker_detects",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					http.SetCookie(w, &http.Cookie{Name: "gitlab_canary", Value: "true", Path: "/"})
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<html><head><META content="tok&#43;en&#61;" name="csrf-token"></head><body>Sign in</body></html>`)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/p","default_branch":"main"}]`)
				case "/root/p/-/preview/main/README.org":
					cookie, cookieErr := r.Cookie("gitlab_canary")
					if cookieErr != nil || cookie.Value != "true" || r.Header.Get("X-CSRF-Token") != "tok+en=" {
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<H1  id="h">TSUNAMI_VERIFIED HeadingEnd</H1>`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: true,
		},
		{
			name: "when_api_returns_empty_falls_back_to_explore_projects_and_detects",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[]`)
				case "/explore/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<html><a class="project-topic" href="/explore/ignored-topic"></a><a data-class="project" href="/explore/ignored-data"></a><a class="project" href="/explore/./dot"></a><a class="project" href="/explore/../invalid"></a><a class="project" href="/explore/dup"></a><a class="project" href="/explore/dup"></a><a class="project" href="/explore/p2"></a><a class="project" href="/explore/p3"></a><a class="project" href="/explore/p4"></a><a href="/explore/subteam/p5" class="text-plain project"></a><a class="project" href="/explore/p6"></a></html>`)
				case "/explore/dup/-/preview/main/README.org":
					w.WriteHeader(http.StatusInternalServerError)
				case "/explore/subteam/p5/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: true,
		},
		{
			name: "when_only_sixth_api_project_is_vulnerable_enforces_cap",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/p1","default_branch":"main"},{"path_with_namespace":"root/p2","default_branch":"main"},{"path_with_namespace":"root/p3","default_branch":"main"},{"path_with_namespace":"root/p4","default_branch":"main"},{"path_with_namespace":"root/p5","default_branch":"main"},{"path_with_namespace":"root/p6","default_branch":"main"}]`)
				case "/root/p6/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_only_sixth_explore_project_is_vulnerable_enforces_cap",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[]`)
				case "/explore/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<html><a class="project" href="/explore/p1"></a><a class="project" href="/explore/p2"></a><a class="project" href="/explore/p3"></a><a class="project" href="/explore/p4"></a><a class="project" href="/explore/p5"></a><a class="project" href="/explore/p6"></a></html>`)
				case "/explore/p6/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_target_is_patched_onigmo_returning_500_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/main/README.org":
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_target_is_patched_org_ruby_escaping_keyword_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<div class="file-content md"><h1>HeadingEnd</h1></div>`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_target_echoes_unstripped_quantifiers_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<h1>.+:|a{,9}:TSUNAMI_VERIFIED HeadingEnd</h1>`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_preview_response_splits_canary_across_elements_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<h1>TSUNAMI_VERIFIED </h1><h1>HeadingEnd</h1><div>TSUNAMI_VERIFIED HeadingEnd</div>`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_project_path_or_branch_is_forbidden_dot_or_oversized_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				overPath := strings.Repeat("a", 256) + "/" + strings.Repeat("b", 256)
				overBranch := strings.Repeat("a", 257)
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprintf(
						w,
						`[{"path_with_namespace":"%s","default_branch":"main"},{"path_with_namespace":"root/p1","default_branch":"%s"},{"path_with_namespace":"root/p1","default_branch":"."},{"path_with_namespace":"root/p2","default_branch":".."},{"path_with_namespace":"root/p2b","default_branch":"bad\\branch"},{"path_with_namespace":"root/p2c","default_branch":"bad\u0007branch"},{"path_with_namespace":"root/delete","default_branch":"main"},{"path_with_namespace":"root/p3","default_branch":"kill"}]`,
						overPath,
						overBranch,
					)
				default:
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_sign_in_redirects_to_off_target_authority_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					http.Redirect(w, r, offTargetSrv.URL+"/users/sign_in", http.StatusFound)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_sign_in_returns_non_200_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				fmt.Fprint(w, testSignInHTML)
			},
			wantFinding: false,
		},
		{
			name: "when_sign_in_lacks_gitlab_marker_or_valid_csrf_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<html><head><meta name="csrf-token" content="rails-token" /></head><body>Rails Devise</body></html>`)
				default:
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testVulnerableHTML)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_sign_in_has_no_csrf_token_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `<html><body>GitLab No token here</body></html>`)
			},
			wantFinding: false,
		},
		{
			name: "when_sign_in_has_oversized_or_invalid_csrf_token_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				fmt.Fprintf(w, `<html><head><meta name="csrf-token" content="%s" /><meta name="csrf-token" content="bad token" /></head><body>GitLab</body></html>`, strings.Repeat("a", 257))
			},
			wantFinding: false,
		},
		{
			name: "when_api_and_explore_return_non_200_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/explore/projects":
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `<a class="project" href="/root/org-preview-target"></a>`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_api_returns_invalid_json_and_explore_empty_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, testSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `not-json`)
				case "/explore/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<html></html>`)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: false,
		},
		{
			name: "when_hostname_contains_url_delimiters_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
			},
			overrideURL: func(s *nspb.NetworkService) {
				s.GetNetworkEndpoint().SetHostname(
					npb.Hostname_builder{Name: "evil.example.com@127.0.0.1"}.Build(),
				)
			},
			wantFinding: false,
		},
		{
			name:        "when_service_is_not_web_service_returns_no_finding",
			nonWeb:      true,
			wantFinding: false,
		},
		{
			name:        "when_service_endpoint_is_missing_address_returns_error",
			badEndpoint: true,
			wantErr:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var service *netservice.NetworkService
			if tc.nonWeb {
				service = netservice.FromProto(nspb.NetworkService_builder{
					NetworkEndpoint: npb.NetworkEndpoint_builder{
						IpAddress: npb.IpAddress_builder{
							AddressFamily: npb.AddressFamily_IPV4,
							Address:       "127.0.0.1",
						}.Build(),
						Port: npb.Port_builder{PortNumber: 22}.Build(),
					}.Build(),
					ServiceName: "ssh",
				}.Build())
			} else if tc.badEndpoint {
				service = netservice.FromProto(nspb.NetworkService_builder{
					SupportedHttpMethods: []string{"GET"},
				}.Build())
			} else {
				srv := httptest.NewServer(tc.handler)
				defer srv.Close()
				pb := serviceFromServer(t, srv).Proto()
				if tc.appRoot != "" {
					pb.SetServiceContext(
						nspb.ServiceContext_builder{
							WebServiceContext: nspb.WebServiceContext_builder{
								ApplicationRoot: tc.appRoot,
							}.Build(),
						}.Build(),
					)
				}
				if tc.overrideURL != nil {
					tc.overrideURL(pb)
				}
				service = netservice.FromProto(pb)
			}

			mod, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}

			err = mod.Detect(t.Context(), service)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("Detect() returned nil error, want non-nil error")
				}
				return
			}
			if err != nil {
				t.Fatalf("Detect() returned unexpected error: %v", err)
			}

			findings := service.Vulnerabilities()
			if !tc.wantFinding {
				if len(findings) != 0 {
					t.Fatalf("Detect() recorded %d findings, want 0", len(findings))
				}
				return
			}

			if len(findings) != 1 {
				t.Fatalf("Detect() recorded %d findings, want 1", len(findings))
			}
			got := findings[0]
			if got.Type != finding.VulnTypeVerified {
				t.Errorf("finding.Type = %v, want %v", got.Type, finding.VulnTypeVerified)
			}
			details := got.Vulnerability.GetAdditionalDetails()
			if len(details) != 1 || !strings.Contains(details[0].GetTextData().GetText(), "/-/preview/") {
				t.Errorf("AdditionalDetails = %v, want 1 entry containing preview URL", details)
			}
			wantVuln := baseVulnerability()
			if diff := cmp.Diff(
				wantVuln,
				got.Vulnerability,
				protocmp.Transform(),
				protocmp.IgnoreFields(&vpb.Vulnerability{}, "additional_details"),
			); diff != "" {
				t.Errorf("Vulnerability diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDetect_DoesNotLeakCookiesAcrossTargets(t *testing.T) {
	mod, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	srvWithCookie := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/sign_in":
			http.SetCookie(w, &http.Cookie{Name: "_gitlab_session", Value: "secret-session", Path: "/"})
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, testSignInHTML)
		case "/api/v4/projects":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `[]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvWithCookie.Close()

	if err := mod.Detect(t.Context(), serviceFromServer(t, srvWithCookie)); err != nil {
		t.Fatalf("first Detect() failed: %v", err)
	}

	var leakedCookie atomic.Bool
	srvNoCookie := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			leakedCookie.Store(true)
		}
		switch r.URL.Path {
		case "/users/sign_in":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, testSignInHTML)
		case "/api/v4/projects":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `[{"path_with_namespace":"root/p","default_branch":"main"}]`)
		case "/root/p/-/preview/main/README.org":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, testVulnerableHTML)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvNoCookie.Close()

	noCookieSvc := serviceFromServer(t, srvNoCookie)
	err = mod.Detect(t.Context(), noCookieSvc)
	if err != nil || len(noCookieSvc.Vulnerabilities()) != 1 {
		t.Fatalf("second Detect() = (%d findings, %v), want (1, nil)", len(noCookieSvc.Vulnerabilities()), err)
	}
	if leakedCookie.Load() {
		t.Errorf("second target received leaked Cookie header from first Detect call")
	}
}

func TestDetect_DeduplicatesAndShortCircuitsPreviewLoop(t *testing.T) {
	t.Run("stops_immediately_on_429_413_and_patched_200_and_deduplicates_api", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			status int
			body   string
		}{
			{name: "429", status: http.StatusTooManyRequests, body: "rate limited"},
			{name: "413", status: http.StatusRequestEntityTooLarge, body: "too large"},
			{name: "patched_200", status: http.StatusOK, body: `<h1>HeadingEnd</h1>`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var previewCalls atomic.Int32
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/users/sign_in":
						w.WriteHeader(http.StatusOK)
						fmt.Fprint(w, testSignInHTML)
					case "/api/v4/projects":
						w.WriteHeader(http.StatusOK)
						fmt.Fprint(w, `[{"path_with_namespace":"root/p1","default_branch":"main"},{"path_with_namespace":"root/p1","default_branch":"main"},{"path_with_namespace":"root/p2","default_branch":"main"},{"path_with_namespace":"root/p3","default_branch":"main"}]`)
					case "/root/p1/-/preview/main/README.org":
						previewCalls.Add(1)
						w.WriteHeader(tc.status)
						fmt.Fprint(w, tc.body)
					default:
						previewCalls.Add(1)
						w.WriteHeader(http.StatusOK)
						fmt.Fprint(w, testVulnerableHTML)
					}
				}))
				defer srv.Close()

				mod, err := New(t.Context(), config.Default())
				if err != nil {
					t.Fatalf("New() failed: %v", err)
				}
				svc := serviceFromServer(t, srv)
				err = mod.Detect(t.Context(), svc)
				if err != nil || len(svc.Vulnerabilities()) != 0 {
					t.Fatalf("Detect() = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
				}
				if got := previewCalls.Load(); got != 1 {
					t.Errorf("preview POST count = %d, want 1", got)
				}
			})
		}
	})

	t.Run("does_not_follow_or_replay_307_redirect_on_preview_post", func(t *testing.T) {
		var redirectedCalls atomic.Int32
		var previewCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/users/sign_in":
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, testSignInHTML)
			case "/api/v4/projects":
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `[{"path_with_namespace":"root/p1","default_branch":"main"}]`)
			case "/root/p1/-/preview/main/README.org":
				previewCalls.Add(1)
				http.Redirect(w, r, "/root/p1/redirected", http.StatusTemporaryRedirect)
			case "/root/p1/redirected":
				redirectedCalls.Add(1)
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, testVulnerableHTML)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		mod, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New() failed: %v", err)
		}
		svc := serviceFromServer(t, srv)
		err = mod.Detect(t.Context(), svc)
		if err != nil || len(svc.Vulnerabilities()) != 0 {
			t.Fatalf("Detect() = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
		}
		if previewCalls.Load() != 1 || redirectedCalls.Load() != 0 {
			t.Errorf("previewCalls=%d redirectedCalls=%d, want 1 and 0", previewCalls.Load(), redirectedCalls.Load())
		}
	})

	t.Run("stops_after_consecutive_transport_errors_and_resets_on_http_404", func(t *testing.T) {
		var p3Called atomic.Bool
		srv := newHijackTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/root/p1/-/preview/main/README.org", "/root/p2/-/preview/main/README.org":
				closeConn(w)
			case "/root/p3/-/preview/main/README.org":
				p3Called.Store(true)
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, testVulnerableHTML)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		defer srv.Close()

		mod, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New() failed: %v", err)
		}
		svc := serviceFromServer(t, srv)
		err = mod.Detect(t.Context(), svc)
		if err != nil || len(svc.Vulnerabilities()) != 0 {
			t.Fatalf("Detect() = (%d findings, %v), want (0, nil)", len(svc.Vulnerabilities()), err)
		}
		if p3Called.Load() {
			t.Errorf("p3 was probed after %d consecutive transport errors", maxConsecutiveTransportErrs)
		}

		srvReset := newHijackTestServer(t, func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/root/p1/-/preview/main/README.org":
				closeConn(w)
			case "/root/p2/-/preview/main/README.org":
				w.WriteHeader(http.StatusNotFound)
			case "/root/p3/-/preview/main/README.org":
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, testVulnerableHTML)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		})
		defer srvReset.Close()

		resetSvc := serviceFromServer(t, srvReset)
		err = mod.Detect(t.Context(), resetSvc)
		if err != nil || len(resetSvc.Vulnerabilities()) != 1 {
			t.Fatalf("Detect() after single transient error + 404 = (%d findings, %v), want (1, nil)", len(resetSvc.Vulnerabilities()), err)
		}
	})
}

func TestValidationHelpers(t *testing.T) {
	opts := goohttp.DefaultClientOptions()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	service := serviceFromServer(t, srv)
	if err := opts.LoadAuthorities(service); err != nil {
		t.Fatalf("LoadAuthorities() failed: %v", err)
	}

	for _, tc := range []struct {
		name    string
		webRoot string
	}{
		{name: "bad_url_parse", webRoot: "http://bad\x7fhost"},
		{name: "non_http_scheme", webRoot: "ftp://127.0.0.1"},
		{name: "empty_host", webRoot: "http:///path"},
		{name: "user_delimiter", webRoot: "http://u@127.0.0.1"},
		{name: "path_delimiter", webRoot: srv.URL + "/evil"},
		{name: "query_delimiter", webRoot: srv.URL + "?q=1"},
		{name: "trailing_force_query", webRoot: srv.URL + "?"},
		{name: "fragment_delimiter", webRoot: srv.URL + "#f"},
		{name: "off_target_authority", webRoot: "http://evil.example.com"},
	} {
		if _, ok := validateTargetRoot(tc.webRoot, "", opts); ok {
			t.Errorf("validateTargetRoot(%q) = true, want false (%s)", tc.webRoot, tc.name)
		}
	}

	for _, appRoot := range []string{
		"://bad",
		"https://127.0.0.1/gitlab",
		"http://user@127.0.0.1/gitlab",
		"//evil.com/gitlab",
		"/",
		"/delete",
		"/%2564elete",
	} {
		got, ok := validateTargetRoot(srv.URL, appRoot, opts)
		if !ok || got.baseURL != srv.URL || got.appRootPrefix != "" {
			t.Errorf("validateTargetRoot(%q, %q) = (%+v, %v), want ({baseURL:%q}, true)", srv.URL, appRoot, got, ok, srv.URL)
		}
	}

	// Same-origin full URL ApplicationRoot must preserve subpath.
	gotRoot, ok := validateTargetRoot(srv.URL, srv.URL+"/gitlab", opts)
	if !ok || gotRoot.baseURL != srv.URL+"/gitlab" || gotRoot.appRootPrefix != "gitlab/" {
		t.Errorf("validateTargetRoot(%q, %q) = (%+v, %v), want subpath /gitlab", srv.URL, srv.URL+"/gitlab", gotRoot, ok)
	}

	for _, tc := range []struct {
		in   string
		want bool
	}{
		{in: "", want: false},
		{in: "single", want: false},
		{in: "a//b", want: false},
		{in: "a/b/", want: false},
		{in: "a/b!", want: false},
		{in: "a/./b", want: false},
		{in: "a/../b", want: false},
		{in: strings.Repeat("a", 255) + "/" + strings.Repeat("b", 256), want: true},
		{in: strings.Repeat("a", 256) + "/" + strings.Repeat("b", 256), want: false},
		{in: "Group_1/My.Proj-2", want: true},
	} {
		if got := isValidProjectPath(tc.in); got != tc.want {
			t.Errorf("isValidProjectPath(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	for _, tc := range []struct {
		in   string
		want bool
	}{
		{in: "", want: false},
		{in: ".", want: false},
		{in: "..", want: false},
		{in: "...", want: false},
		{in: "bad\\b", want: false},
		{in: "bad\nb", want: false},
		{in: "bad b", want: false},
		{in: "bad\x7fb", want: false},
		{in: strings.Repeat("a", maxBranchNameLength), want: true},
		{in: strings.Repeat("a", maxBranchNameLength+1), want: false},
		{in: "release.1-rc#2", want: true},
	} {
		if got := isValidBranchName(tc.in); got != tc.want {
			t.Errorf("isValidBranchName(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}

	for _, tc := range []struct {
		in   string
		want bool
	}{
		{in: "", want: false},
		{in: "a b", want: false},
		{in: "a\x7fb", want: false},
		{in: strings.Repeat("a", maxCSRFTokenLength), want: true},
		{in: strings.Repeat("a", maxCSRFTokenLength+1), want: false},
		{in: "abc+123/=", want: true},
	} {
		if got := isValidCSRFToken(tc.in); got != tc.want {
			t.Errorf("isValidCSRFToken(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestHelperErrorBranches(t *testing.T) {
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	service := serviceFromServer(t, closedSrv)
	closedURL := closedSrv.URL
	closedSrv.Close()

	opts := goohttp.DefaultClientOptions()
	opts.DisableFollowRedirects = true
	_ = opts.LoadAuthorities(service)
	client, err := goohttp.NewClient(config.Default(), opts)
	if err != nil {
		t.Fatalf("NewClient() failed: %v", err)
	}

	t.Run("when_connection_fails_helpers_return_false_or_nil", func(t *testing.T) {
		if _, ok := fetchGET(t.Context(), client, closedURL+"/users/sign_in"); ok {
			t.Errorf("fetchGET() on closed server = true, want false")
		}
		if _, ok := fetchGET(t.Context(), client, "://bad"); ok {
			t.Errorf("fetchGET() on invalid URL = true, want false")
		}
		if got := discoverAPIProjects(t.Context(), client, closedURL+"/api/v4/projects"); got != nil {
			t.Errorf("discoverAPIProjects() on closed server = %v, want nil", got)
		}
		if got := discoverExploreProjects(t.Context(), client, closedURL+"/explore/projects", ""); got != nil {
			t.Errorf("discoverExploreProjects() on closed server = %v, want nil", got)
		}
		if got := probeOrgPreview(t.Context(), client, closedURL+"/root/p/-/preview/main/README.org", signInSession{csrfToken: "tok"}); got != probeOutcomeTransportError {
			t.Errorf("probeOrgPreview() on closed server = %v, want probeOutcomeTransportError", got)
		}
		if got := probeOrgPreview(t.Context(), client, "://bad", signInSession{csrfToken: "tok"}); got != probeOutcomeNotFound {
			t.Errorf("probeOrgPreview() on invalid URL = %v, want probeOutcomeNotFound", got)
		}
		if isAllowedPreviewURL("://bad", opts) {
			t.Errorf("isAllowedPreviewURL() on invalid URL = true, want false")
		}
		if isAllowedPreviewURL("http://off-target.example.com/root/p/-/preview/main/README.org", opts) {
			t.Errorf("isAllowedPreviewURL() on off-target authority = true, want false")
		}
		mod, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New() failed: %v", err)
		}
		if err := mod.Detect(t.Context(), service); err != nil || len(service.Vulnerabilities()) != 0 {
			t.Errorf("Detect() on closed server = (%d findings, %v), want (0, nil)", len(service.Vulnerabilities()), err)
		}
	})

	t.Run("when_response_exceeds_max_bytes_helpers_return_false_or_nil", func(t *testing.T) {
		prefix := `<meta name="csrf-token" content="test-csrf-token-123" />` +
			`<div class="file-content md"><h1>TSUNAMI_VERIFIED HeadingEnd</h1></div>`
		oversizedBody := prefix + strings.Repeat("A", maxResponseBytes)
		bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, oversizedBody)
		}))
		defer bigSrv.Close()

		if _, ok := fetchGET(t.Context(), client, bigSrv.URL+"/users/sign_in"); ok {
			t.Errorf("fetchGET() on oversized body = true, want false")
		}
		if _, ok := fetchSignInSession(t.Context(), client, bigSrv.URL+"/users/sign_in"); ok {
			t.Errorf("fetchSignInSession() on oversized body = true, want false")
		}
		if got := probeOrgPreview(t.Context(), client, bigSrv.URL+"/root/p/-/preview/main/README.org", signInSession{csrfToken: "tok"}); got != probeOutcomeTransportError {
			t.Errorf("probeOrgPreview() on oversized body = %v, want probeOutcomeTransportError", got)
		}
	})

	t.Run("when_request_times_out_detect_returns_nil_without_error", func(t *testing.T) {
		stalledSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-r.Context().Done()
		}))
		defer stalledSrv.Close()

		cfg := config.Default()
		if err := cfg.ApplyOverrides(t.Context(), []string{"globalcfg.performance.timeout_per_request_seconds=1"}); err != nil {
			t.Fatalf("ApplyOverrides() failed: %v", err)
		}
		mod, err := New(t.Context(), cfg)
		if err != nil {
			t.Fatalf("New() failed: %v", err)
		}
		stalledSvc := serviceFromServer(t, stalledSrv)
		err = mod.Detect(t.Context(), stalledSvc)
		if err != nil || len(stalledSvc.Vulnerabilities()) != 0 {
			t.Errorf("Detect() on timed-out server = (%d findings, %v), want (0, nil)", len(stalledSvc.Vulnerabilities()), err)
		}
	})

	t.Run("when_context_is_canceled_mid_flight_detect_returns_canceled_without_trailing_requests", func(t *testing.T) {
		mod, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New() failed: %v", err)
		}

		ctxSignIn, cancelSignIn := context.WithCancel(t.Context())
		cancelSignIn()
		if err := mod.Detect(ctxSignIn, service); !errors.Is(err, context.Canceled) || len(service.Vulnerabilities()) != 0 {
			t.Errorf("Detect() with canceled context on sign-in = (%d findings, %v), want (0, context.Canceled)", len(service.Vulnerabilities()), err)
		}

		ctxAPI, cancelAPI := context.WithCancel(t.Context())
		defer cancelAPI()
		var exploreCalled atomic.Bool
		apiCancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/users/sign_in":
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, testSignInHTML)
			case "/api/v4/projects":
				cancelAPI()
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `[]`)
			case "/explore/projects":
				exploreCalled.Store(true)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer apiCancelSrv.Close()

		apiCancelSvc := serviceFromServer(t, apiCancelSrv)
		if err := mod.Detect(ctxAPI, apiCancelSvc); !errors.Is(err, context.Canceled) || len(apiCancelSvc.Vulnerabilities()) != 0 {
			t.Errorf("Detect() canceled during API discovery = (%d findings, %v), want (0, context.Canceled)", len(apiCancelSvc.Vulnerabilities()), err)
		}
		if exploreCalled.Load() {
			t.Errorf("/explore/projects was requested after context cancellation")
		}

		ctxPreview, cancelPreview := context.WithCancel(t.Context())
		defer cancelPreview()
		var secondPreviewCalled atomic.Bool
		previewCancelSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/users/sign_in":
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, testSignInHTML)
			case "/api/v4/projects":
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `[{"path_with_namespace":"root/p1","default_branch":"main"},{"path_with_namespace":"root/p2","default_branch":"main"}]`)
			case "/root/p1/-/preview/main/README.org":
				cancelPreview()
				w.WriteHeader(http.StatusInternalServerError)
			case "/root/p2/-/preview/main/README.org":
				secondPreviewCalled.Store(true)
				w.WriteHeader(http.StatusOK)
			}
		}))
		defer previewCancelSrv.Close()

		previewCancelSvc := serviceFromServer(t, previewCancelSrv)
		if err := mod.Detect(ctxPreview, previewCancelSvc); !errors.Is(err, context.Canceled) || len(previewCancelSvc.Vulnerabilities()) != 0 {
			t.Errorf("Detect() canceled during first preview = (%d findings, %v), want (0, context.Canceled)", len(previewCancelSvc.Vulnerabilities()), err)
		}
		if secondPreviewCalled.Load() {
			t.Errorf("second project preview was requested after context cancellation")
		}
	})
}

func TestDetect_ReusesKeepAliveConnectionOnNon200Body(t *testing.T) {
	var newConnCount atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/sign_in":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, testSignInHTML)
		case "/api/v4/projects":
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, strings.Repeat("x", 512))
		case "/explore/projects":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `<html><a class="project" href="/root/p1"></a><a class="project" href="/root/p2"></a></html>`)
		case "/root/p1/-/preview/main/README.org":
			// Drain the POST body so net/http's server keeps the connection open after 403,
			// isolating client-side response body draining as the condition under test.
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, strings.Repeat("y", 512))
		case "/root/p2/-/preview/main/README.org":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, testVulnerableHTML)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConnCount.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()

	mod, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	svc := serviceFromServer(t, srv)
	err = mod.Detect(t.Context(), svc)
	if err != nil || len(svc.Vulnerabilities()) != 1 {
		t.Fatalf("Detect() = (%d findings, %v), want (1, nil)", len(svc.Vulnerabilities()), err)
	}
	if got := newConnCount.Load(); got != 1 {
		t.Errorf("new TCP connection count = %d, want 1 (non-200 body drain should preserve keep-alive)", got)
	}
}

type countingClient struct {
	delegate goohttp.Client
	calls    int
}

func (c *countingClient) Do(req *http.Request) (*http.Response, error) {
	c.calls++
	return c.delegate.Do(req)
}

func TestDiscoverPublicProjects_SkipsExploreDoCallWhenCanceled(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cancel()
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `[]`)
	}))
	defer srv.Close()

	client, err := goohttp.NewClient(config.Default(), goohttp.DefaultClientOptions())
	if err != nil {
		t.Fatalf("NewClient() failed: %v", err)
	}
	counting := &countingClient{delegate: client}
	if got := discoverPublicProjects(ctx, counting, srv.URL, ""); got != nil {
		t.Errorf("discoverPublicProjects() = %v, want nil", got)
	}
	if counting.calls != 1 {
		t.Errorf("client.Do calls = %d, want 1", counting.calls)
	}
}

func newHijackTestServer(t *testing.T, previewHandler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/users/sign_in":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, testSignInHTML)
		case "/api/v4/projects":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, `[{"path_with_namespace":"root/p1","default_branch":"main"},{"path_with_namespace":"root/p2","default_branch":"main"},{"path_with_namespace":"root/p3","default_branch":"main"}]`)
		default:
			previewHandler(w, r)
		}
	}))
}

func closeConn(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			conn.Close()
			return
		}
	}
	w.WriteHeader(http.StatusInternalServerError)
}

func serviceFromServer(t *testing.T, srv *httptest.Server) *netservice.NetworkService {
	t.Helper()
	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("SplitHostPort(%q) failed: %v", srv.URL, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q) failed: %v", portStr, err)
	}
	return netservice.FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type: npb.NetworkEndpoint_IP_PORT,
			IpAddress: npb.IpAddress_builder{
				AddressFamily: npb.AddressFamily_IPV4,
				Address:       host,
			}.Build(),
			Port: npb.Port_builder{
				PortNumber: uint32(port),
			}.Build(),
		}.Build(),
		ServiceName:          "unknown",
		SupportedHttpMethods: []string{"GET", "POST"},
	}.Build())
}
