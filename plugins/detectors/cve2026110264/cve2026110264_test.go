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
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	"google.golang.org/protobuf/testing/protocmp"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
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
}

func TestDetect(t *testing.T) {
	const (
		validSignInHTML = `<html><head><meta name="csrf-token" content="test-csrf-token-123" /></head><body>GitLab</body></html>`
		vulnerableHTML  = `<div class="file-content md"><h1 id="user-content-tsunami_verified-headingend">TSUNAMI_VERIFIED HeadingEnd<a class="anchor" href="#tsunami_verified-headingend"></a></h1></div>`
	)

	tests := []struct {
		name        string
		handler     http.HandlerFunc
		nonWeb      bool
		badEndpoint bool
		wantFinding bool
	}{
		{
			name: "when_api_project_is_vulnerable_returns_verified_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					http.SetCookie(w, &http.Cookie{Name: "_gitlab_session", Value: "sess123", Path: "/"})
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, validSignInHTML)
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
					fmt.Fprint(w, vulnerableHTML)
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
					fmt.Fprint(w, validSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"group/no-branch-proj","default_branch":""}]`)
				case "/group/no-branch-proj/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, vulnerableHTML)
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
					fmt.Fprint(w, validSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[]`)
				case "/explore/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<html><a class="project" href="/explore/../invalid"></a><a class="project" href="/explore/dup"></a><a class="project" href="/explore/dup"></a><a class="project" href="/explore/p2"></a><a class="project" href="/explore/p3"></a><a class="project" href="/explore/p4"></a><a class="text-plain project" href="/explore/subteam/p5"></a><a class="project" href="/explore/p6"></a></html>`)
				case "/explore/dup/-/preview/main/README.org":
					w.WriteHeader(http.StatusInternalServerError)
				case "/explore/subteam/p5/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, vulnerableHTML)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
			wantFinding: true,
		},
		{
			name: "when_target_is_patched_onigmo_returning_500_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, validSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/main/README.org":
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(w, vulnerableHTML)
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
					fmt.Fprint(w, validSignInHTML)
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
					fmt.Fprint(w, validSignInHTML)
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
			name: "when_preview_response_lacks_h1_tag_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, validSignInHTML)
				case "/api/v4/projects":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `[{"path_with_namespace":"root/org-preview-target","default_branch":"main"}]`)
				case "/root/org-preview-target/-/preview/main/README.org":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, `<div>TSUNAMI_VERIFIED HeadingEnd</div>`)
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
				fmt.Fprint(w, validSignInHTML)
			},
			wantFinding: false,
		},
		{
			name: "when_sign_in_has_no_csrf_token_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `<html><body>No token here</body></html>`)
			},
			wantFinding: false,
		},
		{
			name: "when_api_and_explore_return_non_200_returns_no_finding",
			handler: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/users/sign_in":
					w.WriteHeader(http.StatusOK)
					fmt.Fprint(w, validSignInHTML)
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
					fmt.Fprint(w, validSignInHTML)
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
			name:        "when_service_is_not_web_service_returns_no_finding",
			nonWeb:      true,
			wantFinding: false,
		},
		{
			name:        "when_service_endpoint_is_missing_address_returns_no_finding",
			badEndpoint: true,
			wantFinding: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var service *nspb.NetworkService
			if tc.nonWeb {
				service = nspb.NetworkService_builder{
					NetworkEndpoint: npb.NetworkEndpoint_builder{
						IpAddress: npb.IpAddress_builder{
							AddressFamily: npb.AddressFamily_IPV4,
							Address:       "127.0.0.1",
						}.Build(),
						Port: npb.Port_builder{PortNumber: 22}.Build(),
					}.Build(),
					ServiceName: "ssh",
				}.Build()
			} else if tc.badEndpoint {
				service = nspb.NetworkService_builder{
					SupportedHttpMethods: []string{"GET"},
				}.Build()
			} else {
				srv := httptest.NewServer(tc.handler)
				defer srv.Close()
				service = serviceFromServer(t, srv)
			}

			mod, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() failed: %v", err)
			}

			reports, err := mod.Detect(t.Context(), service)
			if err != nil {
				t.Fatalf("Detect() returned unexpected error: %v", err)
			}

			if !tc.wantFinding {
				if len(reports.GetDetectionReports()) != 0 {
					t.Fatalf("Detect() returned %d reports, want 0", len(reports.GetDetectionReports()))
				}
				return
			}

			if len(reports.GetDetectionReports()) != 1 {
				t.Fatalf("Detect() returned %d reports, want 1", len(reports.GetDetectionReports()))
			}
			got := reports.GetDetectionReports()[0]
			if got.GetDetectionStatus() != dpb.DetectionStatus_VULNERABILITY_VERIFIED {
				t.Errorf("DetectionStatus = %v, want VULNERABILITY_VERIFIED", got.GetDetectionStatus())
			}
			details := got.GetVulnerability().GetAdditionalDetails()
			if len(details) != 1 || !strings.Contains(details[0].GetTextData().GetText(), "/-/preview/") {
				t.Errorf("AdditionalDetails = %v, want 1 entry containing preview URL", details)
			}
			wantVuln := baseVulnerability()
			if diff := cmp.Diff(
				wantVuln,
				got.GetVulnerability(),
				protocmp.Transform(),
				protocmp.IgnoreFields(&vpb.Vulnerability{}, "additional_details"),
			); diff != "" {
				t.Errorf("Vulnerability diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestHelperErrorBranches(t *testing.T) {
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	service := serviceFromServer(t, closedSrv)
	closedURL := closedSrv.URL
	closedSrv.Close()

	opts := goohttp.DefaultClientOptions()
	client, err := goohttp.NewClient(config.Default(), opts)
	if err != nil {
		t.Fatalf("NewClient() failed: %v", err)
	}

	t.Run("when_connection_fails_helpers_return_false_or_nil", func(t *testing.T) {
		if _, ok := fetchOKBody(t.Context(), client, closedURL+"/users/sign_in"); ok {
			t.Errorf("fetchOKBody() on closed server = true, want false")
		}
		if _, ok := fetchOKBody(t.Context(), client, "://bad"); ok {
			t.Errorf("fetchOKBody() on invalid URL = true, want false")
		}
		if got := discoverAPIProjects(t.Context(), client, closedURL+"/api/v4/projects"); got != nil {
			t.Errorf("discoverAPIProjects() on closed server = %v, want nil", got)
		}
		if got := discoverExploreProjects(t.Context(), client, closedURL+"/explore/projects"); got != nil {
			t.Errorf("discoverExploreProjects() on closed server = %v, want nil", got)
		}
		if probeOrgPreview(t.Context(), client, closedURL+"/root/p/-/preview/main/README.org", "tok") {
			t.Errorf("probeOrgPreview() on closed server = true, want false")
		}
		if probeOrgPreview(t.Context(), client, "://bad", "tok") {
			t.Errorf("probeOrgPreview() on invalid URL = true, want false")
		}
		nilCfgMod, _ := New(t.Context(), nil)
		if _, err := nilCfgMod.Detect(t.Context(), service); err == nil {
			t.Errorf("Detect() with nil config = nil error, want error")
		}
		mod, _ := New(t.Context(), config.Default())
		if reports, err := mod.Detect(t.Context(), service); err != nil || reports != nil {
			t.Errorf("Detect() on closed server = (%v, %v), want (nil, nil)", reports, err)
		}
	})

	t.Run("when_response_exceeds_max_bytes_helpers_return_false_or_nil", func(t *testing.T) {
		oversizedBody := strings.Repeat("A", maxResponseBytes+1024)
		bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, oversizedBody)
		}))
		defer bigSrv.Close()

		if _, ok := fetchOKBody(t.Context(), client, bigSrv.URL+"/users/sign_in"); ok {
			t.Errorf("fetchOKBody() on oversized body = true, want false")
		}
		if probeOrgPreview(t.Context(), client, bigSrv.URL+"/root/p/-/preview/main/README.org", "tok") {
			t.Errorf("probeOrgPreview() on oversized body = true, want false")
		}
	})
}

func serviceFromServer(t *testing.T, srv *httptest.Server) *nspb.NetworkService {
	t.Helper()
	host, portStr, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("SplitHostPort(%q) failed: %v", srv.URL, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q) failed: %v", portStr, err)
	}
	return nspb.NetworkService_builder{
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
	}.Build()
}
