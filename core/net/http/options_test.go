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

package http

import (
	"net/url"
	"regexp"
	"testing"
)

func TestOptions_IsAuthorityAllowed(t *testing.T) {
	tests := []struct {
		name               string
		targetURL          string
		allowedAuthorities []string
		want               bool
	}{
		{
			name:               "when_allowed_authorities_empty_returns_true",
			targetURL:          "http://example.com/test",
			allowedAuthorities: nil,
			want:               true,
		},
		{
			name:               "when_exact_match_returns_true",
			targetURL:          "http://example.com:8080/test",
			allowedAuthorities: []string{"example.com:8080"},
			want:               true,
		},
		{
			name:               "when_host_mismatch_returns_false",
			targetURL:          "http://other.com:8080/test",
			allowedAuthorities: []string{"example.com:8080"},
			want:               false,
		},
		{
			name:               "when_port_mismatch_returns_false",
			targetURL:          "http://example.com:9000/test",
			allowedAuthorities: []string{"example.com:8080"},
			want:               false,
		},
		{
			name:               "when_default_http_port_matches_explicit_80",
			targetURL:          "http://example.com/test",
			allowedAuthorities: []string{"example.com:80"},
			want:               true,
		},
		{
			name:               "when_default_https_port_matches_explicit_443",
			targetURL:          "https://example.com/test",
			allowedAuthorities: []string{"example.com:443"},
			want:               true,
		},
		{
			name:               "when_allowed_has_no_port_matches_any_port_on_host",
			targetURL:          "http://example.com:8080/test",
			allowedAuthorities: []string{"example.com"},
			want:               true,
		},
		{
			name:               "when_ipv4_matches",
			targetURL:          "http://127.0.0.1:8080/test",
			allowedAuthorities: []string{"127.0.0.1:8080"},
			want:               true,
		},
		{
			name:               "when_ipv6_matches",
			targetURL:          "http://[::1]:8080/test",
			allowedAuthorities: []string{"[::1]:8080"},
			want:               true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.targetURL)
			if err != nil {
				t.Fatalf("failed to create url: %v", err)
			}

			opts := &ClientOptions{
				AllowedAuthorities: tt.allowedAuthorities,
			}

			if got := opts.IsAuthorityAllowed(u); got != tt.want {
				t.Errorf("IsAuthorityAllowed(%q) = %v, want %v", u, got, tt.want)
			}
		})
	}
}

func TestOptions_IsRedirectAllowed(t *testing.T) {
	tests := []struct {
		name      string
		opts      *ClientOptions
		targetURL string
		want      bool
	}{
		{
			name: "when_target_url_nil_returns_false",
			opts: nil,
			want: false,
		},
		{
			name:      "when_options_nil_returns_true",
			opts:      nil,
			targetURL: "http://example.com/kill",
			want:      true,
		},
		{
			name:      "when_disable_follow_redirects_returns_false",
			opts:      &ClientOptions{DisableFollowRedirects: true},
			targetURL: "http://example.com/index.html",
			want:      false,
		},
		{
			name:      "when_authority_not_allowed_returns_false",
			opts:      &ClientOptions{AllowedAuthorities: []string{"example.com:80"}},
			targetURL: "http://other.com:80/index.html",
			want:      false,
		},
		{
			name:      "when_path_forbidden_returns_false",
			opts:      DefaultClientOptions(),
			targetURL: "http://example.com/kill",
			want:      false,
		},
		{
			name: "when_path_matches_extra_forbidden_paths_returns_false",
			opts: &ClientOptions{
				ExtraForbiddenPaths: []*regexp.Regexp{regexp.MustCompile(`^/logout$`)},
			},
			targetURL: "http://example.com/logout",
			want:      false,
		},
		{
			name: "when_allow_forbidden_paths_true_still_blocks_forbidden_redirect",
			opts: func() *ClientOptions {
				o := DefaultClientOptions()
				o.AllowForbiddenPaths = true
				return o
			}(),
			targetURL: "http://example.com/kill",
			want:      false,
		},
		{
			name: "when_allow_redirect_returns_false_returns_false",
			opts: &ClientOptions{
				AllowRedirect: func(u *url.URL) bool { return u.Path == "/allowed" },
			},
			targetURL: "http://example.com/other",
			want:      false,
		},
		{
			name: "when_allow_redirect_returns_true_returns_true",
			opts: &ClientOptions{
				AllowRedirect: func(u *url.URL) bool { return u.Path == "/allowed" },
			},
			targetURL: "http://example.com/allowed",
			want:      true,
		},
		{
			name:      "when_redirect_allowed_returns_true",
			opts:      DefaultClientOptions(),
			targetURL: "http://example.com/skill.md",
			want:      true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var u *url.URL
			if tc.targetURL != "" {
				var err error
				u, err = url.Parse(tc.targetURL)
				if err != nil {
					t.Fatalf("url.Parse(%q) failed: %v", tc.targetURL, err)
				}
			}
			if got := tc.opts.IsRedirectAllowed(u); got != tc.want {
				t.Errorf("IsRedirectAllowed(%q) = %v, want %v", tc.targetURL, got, tc.want)
			}
		})
	}
}
