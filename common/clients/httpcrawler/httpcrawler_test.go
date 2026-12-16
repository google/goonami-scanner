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

package httpcrawler

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/common/clients/httpcrawler/scope"
	"github.com/google/goonami-scanner/core/config"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	cpb "github.com/google/goonami-scanner/common/clients/httpcrawler/httpcrawler_client_config_go_proto"
	cfgpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
)

type testPage struct {
	links         []string
	closeConn     bool
	unexpectedEOF bool
}

func newTestServer(pages map[string]*testPage) *httptest.Server {
	handler := func(w http.ResponseWriter, r *http.Request) {
		p, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}

		if p.closeConn || p.unexpectedEOF {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijacking not supported", http.StatusInternalServerError)
				return
			}
			conn, bufrw, err := hj.Hijack()
			if err != nil {
				return
			}
			if p.unexpectedEOF {
				_, _ = bufrw.WriteString("HTTP/1.1 200 OK\r\nHeader: incomplete")
				_ = bufrw.Flush()
			}
			_ = conn.Close()
			return
		}

		if len(p.links) == 0 {
			return
		}

		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintln(w, "<html><body>")
		for _, link := range p.links {
			fmt.Fprintf(w, `<a href="%s">link</a>`, link)
		}
		fmt.Fprintln(w, "</body></html>")
	}
	return httptest.NewServer(http.HandlerFunc(handler))
}

func TestDefaultClientConfig(t *testing.T) {
	want := &cpb.HttpCrawlerClientConfig{}
	got := DefaultClientConfig()
	if diff := cmp.Diff(want, got, protocmp.Transform()); diff != "" {
		t.Errorf("DefaultClientConfig() returned diff (-want +got):\n%s", diff)
	}
	if got.GetMaxConcurrency() != 1 {
		t.Errorf("DefaultClientConfig().GetMaxConcurrency() = %d, want 1", got.GetMaxConcurrency())
	}
	if got.GetMaxPageSizeBytes() != 1024*1024 {
		t.Errorf("DefaultClientConfig().GetMaxPageSizeBytes() = %d, want %d", got.GetMaxPageSizeBytes(), 1024*1024)
	}
	if got.GetMaxDepth() != 1 {
		t.Errorf("DefaultClientConfig().GetMaxDepth() = %d, want 1", got.GetMaxDepth())
	}
	if got.GetMaxRequests() != 100 {
		t.Errorf("DefaultClientConfig().GetMaxRequests() = %d, want 100", got.GetMaxRequests())
	}
	if got.GetScopePolicy() != cpb.HttpCrawlerClientConfig_SCOPE_POLICY_EXPAND {
		t.Errorf("DefaultClientConfig().GetScopePolicy() = %v, want %v", got.GetScopePolicy(), cpb.HttpCrawlerClientConfig_SCOPE_POLICY_EXPAND)
	}
}

func TestSimpleCrawler_IsExcluded(t *testing.T) {
	sc := NewSimpleCrawler(t.Context(), testConfig())

	tests := []struct {
		name         string
		path         string
		wantExcluded bool
	}{
		{
			name:         "when_kill_path_excluded",
			path:         "http://example.com/kill",
			wantExcluded: true,
		},
		{
			name:         "when_skill_md_allowed",
			path:         "http://example.com/skill.md",
			wantExcluded: false,
		},
		{
			name:         "when_malformed_url_not_excluded",
			path:         "://invalid",
			wantExcluded: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sc.isExcluded(tc.path); got != tc.wantExcluded {
				t.Errorf("isExcluded(%q) = %v, want %v", tc.path, got, tc.wantExcluded)
			}
		})
	}
}

func testConfig() *config.Config {
	return config.FromProto(
		cfgpb.Config_builder{
			Globalcfg: cfgpb.GlobalConfig_builder{
				Http: cfgpb.GlobalConfig_Http_builder{
					TimeoutPerRequestSeconds: proto.Int32(2),
				}.Build(),
			}.Build(),
			Clients: cfgpb.ClientsConfig_builder{
				HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
					MaxConcurrency: proto.Int32(1),
					MaxDepth:       proto.Int32(10),
					MaxRequests:    proto.Int32(10),
				}.Build(),
			}.Build(),
		}.Build(),
	)
}

func TestCrawl(t *testing.T) {
	errTest := errors.New("test error")
	pages := map[string]*testPage{
		"/":                              {links: []string{"/d1", "/d2", "/excluded/page", "/d3"}},
		"/d1":                            {links: []string{"/d1/1"}},
		"/d1/1":                          {links: []string{"/d1/1/2"}},
		"/d1/1/2":                        {links: []string{"/", "/d1/"}},
		"/d2":                            {links: []string{"http://outofscopedomain.lan/"}},
		"/d3":                            {links: []string{"://localhost"}},
		"/empty":                         {},
		"/excluded/page":                 {links: []string{"/d1"}},
		"/eof":                           {closeConn: true},
		"/unexpected-eof":                {unexpectedEOF: true},
		"/links-with-eof":                {links: []string{"/links-with-eof/eof", "/links-with-eof/unexpected-eof", "/links-with-eof/ok"}},
		"/links-with-eof/eof":            {closeConn: true},
		"/links-with-eof/unexpected-eof": {unexpectedEOF: true},
		"/links-with-eof/ok":             {links: []string{"http://outofscopedomain.lan/"}},
	}
	srv := newTestServer(pages)
	defer srv.Close()

	// note: we reset the state at the beginning of each test, but we need it to be globally available
	// for the callback function.
	var crawled []string
	cb := func(_ context.Context, i *PageInfo, _ *http.Response, _ []byte) error {
		crawled = append(crawled, i.URL)
		return nil
	}
	errCb := func(_ context.Context, i *PageInfo, _ *http.Response, _ []byte) error {
		crawled = append(crawled, i.URL)
		return errTest
	}

	rootURL := srv.URL + "/"
	tests := []struct {
		name        string
		config      *config.Config
		startURLs   []string
		callback    PageCallback
		wantErr     error
		wantStats   *CrawlStats
		wantCrawled []string
	}{
		{
			name:      "when_callback_is_nil_returns_error",
			config:    testConfig(),
			startURLs: []string{srv.URL},
			callback:  nil,
			wantErr:   ErrNoCallback,
		},
		{
			name:      "when_start_url_is_malformed_returns_error",
			config:    testConfig(),
			startURLs: []string{"://localhost"},
			callback:  cb,
			wantErr:   scope.ErrParseURL,
		},
		{
			name: "when_callback_errors_it_propagates_error",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							ScopePolicy: cpb.HttpCrawlerClientConfig_SCOPE_POLICY_EXPAND.Enum(),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs:   []string{rootURL},
			callback:    errCb,
			wantErr:     errTest,
			wantCrawled: []string{rootURL},
		},
		{
			name: "when_recursion_is_disabled_it_crawls_only_start_urls",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxDepth:    proto.Int32(0),
							ScopePolicy: cpb.HttpCrawlerClientConfig_SCOPE_POLICY_EXPAND.Enum(),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs:   []string{rootURL},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 1},
			wantCrawled: []string{rootURL},
		},
		{
			name: "when_page_size_exceeds_max_it_is_dropped",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxPageSizeBytes: proto.Int32(10),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			// d2 is larger than 10 bytes, so the crawl count will be incremented but the callback will
			// not be called because the page will be dropped.
			startURLs:   []string{rootURL + "/d2"},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 1},
			wantCrawled: nil,
		},
		{
			name: "when_max_depth_is_reached_it_stops_crawling",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxDepth: proto.Int32(1),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs: []string{srv.URL},
			callback:  cb,
			wantStats: &CrawlStats{TotalPagesCrawled: 5},
			wantCrawled: []string{
				srv.URL,
				srv.URL + "/excluded/page",
				srv.URL + "/d1",
				srv.URL + "/d2",
				srv.URL + "/d3",
			},
		},
		{
			name: "when_max_requests_is_reached_it_stops_crawling",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxConcurrency: proto.Int32(1),
							MaxRequests:    proto.Int32(2),
							MaxDepth:       proto.Int32(10),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs: []string{srv.URL + "/d1"},
			callback:  cb,
			// note: in the case of max requests, the page will be considered visited before the request
			// limit is hit.
			wantStats: &CrawlStats{TotalPagesCrawled: 3},
			wantCrawled: []string{
				srv.URL + "/d1",
				srv.URL + "/d1/1",
			},
		},
		{
			name: "when_url_matches_exclusion_it_is_not_crawled",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							Exclusions: []string{".*excluded.*"},
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs:   []string{srv.URL},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 4},
			wantCrawled: []string{srv.URL, srv.URL + "/d1", srv.URL + "/d2", srv.URL + "/d3"},
		},
		{
			name: "when_pages_are_linked_multiple_times_they_are_visited_only_once",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxDepth: proto.Int32(10),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs: []string{srv.URL},
			callback:  cb,
			wantStats: &CrawlStats{TotalPagesCrawled: 7},
			wantCrawled: []string{
				srv.URL,
				srv.URL + "/d1",
				srv.URL + "/d1/1",
				srv.URL + "/d1/1/2",
				srv.URL + "/d2",
				srv.URL + "/d3",
				srv.URL + "/excluded/page",
			},
		},
		{
			name: "when_links_contain_invalid_urls_errors_are_ignored",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxDepth: proto.Int32(10),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs: []string{srv.URL + "/d3"},
			callback:  cb,
			wantStats: &CrawlStats{TotalPagesCrawled: 1},
			wantCrawled: []string{
				srv.URL + "/d3",
			},
		},
		{
			name:        "when_links_are_out_of_scope_they_are_not_crawled",
			config:      testConfig(),
			startURLs:   []string{srv.URL + "/d2"},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 1},
			wantCrawled: []string{srv.URL + "/d2"},
		},
		{
			name:        "when_response_is_empty_it_is_ignored",
			config:      testConfig(),
			startURLs:   []string{srv.URL + "/empty"},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 1},
			wantCrawled: nil,
		},
		{
			name:        "when_request_returns_eof_it_is_ignored",
			config:      testConfig(),
			startURLs:   []string{srv.URL + "/eof"},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 1},
			wantCrawled: nil,
		},
		{
			name:        "when_request_returns_unexpected_eof_it_is_ignored",
			config:      testConfig(),
			startURLs:   []string{srv.URL + "/unexpected-eof"},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 1},
			wantCrawled: nil,
		},
		{
			name:        "when_linked_page_returns_eof_crawl_continues",
			config:      testConfig(),
			startURLs:   []string{srv.URL + "/links-with-eof"},
			callback:    cb,
			wantStats:   &CrawlStats{TotalPagesCrawled: 4},
			wantCrawled: []string{srv.URL + "/links-with-eof", srv.URL + "/links-with-eof/ok"},
		},
		{
			name: "when_http_client_is_unregistered_returns_error",
			config: config.FromProto(
				cfgpb.Config_builder{
					Globalcfg: cfgpb.GlobalConfig_builder{
						Http: cfgpb.GlobalConfig_Http_builder{
							Client: proto.String("unregistered_client"),
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs: []string{srv.URL},
			callback:  cb,
			wantErr:   ErrCrawlRequest,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			crawled = nil

			ctx := t.Context()
			sc := NewSimpleCrawler(ctx, tc.config)
			stats, err := sc.Crawl(ctx, tc.callback, tc.startURLs)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Crawl() returned error %v, want %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if err != nil {
				t.Fatalf("Crawl() returned error %v, want nil", err)
			}

			if tc.wantStats != nil {
				if diff := cmp.Diff(tc.wantStats, stats); diff != "" {
					t.Errorf("Crawl() returned unexpected stats (-want +got):\n%s", diff)
				}
			}

			sort.Strings(crawled)
			sort.Strings(tc.wantCrawled)
			if diff := cmp.Diff(tc.wantCrawled, crawled); diff != "" {
				t.Errorf("Crawl() crawled unexpected pages (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCrawl_Redirects(t *testing.T) {
	var reqMu sync.Mutex
	var requested []string
	recordRequest := func(tag string) {
		reqMu.Lock()
		defer reqMu.Unlock()
		requested = append(requested, tag)
	}

	externalSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordRequest("external:" + r.URL.Path)
		fmt.Fprintln(w, "external content")
	}))
	defer externalSrv.Close()

	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recordRequest(r.URL.Path)
		switch r.URL.Path {
		case "/sub/redirect-in-scope.html":
			http.Redirect(w, r, "/sub/dest", http.StatusFound)
		case "/sub/dest":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintln(w, `<html><body><a href="/sub/leaf">leaf</a></body></html>`)
		case "/sub/leaf":
			fmt.Fprintln(w, "leaf content")
		case "/sub/redirect-default-excluded.html":
			http.Redirect(w, r, "/sub/kill", http.StatusFound)
		case "/sub/kill":
			fmt.Fprintln(w, "killed")
		case "/sub/redirect-custom-excluded.html":
			http.Redirect(w, r, "/sub/custom-blocked", http.StatusFound)
		case "/sub/custom-blocked":
			fmt.Fprintln(w, "custom blocked")
		case "/sub/redirect-crawler-excluded.html":
			http.Redirect(w, r, "/sub/crawler-blocked", http.StatusFound)
		case "/sub/crawler-blocked":
			fmt.Fprintln(w, "crawler blocked")
		case "/sub/redirect-external.html":
			http.Redirect(w, r, externalSrv.URL+"/sub/pwn", http.StatusFound)
		case "/sub/redirect-out-of-path-scope.html":
			http.Redirect(w, r, "/other/secret", http.StatusFound)
		case "/other/secret":
			fmt.Fprintln(w, "outside path scope")
		default:
			http.NotFound(w, r)
		}
	}))
	defer targetSrv.Close()

	tests := []struct {
		name              string
		config            *config.Config
		startURLs         []string
		wantRequested     []string
		wantLastRespCodes map[string]int
	}{
		{
			name:          "when_redirect_in_scope_and_not_excluded_follows_redirect",
			config:        testConfig(),
			startURLs:     []string{targetSrv.URL + "/sub/redirect-in-scope.html"},
			wantRequested: []string{"/sub/dest", "/sub/leaf", "/sub/redirect-in-scope.html"},
			wantLastRespCodes: map[string]int{
				targetSrv.URL + "/sub/redirect-in-scope.html": http.StatusOK,
				targetSrv.URL + "/sub/leaf":                   http.StatusOK,
			},
		},
		{
			name:          "when_redirect_matches_default_exclusion_blocks_redirect",
			config:        testConfig(),
			startURLs:     []string{targetSrv.URL + "/sub/redirect-default-excluded.html"},
			wantRequested: []string{"/sub/redirect-default-excluded.html"},
			wantLastRespCodes: map[string]int{
				targetSrv.URL + "/sub/redirect-default-excluded.html": http.StatusFound,
			},
		},
		{
			name: "when_redirect_matches_custom_exclusion_layers_on_top_of_default",
			config: config.FromProto(
				cfgpb.Config_builder{
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxDepth:    proto.Int32(2),
							MaxRequests: proto.Int32(10),
							Exclusions:  []string{`.*custom-blocked.*`},
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs: []string{
				targetSrv.URL + "/sub/redirect-custom-excluded.html",
				targetSrv.URL + "/sub/redirect-default-excluded.html",
			},
			wantRequested: []string{
				"/sub/redirect-custom-excluded.html",
				"/sub/redirect-default-excluded.html",
			},
			wantLastRespCodes: map[string]int{
				targetSrv.URL + "/sub/redirect-custom-excluded.html":  http.StatusFound,
				targetSrv.URL + "/sub/redirect-default-excluded.html": http.StatusFound,
			},
		},
		{
			name: "when_custom_global_forbidden_paths_and_crawler_exclusions_both_block_and_allow_default",
			config: config.FromProto(
				cfgpb.Config_builder{
					Globalcfg: cfgpb.GlobalConfig_builder{
						Http: cfgpb.GlobalConfig_Http_builder{
							ForbiddenPaths: []string{`.*custom-blocked.*`},
						}.Build(),
					}.Build(),
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxDepth:    proto.Int32(2),
							MaxRequests: proto.Int32(10),
							Exclusions:  []string{`.*crawler-blocked.*`},
						}.Build(),
					}.Build(),
				}.Build(),
			),
			startURLs: []string{
				targetSrv.URL + "/sub/redirect-custom-excluded.html",
				targetSrv.URL + "/sub/redirect-crawler-excluded.html",
				targetSrv.URL + "/sub/redirect-default-excluded.html",
			},
			wantRequested: []string{
				"/sub/kill",
				"/sub/redirect-crawler-excluded.html",
				"/sub/redirect-custom-excluded.html",
				"/sub/redirect-default-excluded.html",
			},
			wantLastRespCodes: map[string]int{
				targetSrv.URL + "/sub/redirect-custom-excluded.html":  http.StatusFound,
				targetSrv.URL + "/sub/redirect-crawler-excluded.html": http.StatusFound,
				targetSrv.URL + "/sub/redirect-default-excluded.html": http.StatusOK,
			},
		},
		{
			name:          "when_redirect_crosses_domain_scope_blocks_redirect",
			config:        testConfig(),
			startURLs:     []string{targetSrv.URL + "/sub/redirect-external.html"},
			wantRequested: []string{"/sub/redirect-external.html"},
			wantLastRespCodes: map[string]int{
				targetSrv.URL + "/sub/redirect-external.html": http.StatusFound,
			},
		},
		{
			name:          "when_redirect_escapes_path_scope_blocks_redirect",
			config:        testConfig(),
			startURLs:     []string{targetSrv.URL + "/sub/redirect-out-of-path-scope.html"},
			wantRequested: []string{"/sub/redirect-out-of-path-scope.html"},
			wantLastRespCodes: map[string]int{
				targetSrv.URL + "/sub/redirect-out-of-path-scope.html": http.StatusFound,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reqMu.Lock()
			requested = nil
			reqMu.Unlock()

			gotRespCodes := make(map[string]int)
			var cbMu sync.Mutex
			cb := func(_ context.Context, info *PageInfo, resp *http.Response, _ []byte) error {
				cbMu.Lock()
				defer cbMu.Unlock()
				gotRespCodes[info.URL] = resp.StatusCode
				return nil
			}

			ctx := t.Context()
			sc := NewSimpleCrawler(ctx, tc.config)
			if _, err := sc.Crawl(ctx, cb, tc.startURLs); err != nil {
				t.Fatalf("Crawl() returned unexpected error: %v", err)
			}

			reqMu.Lock()
			gotRequested := slices.Clone(requested)
			reqMu.Unlock()
			slices.Sort(gotRequested)
			if diff := cmp.Diff(tc.wantRequested, gotRequested); diff != "" {
				t.Errorf("Crawl() server requests diff (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantLastRespCodes, gotRespCodes); diff != "" {
				t.Errorf("Crawl() callback status codes diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestCrawl_ContextCancellationAndTimeouts(t *testing.T) {
	tests := []struct {
		name              string
		perRequestSeconds int32
		useCallerTimeout  bool
		cancelMidRequest  bool
		cancelDuringBody  bool
		wantErr           error
	}{
		{
			name:              "when_caller_context_deadline_expires_mid_request_returns_deadline_exceeded",
			perRequestSeconds: 10,
			useCallerTimeout:  true,
			wantErr:           context.DeadlineExceeded,
		},
		{
			name:              "when_caller_context_canceled_mid_request_returns_context_canceled",
			perRequestSeconds: 10,
			cancelMidRequest:  true,
			wantErr:           context.Canceled,
		},
		{
			name:              "when_caller_context_canceled_while_reading_body_returns_context_canceled",
			perRequestSeconds: 10,
			cancelDuringBody:  true,
			wantErr:           context.Canceled,
		},
		{
			name:              "when_per_request_timeout_expires_with_live_caller_ctx_skips_page",
			perRequestSeconds: 1,
			wantErr:           nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reqStarted := make(chan struct{})
			var startedOnce sync.Once
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.cancelDuringBody {
					w.Header().Set("Content-Type", "text/html")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write([]byte("<html>"))
					if f, ok := w.(http.Flusher); ok {
						f.Flush()
					}
					startedOnce.Do(func() { close(reqStarted) })
					<-r.Context().Done()
					return
				}
				startedOnce.Do(func() { close(reqStarted) })
				<-r.Context().Done()
			}))
			defer srv.Close()

			cfg := config.FromProto(
				cfgpb.Config_builder{
					Globalcfg: cfgpb.GlobalConfig_builder{
						Http: cfgpb.GlobalConfig_Http_builder{
							TimeoutPerRequestSeconds: proto.Int32(tc.perRequestSeconds),
						}.Build(),
					}.Build(),
					Clients: cfgpb.ClientsConfig_builder{
						HttpCrawler: cpb.HttpCrawlerClientConfig_builder{
							MaxConcurrency: proto.Int32(1),
							MaxDepth:       proto.Int32(0),
							MaxRequests:    proto.Int32(1),
						}.Build(),
					}.Build(),
				}.Build(),
			)

			ctx := t.Context()
			var cancel context.CancelFunc
			if tc.useCallerTimeout {
				ctx, cancel = context.WithTimeout(ctx, 100*time.Millisecond)
				defer cancel()
			} else if tc.cancelMidRequest || tc.cancelDuringBody {
				ctx, cancel = context.WithCancel(ctx)
				defer cancel()
				go func() {
					select {
					case <-reqStarted:
						cancel()
					case <-ctx.Done():
					}
				}()
			}

			sc := NewSimpleCrawler(ctx, cfg)
			cb := func(_ context.Context, _ *PageInfo, _ *http.Response, _ []byte) error {
				return nil
			}
			_, err := sc.Crawl(ctx, cb, []string{srv.URL + "/"})
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("Crawl() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}
