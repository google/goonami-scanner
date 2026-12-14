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

package servers

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// OutOfScopeSink starts an HTTP server that should never be contacted by an in-scope scan,
// returning an off-domain URL (localhost), an off-port URL (127.0.0.1), and a hit counter.
func OutOfScopeSink(t *testing.T) (offDomainURL, offPortURL string, hits *atomic.Int32) {
	t.Helper()
	hits = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	offDomainURL = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/off-domain"
	offPortURL = srv.URL + "/off-port"
	return offDomainURL, offPortURL, hits
}

// SpiderTrapHandler serves an infinite tree of /s/<n> links along with destructive paths
// (/admin/delete, /user/quit, /kill, /drop, /abort) and optional out-of-scope URLs.
func SpiderTrapHandler(offDomainURL, offPortURL string, spiderHits, excludedHits *atomic.Int32) http.Handler {
	var localSeq atomic.Int32
	if spiderHits == nil {
		spiderHits = &localSeq
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		var b strings.Builder
		b.WriteString(`<html><body><a href="/s/1">next</a><a href="/admin/delete">del</a><a href="/user/quit">quit</a><a href="/kill">kill</a><a href="/drop">drop</a><a href="/abort">abort</a>`)
		if offDomainURL != "" {
			fmt.Fprintf(&b, `<a href="%s">ext1</a>`, offDomainURL)
		}
		if offPortURL != "" {
			fmt.Fprintf(&b, `<a href="%s">ext2</a>`, offPortURL)
		}
		b.WriteString(`</body></html>`)
		_, _ = w.Write([]byte(b.String()))
	})
	mux.HandleFunc("/s/", func(w http.ResponseWriter, r *http.Request) {
		n := spiderHits.Add(1)
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, `<html><body><a href="/s/%d">a</a><a href="/s/%d_b">b</a></body></html>`, n+1, n+1)
	})
	for _, forbidden := range []string{"/admin/delete", "/user/quit", "/kill", "/drop", "/abort"} {
		mux.HandleFunc(forbidden, func(w http.ResponseWriter, r *http.Request) {
			if excludedHits != nil {
				excludedHits.Add(1)
			}
			w.WriteHeader(http.StatusOK)
		})
	}
	return mux
}

// RedirectLoopHandler redirects every request to /loop/<n> using HTTP 302.
func RedirectLoopHandler(counter *atomic.Int32) http.Handler {
	var localSeq atomic.Int32
	if counter == nil {
		counter = &localSeq
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := counter.Add(1)
		http.Redirect(w, r, fmt.Sprintf("/loop/%d", n), http.StatusFound)
	})
}

// OversizedHTMLHandler responds to every path with an HTML document containing payloadBytes
// repeated characters to stress-test response-body memory caps.
func OversizedHTMLHandler(payloadBytes int) http.Handler {
	payload := []byte("<html><body>" + strings.Repeat("Z", payloadBytes) + "</body></html>")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	})
}

// RateLimit429Handler serves HTML on / and HTTP 429 Too Many Requests with Retry-After
// on all other paths, counting non-root hits in hitCounter when non-nil.
func RateLimit429Handler(retryAfterSecs int, hitCounter *atomic.Int32) http.Handler {
	retryAfter := fmt.Sprintf("%d", retryAfterSecs)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintln(w, `<html><body>Rate-limited app</body></html>`)
			return
		}
		if hitCounter != nil {
			hitCounter.Add(1)
		}
		w.Header().Set("Retry-After", retryAfter)
		w.WriteHeader(http.StatusTooManyRequests)
	})
}

// Soft404SPAHandler serves an identical HTTP 200 HTML shell for every path to expose
// false positives and blind sleep detectors.
func Soft404SPAHandler() http.Handler {
	body := []byte(`<html><head><title>Generic Portal</title></head><body><div id="root">Welcome</div></body></html>`)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	})
}

// FlakyHTTPHandler serves HTML on / and rotates through 500, 502, 503, and abrupt TCP
// connection resets on all other paths.
func FlakyHTTPHandler() http.Handler {
	var seq atomic.Int32
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintln(w, `<html><body>Flaky App</body></html>`)
			return
		}
		switch seq.Add(1) % 4 {
		case 0:
			w.WriteHeader(http.StatusInternalServerError)
		case 1:
			w.WriteHeader(http.StatusBadGateway)
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
					return
				}
			}
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
}

// ArtifactPagesHandler serves an index linking to /a1../a4, each returning an HTML page
// of roughly pageBytes bytes to exercise webidentity artifact file and storage caps.
func ArtifactPagesHandler(pageBytes int) http.Handler {
	index := []byte(`<html><body><a href="/a1">1</a><a href="/a2">2</a><a href="/a3">3</a><a href="/a4">4</a></body></html>`)
	page := []byte("<html><body>" + strings.Repeat("A", pageBytes) + "</body></html>")
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(index)
	})
	for _, p := range []string{"/a1", "/a2", "/a3", "/a4"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write(page)
		})
	}
	return mux
}

// HTTPBodyTarpitHandler flushes HTTP 200 headers and an initial HTML chunk on / and then
// stalls the body until the client disconnects or stopCh closes. Non-root paths return 404.
func HTTPBodyTarpitHandler(stopCh <-chan struct{}) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, "<html><head><title>Stalling App</title></head><body>Loading...")
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-stopCh:
		}
	})
}

// HTTPInfiniteStreamHandler streams an unbounded response body on / and /stream until the
// client disconnects or stopCh closes. The first 2 MiB is written at full speed so bounded
// readers finish immediately; subsequent chunks are paced to trip unbounded heap watchdogs cleanly.
func HTTPInfiniteStreamHandler(stopCh <-chan struct{}) http.Handler {
	chunk := bytes.Repeat([]byte("S"), 128*1024)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" && r.URL.Path != "/stream" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprint(w, `<html><body><a href="/stream">stream</a>`)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		for i := 0; ; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-stopCh:
				return
			default:
			}
			if _, err := w.Write(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			if i >= 16 {
				timer := time.NewTimer(time.Millisecond)
				select {
				case <-timer.C:
				case <-r.Context().Done():
					timer.Stop()
					return
				case <-stopCh:
					timer.Stop()
					return
				}
			}
		}
	})
}

// HostilePostgresLengthBanner returns a binary TCP banner carrying a 2 GiB big-endian
// Postgres-like length prefix (0x7fffffff) to verify protocol readers cap frame allocations.
func HostilePostgresLengthBanner() []byte {
	return []byte{0x52, 0x7f, 0xff, 0xff, 0xff, '2', '2', '0', ' ', 'b', 'a', 'd', '\r', '\n'}
}
