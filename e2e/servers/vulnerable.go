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
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

// ApachePinotHandler returns an HTTP handler emulating an exposed Apache Pinot Controller UI
// matching dt/tpl/ApachePinot_ExposedUI.
func ApachePinotHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, `<html><head><meta name="description" content="Pinot Controller UI"></head><body>Pinot</body></html>`)
	})
	mux.HandleFunc("/tables", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, `{"tables":["users"]}`)
	})
	return mux
}

// GrafanaWeakCredsHandler returns an HTTP handler emulating Grafana for
// dt/wktpl/GrafanaTemplatedWeakCredentials. When acceptDefaultCreds is true,
// POST /login succeeds and grants a valid session cookie; otherwise every attempt
// fails with HTTP 401. Non-nil loginCounter increments on each uncompressed POST /login.
func GrafanaWeakCredsHandler(acceptDefaultCreds bool, loginCounter *atomic.Int32) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, `<html><body>Grafana</body></html>`)
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, `{"commit":"abc1234","database":"ok","version":"8.0.0"}`)
	})
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		// Ignore unrelated compressed decompression probes (e.g. Content-Encoding: br)
		// so loginCounter tracks actual Grafana credential attempts.
		if r.Header.Get("Content-Encoding") != "" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		if loginCounter != nil {
			loginCounter.Add(1)
		}
		if !acceptDefaultCreds {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintln(w, `{"message":"Invalid username or password"}`)
			return
		}
		w.Header().Set("Set-Cookie", "grafana_session=valid_session_token; Path=/; HttpOnly")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, `{"message":"Logged in"}`)
	})
	mux.HandleFunc("/api/user", func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Cookie"), "grafana_session=valid_session_token") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintln(w, `{"email":"admin@localhost","isGrafanaAdmin":true,"login":"admin"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	return mux
}

// SlowLoginGrafanaHandler wraps GrafanaWeakCredsHandler so only POST /login sleeps for delay,
// keeping fingerprinting fast while testing brute-force timeout enforcement.
func SlowLoginGrafanaHandler(delay time.Duration, acceptDefaultCreds bool, loginCounter *atomic.Int32) http.Handler {
	base := GrafanaWeakCredsHandler(acceptDefaultCreds, loginCounter)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" && r.Method == http.MethodPost {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case <-r.Context().Done():
				return
			}
		}
		base.ServeHTTP(w, r)
	})
}

// NodeREDHandler returns an HTTP handler emulating an exposed Node-RED UI that
// triggers an outbound HTTP callback to the local callback server and records
// whether the detector's cleanup action restored the original flow.
func NodeREDHandler(cleanupCalled *atomic.Bool) http.Handler {
	urlRegex := regexp.MustCompile(`http://127\.0\.0\.1:[0-9]+/[a-f0-9]+`)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusOK)
		_, _ = fmt.Fprintln(w, `<html><body>Node-RED</body></html>`)
	})
	mux.HandleFunc("/flows", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, `[{"id":"orig_flow_id","wires":[["node2"]]}]`)
		case http.MethodPost:
			bodyBytes, _ := io.ReadAll(r.Body)
			bodyStr := string(bodyBytes)
			if strings.Contains(bodyStr, "tsunami_security_scan_flow") {
				if cbsURL := urlRegex.FindString(bodyStr); cbsURL != "" {
					resp, err := http.Get(cbsURL)
					if err == nil {
						_ = resp.Body.Close()
					}
				}
			} else if strings.Contains(bodyStr, "orig_flow_id") && cleanupCalled != nil {
				cleanupCalled.Store(true)
			}
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintln(w, `{"rev":"rev123"}`)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	})
	return mux
}
