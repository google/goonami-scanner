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
	"net/http"
	"testing"
	"time"
)

// BenignWebHandler returns a lightweight static HTML server exposing /, /about, and /docs,
// and returning 404 for unknown paths.
func BenignWebHandler(label string) http.Handler {
	rootBody := []byte(fmt.Sprintf(`<html><head><title>%s</title></head><body><h1>%s</h1><a href="/about">About</a><a href="/docs">Docs</a></body></html>`, label, label))
	aboutBody := []byte(fmt.Sprintf(`<html><body>About %s</body></html>`, label))
	docsBody := []byte(fmt.Sprintf(`<html><body>Docs for %s</body></html>`, label))

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(rootBody)
	})
	mux.HandleFunc("/about", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(aboutBody)
	})
	mux.HandleFunc("/docs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write(docsBody)
	})
	return mux
}

// SlowHandler wraps next so every request pauses for delay (or exits early if the
// client disconnects) before writing a response.
func SlowHandler(delay time.Duration, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Degraded503Handler serves HTML on / and HTTP 503 Service Unavailable on all other paths.
func Degraded503Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintln(w, `<html><body>Degraded Server</body></html>`)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	})
}

// DefaultTCPBanners returns a representative set of non-HTTP TCP service banners.
func DefaultTCPBanners() [][]byte {
	return [][]byte{
		[]byte("220 smtp.example.local ESMTP Postfix\r\n"),
		[]byte("220 ftp.example.local FTP server ready\r\n"),
		[]byte("SSH-2.0-OpenSSH_9.0\r\n"),
		[]byte("+PONG\r\n"),
		[]byte("READY generic-tcp-service\r\n"),
	}
}

// ThousandPortTCPBanners returns banners for the 1,000-port profile, including a hostile
// binary Postgres-like frame carrying a 2 GiB length header to guard against unbounded reads.
func ThousandPortTCPBanners() [][]byte {
	return [][]byte{
		[]byte("220 smtp.example.local ESMTP Postfix\r\n"),
		[]byte("220 ftp.example.local FTP server ready\r\n"),
		[]byte("SSH-2.0-OpenSSH_9.0\r\n"),
		[]byte("+PONG\r\n"),
		[]byte("VERSION 1.6.22\r\n"),
		{0x52, 0x7f, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00},
	}
}

// StartTCPBannerServer launches a single raw TCP banner server on 127.0.0.1 and
// registers its teardown via t.Cleanup.
func StartTCPBannerServer(t *testing.T, banner []byte) (string, uint32) {
	t.Helper()
	fleet := NewFleet(t)
	port := fleet.AddTCPBanner(banner)
	return "127.0.0.1", port
}

// StartTCPTarpit launches a single silent TCP tarpit listener on 127.0.0.1 and returns
// its host, port, and explicit close function (also registered with t.Cleanup).
func StartTCPTarpit(t *testing.T) (string, uint32, func()) {
	t.Helper()
	fleet := NewFleet(t)
	port := fleet.AddTCPTarpit()
	return "127.0.0.1", port, fleet.Close
}
