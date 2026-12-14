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

// Package servers provides hermetic loopback mock servers, adversarial test
// handlers, and declarative multi-port target profiles for Goonami E2E tests.
package servers

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"
)

// ServerEndpoint extracts the host and TCP port number from an httptest.Server.
func ServerEndpoint(t *testing.T, srv *httptest.Server) (string, uint32) {
	t.Helper()
	return ListenerEndpoint(t, srv.Listener)
}

// ListenerEndpoint extracts the host and TCP port number from a net.Listener.
func ListenerEndpoint(t *testing.T, ln net.Listener) (string, uint32) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) failed: %v", ln.Addr().String(), err)
	}
	port, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil {
		t.Fatalf("strconv.ParseUint(%q) failed: %v", portStr, err)
	}
	return host, uint32(port)
}

// ClosedLoopbackPort reserves an ephemeral loopback TCP port and immediately closes
// it so tests can probe a port that actively refuses connections.
func ClosedLoopbackPort(t *testing.T) uint32 {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(tcp, 127.0.0.1:0) failed: %v", err)
	}
	_, port := ListenerEndpoint(t, ln)
	if err := ln.Close(); err != nil {
		t.Fatalf("ln.Close() failed: %v", err)
	}
	return port
}

// Fleet manages up to 1,000+ local HTTP, HTTPS, TCP banner, tarpit, and streaming
// listeners on 127.0.0.1 for a single E2E test or target profile.
//
// Listeners sharing a handler reuse one *http.Server and one pre-generated loopback
// TLS certificate so harness overhead stays negligible even at 1,000 open ports.
type Fleet struct {
	t          *testing.T
	ports      []uint32
	servers    []*http.Server
	closers    []func()
	sharedTLS  *tls.Config
	stopTarpit chan struct{}
	wg         sync.WaitGroup
	closeOnce  sync.Once
}

// NewFleet creates a Fleet whose listeners are closed automatically via t.Cleanup.
func NewFleet(t *testing.T) *Fleet {
	t.Helper()
	f := &Fleet{
		t:          t,
		stopTarpit: make(chan struct{}),
	}
	t.Cleanup(f.Close)
	return f
}

// Ports returns a copy of all open TCP ports currently registered on the fleet.
func (f *Fleet) Ports() []uint32 {
	out := make([]uint32, len(f.ports))
	copy(out, f.ports)
	return out
}

// Close shuts down every server, listener, and accepted tarpit/stream connection in f.
func (f *Fleet) Close() {
	f.closeOnce.Do(func() {
		close(f.stopTarpit)
		for _, srv := range f.servers {
			_ = srv.Close()
		}
		for _, fn := range f.closers {
			fn()
		}
		f.wg.Wait()
	})
}

func (f *Fleet) tlsConfig() *tls.Config {
	f.t.Helper()
	if f.sharedTLS == nil {
		// Borrow httptest's precomputed loopback certificate once per fleet so spinning
		// up large HTTPS fleets does not generate hundreds of certificates.
		tmp := httptest.NewTLSServer(http.NewServeMux())
		f.sharedTLS = tmp.TLS.Clone()
		tmp.Close()
	}
	return f.sharedTLS
}

func (f *Fleet) newHTTPServer(handler http.Handler) *http.Server {
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ErrorLog:          log.New(io.Discard, "", 0),
	}
	f.servers = append(f.servers, srv)
	return srv
}

func (f *Fleet) serveListener(srv *http.Server, ln net.Listener) uint32 {
	f.t.Helper()
	_, port := ListenerEndpoint(f.t, ln)
	f.ports = append(f.ports, port)

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		_ = srv.Serve(ln)
	}()
	f.closers = append(f.closers, func() { _ = ln.Close() })
	return port
}

// AddHTTP adds one HTTP listener serving handler and returns its port.
func (f *Fleet) AddHTTP(handler http.Handler) uint32 {
	f.t.Helper()
	return f.AddHTTPCount(1, handler)[0]
}

// AddHTTPCount adds count HTTP listeners backed by handler and returns their ports.
func (f *Fleet) AddHTTPCount(count int, handler http.Handler) []uint32 {
	f.t.Helper()
	srv := f.newHTTPServer(handler)
	ports := make([]uint32, 0, count)
	for range count {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			f.t.Fatalf("net.Listen(tcp, 127.0.0.1:0) failed: %v", err)
		}
		ports = append(ports, f.serveListener(srv, ln))
	}
	return ports
}

// AddHTTPS adds one TLS-wrapped HTTP listener serving handler and returns its port.
func (f *Fleet) AddHTTPS(handler http.Handler) uint32 {
	f.t.Helper()
	return f.AddHTTPSCount(1, handler)[0]
}

// AddHTTPSCount adds count TLS-wrapped HTTP listeners backed by handler and returns their ports.
func (f *Fleet) AddHTTPSCount(count int, handler http.Handler) []uint32 {
	f.t.Helper()
	srv := f.newHTTPServer(handler)
	tlsCfg := f.tlsConfig()
	ports := make([]uint32, 0, count)
	for range count {
		rawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			f.t.Fatalf("net.Listen(tcp, 127.0.0.1:0) failed: %v", err)
		}
		ports = append(ports, f.serveListener(srv, tls.NewListener(rawLn, tlsCfg)))
	}
	return ports
}

// AddSlowHTTP adds one HTTP listener that waits delay before invoking handler.
func (f *Fleet) AddSlowHTTP(delay time.Duration, handler http.Handler) uint32 {
	f.t.Helper()
	return f.AddHTTP(SlowHandler(delay, handler))
}

// AddSlowHTTPCount adds count HTTP listeners that wait delay before invoking handler.
func (f *Fleet) AddSlowHTTPCount(count int, delay time.Duration, handler http.Handler) []uint32 {
	f.t.Helper()
	return f.AddHTTPCount(count, SlowHandler(delay, handler))
}

// AddTCPBanner adds a raw TCP listener that immediately writes banner and closes each connection.
func (f *Fleet) AddTCPBanner(banner []byte) uint32 {
	f.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatalf("net.Listen(tcp, 127.0.0.1:0) failed: %v", err)
	}
	_, port := ListenerEndpoint(f.t, ln)
	f.ports = append(f.ports, port)

	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write(banner)
			_ = conn.Close()
		}
	}()
	f.closers = append(f.closers, func() { _ = ln.Close() })
	return port
}

// AddTCPTarpit adds a raw TCP listener that accepts connections and never sends bytes or closes
// them until the fleet is closed.
func (f *Fleet) AddTCPTarpit() uint32 {
	f.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatalf("net.Listen(tcp, 127.0.0.1:0) failed: %v", err)
	}
	_, port := ListenerEndpoint(f.t, ln)
	f.ports = append(f.ports, port)

	var (
		connsMu sync.Mutex
		conns   []net.Conn
		closed  bool
	)
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			if closed {
				connsMu.Unlock()
				_ = conn.Close()
				return
			}
			conns = append(conns, conn)
			connsMu.Unlock()
		}
	}()
	f.closers = append(f.closers, func() {
		_ = ln.Close()
		connsMu.Lock()
		closed = true
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		connsMu.Unlock()
	})
	return port
}

// AddHTTPBodyTarpit adds an HTTP listener that flushes 200 OK headers on / and stalls the body
// until the client disconnects or the fleet closes.
func (f *Fleet) AddHTTPBodyTarpit() uint32 {
	f.t.Helper()
	return f.AddHTTP(HTTPBodyTarpitHandler(f.stopTarpit))
}

// AddHTTPInfiniteStream adds an HTTP listener that streams an unbounded response body on
// / and /stream until the client disconnects or the fleet closes.
func (f *Fleet) AddHTTPInfiniteStream() uint32 {
	f.t.Helper()
	return f.AddHTTP(HTTPInfiniteStreamHandler(f.stopTarpit))
}

// AddTCPInfiniteStream adds a raw TCP listener that streams unbounded non-HTTP data on
// every accepted connection until the client disconnects or the fleet closes.
func (f *Fleet) AddTCPInfiniteStream() uint32 {
	f.t.Helper()
	chunk := bytes.Repeat([]byte("STREAM_DATA_0123"), 8*1024) // 128 KiB
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.t.Fatalf("net.Listen(tcp, 127.0.0.1:0) failed: %v", err)
	}
	_, port := ListenerEndpoint(f.t, ln)
	f.ports = append(f.ports, port)

	var (
		connsMu sync.Mutex
		conns   []net.Conn
		closed  bool
	)
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			connsMu.Lock()
			if closed {
				connsMu.Unlock()
				_ = conn.Close()
				return
			}
			conns = append(conns, conn)
			connsMu.Unlock()

			f.wg.Add(1)
			go func(c net.Conn) {
				defer f.wg.Done()
				defer c.Close()
				for i := 0; ; i++ {
					select {
					case <-f.stopTarpit:
						return
					default:
					}
					if _, err := c.Write(chunk); err != nil {
						return
					}
					if i >= 16 {
						timer := time.NewTimer(time.Millisecond)
						select {
						case <-timer.C:
						case <-f.stopTarpit:
							timer.Stop()
							return
						}
					}
				}
			}(conn)
		}
	}()
	f.closers = append(f.closers, func() {
		_ = ln.Close()
		connsMu.Lock()
		closed = true
		for _, c := range conns {
			_ = c.Close()
		}
		conns = nil
		connsMu.Unlock()
	})
	return port
}
