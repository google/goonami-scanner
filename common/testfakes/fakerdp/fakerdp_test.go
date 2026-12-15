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

package fakerdp

import (
	"errors"
	"net"
	"sync"
	"testing"

	"github.com/google/goonami-scanner/common/clients/rdpclient"
)

func TestNewAndModes(t *testing.T) {
	client := rdpclient.New(nil)

	t.Run("credssp_password_auth", func(t *testing.T) {
		srv, err := NewWithPasswordAuth("admin", "secret")
		if err != nil {
			t.Fatalf("NewWithPasswordAuth(\"admin\", \"secret\") error = %v, want nil", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		if srv.Addr() == "" || srv.Port() <= 0 {
			t.Fatalf("Server.Addr()/Port() = (%q, %d), want non-empty addr and port > 0", srv.Addr(), srv.Port())
		}
		if got := srv.NetworkService().GetServiceName(); got != "ms-wbt-server" {
			t.Errorf("Server.NetworkService().GetServiceName() = %q, want %q", got, "ms-wbt-server")
		}

		probe, err := client.Probe(t.Context(), srv.Addr(), "probe", "bad")
		if err != nil || probe.Mode != rdpclient.AuthModeCredSSP {
			t.Fatalf("Client.Probe(%q) = (%v, %v), want (AuthModeCredSSP, nil)", srv.Addr(), probe.Mode, err)
		}
		if err := client.Authenticate(t.Context(), srv.Addr(), probe.Mode, "admin", "wrong"); !errors.Is(err, rdpclient.ErrAuthFailed) {
			t.Errorf("Client.Authenticate(%q, \"admin\", \"wrong\") = %v, want %v", srv.Addr(), err, rdpclient.ErrAuthFailed)
		}
		if err := client.Authenticate(t.Context(), srv.Addr(), probe.Mode, "admin", "secret"); err != nil {
			t.Errorf("Client.Authenticate(%q, \"admin\", \"secret\") = %v, want nil", srv.Addr(), err)
		}
		if err := client.Authenticate(t.Context(), srv.Addr(), probe.Mode, "", ""); !errors.Is(err, rdpclient.ErrAuthFailed) {
			t.Errorf("Client.Authenticate(%q, \"\", \"\") = %v, want %v", srv.Addr(), err, rdpclient.ErrAuthFailed)
		}
		if got := srv.EmptyUsernameAttempts(); got != 1 {
			t.Errorf("Server.EmptyUsernameAttempts() = %d, want 1", got)
		}
	})

	t.Run("no_auth_tls_mode", func(t *testing.T) {
		srv, err := New(Options{Mode: ModeNoAuthTLS})
		if err != nil {
			t.Fatalf("New(ModeNoAuthTLS) error = %v, want nil", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		probe, err := client.Probe(t.Context(), srv.Addr(), "probe", "bad")
		if err != nil || probe.Mode != rdpclient.AuthModeNoAuth {
			t.Fatalf("Client.Probe(%q) = (%v, %v), want (AuthModeNoAuth, nil)", srv.Addr(), probe.Mode, err)
		}
		if err := client.Authenticate(t.Context(), srv.Addr(), probe.Mode, "", ""); err != nil {
			t.Errorf("Client.Authenticate(%q, \"\", \"\") = %v, want nil", srv.Addr(), err)
		}
	})

	t.Run("xrdp_greeter_mode", func(t *testing.T) {
		srv, err := New(Options{Mode: ModeXrdpGreeter})
		if err != nil {
			t.Fatalf("New(ModeXrdpGreeter) error = %v, want nil", err)
		}
		t.Cleanup(func() { _ = srv.Close() })

		if _, err := client.Probe(t.Context(), srv.Addr(), "probe", "bad"); !errors.Is(err, rdpclient.ErrAuthUnsupported) {
			t.Errorf("Client.Probe(%q) = %v, want %v", srv.Addr(), err, rdpclient.ErrAuthUnsupported)
		}
	})

	t.Run("close_unblocks_active_connection", func(t *testing.T) {
		connected := make(chan struct{})
		var closeOnce sync.Once
		srv, err := New(Options{
			Mode:       ModeCredSSP,
			ValidCreds: map[string]string{"admin": "secret"},
			OnConnect: func() {
				closeOnce.Do(func() { close(connected) })
			},
		})
		if err != nil {
			t.Fatalf("New(OnConnect) error = %v, want nil", err)
		}
		conn, err := net.Dial("tcp", srv.Addr())
		if err != nil {
			_ = srv.Close()
			t.Fatalf("net.Dial(%q) error = %v, want nil", srv.Addr(), err)
		}
		defer conn.Close()
		select {
		case <-connected:
		case <-t.Context().Done():
			t.Fatalf("timed out waiting for fake server OnConnect")
		}
		if err := srv.Close(); err != nil {
			t.Errorf("Server.Close() = %v, want nil", err)
		}
		if err := srv.Close(); err != nil {
			t.Errorf("Server.Close() second call = %v, want nil", err)
		}
	})
}

func TestBoundsCheckedWireReaders(t *testing.T) {
	derTests := []struct {
		name string
		data []byte
		off  int
	}{
		{name: "negative_offset", data: []byte{0x04, 0x00}, off: -1},
		{name: "truncated_header", data: []byte{0x04}, off: 0},
		{name: "indefinite_length", data: []byte{0x04, 0x80}, off: 0},
		{name: "five_byte_length", data: []byte{0x04, 0x85, 0, 0, 0, 0, 1}, off: 0},
		{name: "truncated_multibyte_length", data: []byte{0x04, 0x82, 0x01}, off: 0},
		{name: "high_bit_four_byte_length", data: []byte{0x04, 0x84, 0x80, 0x00, 0x00, 0x00}, off: 0},
		{name: "value_exceeds_buffer", data: []byte{0x04, 0x05, 0x01}, off: 0},
	}
	for _, tc := range derTests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, _, err := derRead(tc.data, tc.off); err == nil {
				t.Errorf("derRead(%x, %d) error = nil, want non-nil error", tc.data, tc.off)
			}
		})
	}

	ntlmTests := []struct {
		name string
		msg  []byte
		off  int
	}{
		{name: "negative_header_offset", msg: make([]byte, 16), off: -1},
		{name: "short_header", msg: make([]byte, 6), off: 0},
		{name: "field_exceeds_message", msg: []byte{0x10, 0x00, 0x10, 0x00, 0x08, 0x00, 0x00, 0x00, 0xaa}, off: 0},
	}
	for _, tc := range ntlmTests {
		t.Run(tc.name, func(t *testing.T) {
			if got, ok := readNTLMField(tc.msg, tc.off); ok {
				t.Errorf("readNTLMField(%x, %d) = (%x, true), want (nil, false)", tc.msg, tc.off, got)
			}
		})
	}
}
