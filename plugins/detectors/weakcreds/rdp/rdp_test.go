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

package rdp

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/common/bruteforce"
	"github.com/google/goonami-scanner/common/clients/rdpclient"
	"github.com/google/goonami-scanner/common/credentialstore"
	"github.com/google/goonami-scanner/common/testfakes/fakerdp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"google.golang.org/protobuf/proto"

	bruteforceconfigpb "github.com/google/goonami-scanner/common/bruteforce/bruteforce_config_go_proto"
	configpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	detectionpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	networkpb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	networkservicepb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vulnerabilitypb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

func startFakeRDPServer(t *testing.T, opts fakerdp.Options) (*fakerdp.Server, *networkservicepb.NetworkService) {
	t.Helper()
	srv, err := fakerdp.New(opts)
	if err != nil {
		t.Fatalf("fakerdp.New() failed: %v", err)
	}
	t.Cleanup(func() {
		if err := srv.Close(); err != nil {
			t.Errorf("fakerdp.Server.Close() = %v, want nil", err)
		}
		if opts.Mode == fakerdp.ModeCredSSP {
			if got := srv.EmptyUsernameAttempts(); got != 0 {
				t.Errorf("fakerdp.Server.EmptyUsernameAttempts() = %d, want 0", got)
			}
		}
	})
	return srv, srv.NetworkService()
}

func startTrackedTCPListener(t *testing.T, handler func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() failed: %v", err)
	}
	var (
		mu     sync.Mutex
		closed bool
		conns  = make(map[net.Conn]struct{})
		wg     sync.WaitGroup
	)
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		closed = true
		for c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			if closed {
				mu.Unlock()
				_ = c.Close()
				return
			}
			conns[c] = struct{}{}
			mu.Unlock()

			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				defer func() {
					mu.Lock()
					delete(conns, conn)
					mu.Unlock()
					_ = conn.Close()
				}()
				handler(conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func serviceFromAddr(t *testing.T, addr string) *networkservicepb.NetworkService {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) failed: %v", addr, err)
	}
	port, err := net.LookupPort("tcp", portStr)
	if err != nil {
		t.Fatalf("net.LookupPort(%q) failed: %v", portStr, err)
	}
	return networkservicepb.NetworkService_builder{
		ServiceName:       "ms-wbt-server",
		TransportProtocol: networkpb.TransportProtocol_TCP,
		NetworkEndpoint: networkpb.NetworkEndpoint_builder{
			Type: networkpb.NetworkEndpoint_IP_PORT,
			IpAddress: networkpb.IpAddress_builder{
				Address:       host,
				AddressFamily: networkpb.AddressFamily_IPV4,
			}.Build(),
			Port: networkpb.Port_builder{
				PortNumber: uint32(port),
			}.Build(),
		}.Build(),
	}.Build()
}

func fastConfig(stopAtFirst bool) *config.Config {
	return fastConfigWithConcurrency(stopAtFirst, 1)
}

func fastConfigWithConcurrency(stopAtFirst bool, concurrency int32) *config.Config {
	return config.FromProto(configpb.Config_builder{
		Globalcfg: configpb.GlobalConfig_builder{
			Performance: configpb.GlobalConfig_Performance_builder{
				TimeoutPerRequestSeconds: proto.Int32(2),
			}.Build(),
		}.Build(),
		Plugins: configpb.PluginsConfig_builder{
			Bruteforce: bruteforceconfigpb.BruteForceConfig_builder{
				MaxRequestsPerSecond:        proto.Int32(0),
				MaxConcurrency:              proto.Int32(concurrency),
				StopAtFirstValidCredentials: proto.Bool(stopAtFirst),
			}.Build(),
		}.Build(),
	}.Build())
}

func smallStore(users, passes []string) *credentialstore.CredentialStore {
	s := credentialstore.New()
	for _, u := range users {
		_ = s.AddUser(u)
		for _, p := range passes {
			_ = s.AddPasswordForUser(u, p)
		}
	}
	return s
}

func extractFoundCredentials(reports *detectionpb.DetectionReportList) []string {
	var creds []string
	for _, r := range reports.GetDetectionReports() {
		for _, ad := range r.GetVulnerability().GetAdditionalDetails() {
			creds = append(creds, ad.GetTextData().GetText())
		}
	}
	return creds
}

func TestRegistrationAndNew(t *testing.T) {
	t.Run("when_init_runs_registers_detector_in_module_registry", func(t *testing.T) {
		detectors, err := module.AllDetectors(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("module.AllDetectors(Default) error = %v, want nil", err)
		}
		found := false
		for _, d := range detectors {
			if d.Name() == ModuleName {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("module.AllDetectors(Default) missing module %q, want registered", ModuleName)
		}
	})

	t.Run("when_config_is_nil_returns_err_config_nil", func(t *testing.T) {
		if _, err := New(t.Context(), nil); !errors.Is(err, bruteforce.ErrConfigNil) {
			t.Errorf("New(ctx, nil) error = %v, want %v", err, bruteforce.ErrConfigNil)
		}
	})

	t.Run("when_default_store_built_includes_empty_password_first_for_every_user", func(t *testing.T) {
		if got := len(DefaultCredentials()); got != 30 {
			t.Errorf("len(DefaultCredentials()) = %d, want 30", got)
		}
		d, err := New(t.Context(), config.Default())
		if err != nil {
			t.Fatalf("New(ctx, Default) error = %v, want nil", err)
		}
		bf := d.(*bruteforce.Detector)
		store := bf.CredentialStore()
		if got := len(store.Usernames()); got != 9 {
			t.Errorf("len(CredentialStore.Usernames()) = %d, want 9", got)
		}
		for _, u := range store.Usernames() {
			passes := store.Passwords(u)
			if len(passes) == 0 || passes[0] != "" {
				t.Errorf("CredentialStore.Passwords(%q) = %v, want empty password first", u, passes)
			}
		}
		h := NewHandler(config.Default())
		if got := h.Name(); got != ModuleName {
			t.Errorf("Handler.Name() = %q, want %q", got, ModuleName)
		}
		if err := h.NewWorker().Close(); err != nil {
			t.Errorf("Worker.Close() = %v, want nil", err)
		}
		vuln := h.Vulnerability()
		if got := vuln.GetMainId().GetPublisher(); got != "GOOGLE" {
			t.Errorf("Handler.Vulnerability().MainId.Publisher = %q, want %q", got, "GOOGLE")
		}
		if got := vuln.GetMainId().GetValue(); got != "WEAK_CREDENTIALS_FOR_RDP" {
			t.Errorf("Handler.Vulnerability().MainId.Value = %q, want %q", got, "WEAK_CREDENTIALS_FOR_RDP")
		}
		if got := vuln.GetSeverity(); got != vulnerabilitypb.Severity_CRITICAL {
			t.Errorf("Handler.Vulnerability().Severity = %v, want %v", got, vulnerabilitypb.Severity_CRITICAL)
		}
		if vuln.GetTitle() == "" || vuln.GetDescription() == "" || vuln.GetRecommendation() == "" {
			t.Errorf("Handler.Vulnerability() = %+v, want non-empty Title, Description, and Recommendation", vuln)
		}
	})
}

func TestDetect_WeakAndBlankCredentials(t *testing.T) {
	tests := []struct {
		name        string
		opts        fakerdp.Options
		protocol    networkpb.TransportProtocol
		bfOpts      *bruteforce.Options
		stopAtFirst bool
		wantCreds   []string
	}{
		{
			name:        "when_nla_weak_password_matches_returns_verified_finding",
			opts:        fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"admin": "password"}},
			protocol:    networkpb.TransportProtocol_TCP,
			bfOpts:      &bruteforce.Options{CredentialStore: smallStore([]string{"admin"}, []string{"", "password"})},
			stopAtFirst: true,
			wantCreds:   []string{"admin:password"},
		},
		{
			name:        "when_nla_empty_password_matches_default_store_returns_verified_finding",
			opts:        fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"admin": ""}},
			protocol:    networkpb.TransportProtocol_TCP,
			bfOpts:      nil,
			stopAtFirst: true,
			wantCreds:   []string{"admin:"},
		},
		{
			name:        "when_transport_protocol_unspecified_matches_valid_cred",
			opts:        fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"admin": "password"}},
			protocol:    networkpb.TransportProtocol_TRANSPORT_PROTOCOL_UNSPECIFIED,
			bfOpts:      &bruteforce.Options{CredentialStore: smallStore([]string{"admin"}, []string{"password"})},
			stopAtFirst: true,
			wantCreds:   []string{"admin:password"},
		},
		{
			name:        "when_tls_noauth_save_session_info_matches_empty_cred",
			opts:        fakerdp.Options{Mode: fakerdp.ModeNoAuthTLS},
			protocol:    networkpb.TransportProtocol_TCP,
			bfOpts:      nil,
			stopAtFirst: true,
			wantCreds:   []string{":"},
		},
		{
			name:        "when_stop_at_first_disabled_reports_all_valid_creds",
			opts:        fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"Administrator": "", "admin": "password"}},
			protocol:    networkpb.TransportProtocol_TCP,
			bfOpts:      &bruteforce.Options{CredentialStore: smallStore([]string{"Administrator", "admin"}, []string{"", "password"})},
			stopAtFirst: false,
			wantCreds:   []string{"Administrator:", "admin:password"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, svc := startFakeRDPServer(t, tc.opts)
			svc.SetTransportProtocol(tc.protocol)

			d, err := NewWithOptions(t.Context(), fastConfig(tc.stopAtFirst), tc.bfOpts)
			if err != nil {
				t.Fatalf("NewWithOptions(stopAtFirst=%v) error = %v, want nil", tc.stopAtFirst, err)
			}
			reports, err := d.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) error = %v, want nil", svc.GetNetworkEndpoint(), err)
			}
			if got := len(reports.GetDetectionReports()); got != 1 {
				t.Fatalf("len(Detect(%v).DetectionReports) = %d, want 1", svc.GetNetworkEndpoint(), got)
			}
			if got := reports.GetDetectionReports()[0].GetDetectionStatus(); got != detectionpb.DetectionStatus_VULNERABILITY_VERIFIED {
				t.Errorf("Detect(%v).DetectionStatus = %v, want %v", svc.GetNetworkEndpoint(), got, detectionpb.DetectionStatus_VULNERABILITY_VERIFIED)
			}
			gotCreds := extractFoundCredentials(reports)
			if diff := cmp.Diff(tc.wantCreds, gotCreds); diff != "" {
				t.Errorf("Detect(%v) credentials diff (-want +got):\n%s", svc.GetNetworkEndpoint(), diff)
			}
		})
	}
}

func TestDetect_NoAuthConcurrentRunsSingleUnauthenticatedCheck(t *testing.T) {
	var clientInfoCount atomic.Int32
	_, svc := startFakeRDPServer(t, fakerdp.Options{
		Mode: fakerdp.ModeNoAuthTLS,
		OnAttempt: func(_ string) {
			clientInfoCount.Add(1)
		},
	})

	d, err := NewWithOptions(t.Context(), fastConfigWithConcurrency(false, 5), nil)
	if err != nil {
		t.Fatalf("NewWithOptions(concurrency=5, stopAtFirst=false) error = %v, want nil", err)
	}
	reports, err := d.Detect(t.Context(), svc)
	if err != nil {
		t.Fatalf("Detect(%v) error = %v, want nil", svc.GetNetworkEndpoint(), err)
	}
	gotCreds := extractFoundCredentials(reports)
	if diff := cmp.Diff([]string{":"}, gotCreds); diff != "" {
		t.Errorf("Detect(%v) credentials diff (-want +got):\n%s", svc.GetNetworkEndpoint(), diff)
	}
	// Exactly 2 handshakes should occur: 1 negative-canary Fingerprint probe + 1 ("", "") check.
	if got, want := clientInfoCount.Load(), int32(2); got != want {
		t.Errorf("Detect(%v) total TLS ClientInfo handshakes = %d, want %d (1 probe + 1 unauthenticated check)", svc.GetNetworkEndpoint(), got, want)
	}
}

func TestDetect_NoFindingsAndFilters(t *testing.T) {
	tests := []struct {
		name        string
		opts        fakerdp.Options
		protocol    networkpb.TransportProtocol
		httpMethods []string
		clearPort   bool
	}{
		{
			name:     "when_password_is_strong_returns_no_findings",
			opts:     fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"admin": "S3cure!Random#2026"}},
			protocol: networkpb.TransportProtocol_TCP,
		},
		{
			name:     "when_xrdp_interactive_greeter_returns_no_findings",
			opts:     fakerdp.Options{Mode: fakerdp.ModeXrdpGreeter},
			protocol: networkpb.TransportProtocol_TCP,
		},
		{
			name:        "when_service_is_web_service_skips_without_findings",
			opts:        fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"admin": "password"}},
			protocol:    networkpb.TransportProtocol_TCP,
			httpMethods: []string{"GET"},
		},
		{
			name:     "when_transport_protocol_is_udp_skips_without_findings",
			opts:     fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"admin": "password"}},
			protocol: networkpb.TransportProtocol_UDP,
		},
		{
			name:      "when_endpoint_missing_port_skips_without_findings",
			opts:      fakerdp.Options{Mode: fakerdp.ModeCredSSP, ValidCreds: map[string]string{"admin": "password"}},
			protocol:  networkpb.TransportProtocol_TCP,
			clearPort: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, svc := startFakeRDPServer(t, tc.opts)
			svc.SetTransportProtocol(tc.protocol)
			if len(tc.httpMethods) > 0 {
				svc.SetSupportedHttpMethods(tc.httpMethods)
			}
			if tc.clearPort {
				svc.GetNetworkEndpoint().ClearPort()
			}
			d, err := NewWithOptions(t.Context(), fastConfig(true), &bruteforce.Options{
				CredentialStore: smallStore([]string{"admin"}, []string{"", "password"}),
			})
			if err != nil {
				t.Fatalf("NewWithOptions() error = %v, want nil", err)
			}
			reports, err := d.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect(%v) error = %v, want nil", svc, err)
			}
			if got := len(reports.GetDetectionReports()); got != 0 {
				t.Errorf("len(Detect(%v).DetectionReports) = %d, want 0", svc, got)
			}
		})
	}
}

func TestDetect_SkipsLockedAccountRemainingPasswords(t *testing.T) {
	var lockedAttempts atomic.Int32
	_, svc := startFakeRDPServer(t, fakerdp.Options{
		Mode:       fakerdp.ModeCredSSP,
		ErrorCodes: map[string]uint32{"locked": 0xc0000234},
		ValidCreds: map[string]string{"admin": "password"},
		OnAttempt: func(user string) {
			if user == "locked" {
				lockedAttempts.Add(1)
			}
		},
	})

	store := smallStore([]string{"locked", "admin"}, []string{"", "p1", "p2", "password"})
	d, err := NewWithOptions(t.Context(), fastConfig(true), &bruteforce.Options{CredentialStore: store})
	if err != nil {
		t.Fatalf("NewWithOptions() error = %v, want nil", err)
	}
	reports, err := d.Detect(t.Context(), svc)
	if err != nil {
		t.Fatalf("Detect(%v) error = %v, want nil", svc.GetNetworkEndpoint(), err)
	}
	if got := lockedAttempts.Load(); got != 1 {
		t.Errorf("Detect(%v) locked account attempts = %d, want 1", svc.GetNetworkEndpoint(), got)
	}
	gotCreds := extractFoundCredentials(reports)
	if diff := cmp.Diff([]string{"admin:password"}, gotCreds); diff != "" {
		t.Errorf("Detect(%v) credentials diff (-want +got):\n%s", svc.GetNetworkEndpoint(), diff)
	}
}

func TestDetect_StopsCleanlyOnConsecutiveTransportErrors(t *testing.T) {
	_, targetSvc := startFakeRDPServer(t, fakerdp.Options{
		Mode:       fakerdp.ModeCredSSP,
		ValidCreds: map[string]string{"admin": "other"},
	})
	targetAddr, err := netendpoint.ToURIAuthority(targetSvc.GetNetworkEndpoint())
	if err != nil {
		t.Fatalf("netendpoint.ToURIAuthority(%v) error = %v, want nil", targetSvc.GetNetworkEndpoint(), err)
	}

	var connCount atomic.Int32
	proxyAddr := startTrackedTCPListener(t, func(client net.Conn) {
		if connCount.Add(1) > 1 {
			return
		}
		up, err := net.Dial("tcp", targetAddr)
		if err != nil {
			return
		}
		defer up.Close()
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(up, client)
			_ = up.Close()
			close(done)
		}()
		_, _ = io.Copy(client, up)
		_ = client.Close()
		<-done
	})

	proxySvc := serviceFromAddr(t, proxyAddr)
	d, err := NewWithOptions(t.Context(), fastConfig(true), &bruteforce.Options{
		CredentialStore: smallStore([]string{"admin", "user", "root"}, []string{"p1", "p2", "p3"}),
	})
	if err != nil {
		t.Fatalf("NewWithOptions() error = %v, want nil", err)
	}
	reports, err := d.Detect(t.Context(), proxySvc)
	if err != nil {
		t.Fatalf("Detect(%v) error = %v, want nil", proxySvc.GetNetworkEndpoint(), err)
	}
	if got := len(reports.GetDetectionReports()); got != 0 {
		t.Errorf("len(Detect(%v).DetectionReports) = %d, want 0", proxySvc.GetNetworkEndpoint(), got)
	}
	if got, want := connCount.Load(), int32(1+maxConsecutiveTransportErrors); got != want {
		t.Errorf("Detect(%v) connection count = %d, want %d", proxySvc.GetNetworkEndpoint(), got, want)
	}
}

func TestWorker_SkippedCredentialsDoNotResetConsecutiveErrors(t *testing.T) {
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() failed: %v", err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()
	svc := serviceFromAddr(t, closedAddr)

	h := NewHandler(fastConfig(true))
	h.setMode(closedAddr, rdpclient.AuthModeCredSSP)
	h.markUserSkipped(closedAddr, "locked")
	w := h.NewWorker()
	defer w.Close()

	// Two real transport errors bring consecutiveErrors to 2.
	for i := range 2 {
		ok, err := w.TestCredential(t.Context(), svc, bruteforce.Credential{Username: "admin", Password: "p1"})
		if err != nil || ok {
			t.Fatalf("Worker.TestCredential(attempt=%d, \"admin\") = (%v, %v), want (false, nil)", i+1, ok, err)
		}
	}
	// Locally skipped attempts (empty username on CredSSP and already-skipped locked user) must not reset counter.
	if ok, err := w.TestCredential(t.Context(), svc, bruteforce.Credential{Username: "", Password: ""}); err != nil || ok {
		t.Fatalf("Worker.TestCredential(empty user) = (%v, %v), want (false, nil)", ok, err)
	}
	if ok, err := w.TestCredential(t.Context(), svc, bruteforce.Credential{Username: "locked", Password: "p2"}); err != nil || ok {
		t.Fatalf("Worker.TestCredential(skipped user \"locked\") = (%v, %v), want (false, nil)", ok, err)
	}
	// The very next real transport error must hit maxConsecutiveTransportErrors (3) and stop brute-forcing.
	if _, err := w.TestCredential(t.Context(), svc, bruteforce.Credential{Username: "admin", Password: "p3"}); !errors.Is(err, bruteforce.ErrStopBruteForce) {
		t.Errorf("Worker.TestCredential(3rd transport error after skips) = %v, want %v", err, bruteforce.ErrStopBruteForce)
	}
}

func TestHandler_ErrorPropagationAndEndpointSelection(t *testing.T) {
	h := NewHandler(fastConfig(true))
	invalidSvc := networkservicepb.NetworkService_builder{
		ServiceName:     "ms-wbt-server",
		NetworkEndpoint: &networkpb.NetworkEndpoint{},
	}.Build()

	t.Run("when_fingerprint_missing_address_returns_error", func(t *testing.T) {
		if _, err := h.Fingerprint(t.Context(), invalidSvc); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
			t.Errorf("Handler.Fingerprint(missingAddr) error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
		}
	})

	t.Run("when_fingerprint_context_canceled_returns_context_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := h.Fingerprint(ctx, invalidSvc); !errors.Is(err, context.Canceled) {
			t.Errorf("Handler.Fingerprint(canceledCtx) error = %v, want %v", err, context.Canceled)
		}
	})

	t.Run("when_test_credential_context_canceled_returns_context_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		cred := bruteforce.Credential{Username: "admin", Password: "password"}
		if _, err := h.TestCredential(ctx, invalidSvc, cred); !errors.Is(err, context.Canceled) {
			t.Errorf("Handler.TestCredential(canceledCtx) error = %v, want %v", err, context.Canceled)
		}
		w := h.NewWorker()
		defer w.Close()
		if _, err := w.TestCredential(ctx, invalidSvc, cred); !errors.Is(err, context.Canceled) {
			t.Errorf("Worker.TestCredential(canceledCtx) error = %v, want %v", err, context.Canceled)
		}
		if _, err := h.TestCredential(t.Context(), invalidSvc, cred); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
			t.Errorf("Handler.TestCredential(missingAddr) error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
		}
		portlessSvc := networkservicepb.NetworkService_builder{
			NetworkEndpoint: networkpb.NetworkEndpoint_builder{
				Type: networkpb.NetworkEndpoint_IP,
				IpAddress: networkpb.IpAddress_builder{
					Address:       "127.0.0.1",
					AddressFamily: networkpb.AddressFamily_IPV4,
				}.Build(),
			}.Build(),
		}.Build()
		if _, err := w.TestCredential(t.Context(), portlessSvc, cred); !errors.Is(err, bruteforce.ErrStopBruteForce) {
			t.Errorf("Worker.TestCredential(portlessSvc) error = %v, want %v", err, bruteforce.ErrStopBruteForce)
		}
	})

	t.Run("when_ip_and_hostname_present_prefers_ip_authority", func(t *testing.T) {
		svc := networkservicepb.NetworkService_builder{
			NetworkEndpoint: networkpb.NetworkEndpoint_builder{
				Type: networkpb.NetworkEndpoint_IP_HOSTNAME_PORT,
				Hostname: networkpb.Hostname_builder{
					Name: "nonexistent.invalid",
				}.Build(),
				IpAddress: networkpb.IpAddress_builder{
					Address:       "127.0.0.1",
					AddressFamily: networkpb.AddressFamily_IPV4,
				}.Build(),
				Port: networkpb.Port_builder{
					PortNumber: 3389,
				}.Build(),
			}.Build(),
		}.Build()
		addr, ok, err := resolveAddr(svc)
		if err != nil || !ok || addr != "127.0.0.1:3389" {
			t.Errorf("resolveAddr(IP_HOSTNAME_PORT) = (%q, %v, %v), want (\"127.0.0.1:3389\", true, nil)", addr, ok, err)
		}
	})

	t.Run("when_only_hostname_present_uses_hostname_authority", func(t *testing.T) {
		svc := networkservicepb.NetworkService_builder{
			NetworkEndpoint: networkpb.NetworkEndpoint_builder{
				Type: networkpb.NetworkEndpoint_HOSTNAME_PORT,
				Hostname: networkpb.Hostname_builder{
					Name: "rdp-host.example",
				}.Build(),
				Port: networkpb.Port_builder{
					PortNumber: 3389,
				}.Build(),
			}.Build(),
		}.Build()
		addr, ok, err := resolveAddr(svc)
		if err != nil || !ok || addr != "rdp-host.example:3389" {
			t.Errorf("resolveAddr(HOSTNAME_PORT) = (%q, %v, %v), want (\"rdp-host.example:3389\", true, nil)", addr, ok, err)
		}
	})

	t.Run("when_test_credential_called_without_prior_fingerprint_defaults_to_credssp", func(t *testing.T) {
		_, svc := startFakeRDPServer(t, fakerdp.Options{
			Mode:       fakerdp.ModeCredSSP,
			ValidCreds: map[string]string{"admin": "password"},
		})
		unprobed := NewHandler(fastConfig(true))
		cred := bruteforce.Credential{Username: "admin", Password: "password"}
		ok, err := unprobed.TestCredential(t.Context(), svc, cred)
		if err != nil || !ok {
			t.Errorf("Handler.TestCredential(%v) = (%v, %v), want (true, nil)", cred, ok, err)
		}
	})

	t.Run("when_set_mode_recalled_resets_skipped_users_and_noauth_checked", func(t *testing.T) {
		hReset := NewHandler(fastConfig(true))
		hReset.markUserSkipped("127.0.0.1:3389", "locked")
		if !hReset.claimNoAuthCheck("127.0.0.1:3389") {
			t.Fatalf("claimNoAuthCheck(\"127.0.0.1:3389\") first call = false, want true")
		}
		if !hReset.isUserSkipped("127.0.0.1:3389", "locked") {
			t.Fatalf("isUserSkipped(\"127.0.0.1:3389\", \"locked\") = false, want true")
		}
		hReset.setMode("127.0.0.1:3389", rdpclient.AuthModeNoAuth)
		if hReset.isUserSkipped("127.0.0.1:3389", "locked") {
			t.Errorf("isUserSkipped(\"127.0.0.1:3389\", \"locked\") after setMode = true, want false")
		}
		if !hReset.claimNoAuthCheck("127.0.0.1:3389") {
			t.Errorf("claimNoAuthCheck(\"127.0.0.1:3389\") after setMode = false, want true")
		}
	})

	t.Run("when_context_canceled_mid_flight_propagates_context_canceled", func(t *testing.T) {
		ctxFp, cancelFp := context.WithCancel(t.Context())
		addrFp := startTrackedTCPListener(t, func(_ net.Conn) {
			cancelFp()
		})
		if _, err := h.Fingerprint(ctxFp, serviceFromAddr(t, addrFp)); !errors.Is(err, context.Canceled) {
			t.Errorf("Handler.Fingerprint(midFlightCancel) = %v, want %v", err, context.Canceled)
		}

		ctxTc, cancelTc := context.WithCancel(t.Context())
		addrTc := startTrackedTCPListener(t, func(_ net.Conn) {
			cancelTc()
		})
		cred := bruteforce.Credential{Username: "admin", Password: "p"}
		if _, err := h.TestCredential(ctxTc, serviceFromAddr(t, addrTc), cred); !errors.Is(err, context.Canceled) {
			t.Errorf("Handler.TestCredential(midFlightCancel) = %v, want %v", err, context.Canceled)
		}
	})

	t.Run("when_server_returns_x224_neg_failure_during_test_credential_stops_brute_force", func(t *testing.T) {
		addrFail := startTrackedTCPListener(t, func(c net.Conn) {
			var buf [64]byte
			_, _ = c.Read(buf[:])
			var cc [19]byte
			cc[0], cc[3] = 3, 19
			cc[4], cc[5] = 14, 0xd0
			cc[11], cc[13] = 0x03, 8 // rdpNegFailure
			binary.LittleEndian.PutUint32(cc[15:19], 2)
			_, _ = c.Write(cc[:])
		})
		cred := bruteforce.Credential{Username: "admin", Password: "p"}
		_, err := h.TestCredential(t.Context(), serviceFromAddr(t, addrFail), cred)
		if !errors.Is(err, bruteforce.ErrStopBruteForce) {
			t.Errorf("Handler.TestCredential(%v, negFailure) = %v, want %v", cred, err, bruteforce.ErrStopBruteForce)
		}
	})

	t.Run("when_worker_encounters_valid_attempt_between_transport_errors_resets_counter", func(t *testing.T) {
		_, realSvc := startFakeRDPServer(t, fakerdp.Options{
			Mode:       fakerdp.ModeCredSSP,
			ValidCreds: map[string]string{"admin": "password"},
		})
		realAddr, err := netendpoint.ToURIAuthority(realSvc.GetNetworkEndpoint())
		if err != nil {
			t.Fatalf("netendpoint.ToURIAuthority(%v) error = %v, want nil", realSvc.GetNetworkEndpoint(), err)
		}

		var seq atomic.Int32
		proxyAddr := startTrackedTCPListener(t, func(client net.Conn) {
			n := seq.Add(1)
			if n == 2 || n == 3 || n == 5 || n == 6 {
				return
			}
			up, err := net.Dial("tcp", realAddr)
			if err != nil {
				return
			}
			defer up.Close()
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(up, client)
				_ = up.Close()
				close(done)
			}()
			_, _ = io.Copy(client, up)
			_ = client.Close()
			<-done
		})

		proxySvc := serviceFromAddr(t, proxyAddr)
		hWorker := NewHandler(fastConfig(true))
		fpOK, err := hWorker.Fingerprint(t.Context(), proxySvc)
		if err != nil || !fpOK {
			t.Fatalf("Handler.Fingerprint(%v) = (%v, %v), want (true, nil)", proxySvc.GetNetworkEndpoint(), fpOK, err)
		}
		w := hWorker.NewWorker()
		defer w.Close()

		wrongCred := bruteforce.Credential{Username: "admin", Password: "wrong"}
		for i := range 5 {
			ok, err := w.TestCredential(t.Context(), proxySvc, wrongCred)
			if err != nil || ok {
				t.Fatalf("Worker.TestCredential(iter=%d, %v) = (%v, %v), want (false, nil)", i+1, wrongCred, ok, err)
			}
		}
		validCred := bruteforce.Credential{Username: "admin", Password: "password"}
		ok, err := w.TestCredential(t.Context(), proxySvc, validCred)
		if err != nil || !ok {
			t.Errorf("Worker.TestCredential(%v) = (%v, %v), want (true, nil)", validCred, ok, err)
		}
	})
}

func TestNewWithOptions_PrependsEmptyPairWithoutMutatingCallerOptions(t *testing.T) {
	_, svc := startFakeRDPServer(t, fakerdp.Options{Mode: fakerdp.ModeNoAuthTLS})

	t.Run("when_empty_options_passed_detects_noauth_target", func(t *testing.T) {
		d, err := NewWithOptions(t.Context(), fastConfig(true), &bruteforce.Options{})
		if err != nil {
			t.Fatalf("NewWithOptions(&Options{}) error = %v, want nil", err)
		}
		reports, err := d.Detect(t.Context(), svc)
		if err != nil {
			t.Fatalf("Detect(%v) error = %v, want nil", svc.GetNetworkEndpoint(), err)
		}
		if diff := cmp.Diff([]string{":"}, extractFoundCredentials(reports)); diff != "" {
			t.Errorf("Detect(%v) credentials diff (-want +got):\n%s", svc.GetNetworkEndpoint(), diff)
		}
	})

	t.Run("when_custom_store_omits_blank_pair_detects_noauth_without_mutating_caller_opts", func(t *testing.T) {
		backing := make([]bruteforce.Credential, 1, 4)
		backing[0] = bruteforce.Credential{Username: "operator", Password: "secret"}
		callerOpts := &bruteforce.Options{
			CredentialStore:    smallStore([]string{"admin"}, []string{"password"}),
			DefaultCredentials: backing,
		}
		d, err := NewWithOptions(t.Context(), fastConfig(true), callerOpts)
		if err != nil {
			t.Fatalf("NewWithOptions(customStore) error = %v, want nil", err)
		}
		wantDefaults := []bruteforce.Credential{{Username: "operator", Password: "secret"}}
		if diff := cmp.Diff(wantDefaults, callerOpts.DefaultCredentials); diff != "" {
			t.Errorf("callerOpts.DefaultCredentials mutated (-want +got):\n%s", diff)
		}
		wantBacking := []bruteforce.Credential{
			{Username: "operator", Password: "secret"},
			{},
			{},
			{},
		}
		if diff := cmp.Diff(wantBacking, backing[:cap(backing)]); diff != "" {
			t.Errorf("callerOpts.DefaultCredentials backing array mutated (-want +got):\n%s", diff)
		}
		reports, err := d.Detect(t.Context(), svc)
		if err != nil {
			t.Fatalf("Detect(%v) error = %v, want nil", svc.GetNetworkEndpoint(), err)
		}
		if diff := cmp.Diff([]string{":"}, extractFoundCredentials(reports)); diff != "" {
			t.Errorf("Detect(%v) credentials diff (-want +got):\n%s", svc.GetNetworkEndpoint(), diff)
		}
	})
}

func TestNoAuth_TransientAndCancelRetryAndStop(t *testing.T) {
	_, realSvc := startFakeRDPServer(t, fakerdp.Options{Mode: fakerdp.ModeNoAuthTLS})
	realAddr, err := netendpoint.ToURIAuthority(realSvc.GetNetworkEndpoint())
	if err != nil {
		t.Fatalf("netendpoint.ToURIAuthority(%v) error = %v, want nil", realSvc.GetNetworkEndpoint(), err)
	}

	forwardToTarget := func(client net.Conn) {
		up, err := net.Dial("tcp", realAddr)
		if err != nil {
			return
		}
		defer up.Close()
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(up, client)
			_ = up.Close()
			close(done)
		}()
		_, _ = io.Copy(client, up)
		_ = client.Close()
		<-done
	}

	t.Run("handler_clears_noauth_check_on_context_cancel_and_transient_error", func(t *testing.T) {
		var (
			modeMu     sync.Mutex
			cancelFunc context.CancelFunc
			dropNext   bool
		)
		proxyAddr := startTrackedTCPListener(t, func(client net.Conn) {
			modeMu.Lock()
			cf := cancelFunc
			cancelFunc = nil
			drop := dropNext
			dropNext = false
			modeMu.Unlock()
			if cf != nil {
				cf()
				return
			}
			if drop {
				return
			}
			forwardToTarget(client)
		})
		proxySvc := serviceFromAddr(t, proxyAddr)
		h := NewHandler(fastConfig(true))
		fpOK, err := h.Fingerprint(t.Context(), proxySvc)
		if err != nil || !fpOK {
			t.Fatalf("Handler.Fingerprint(%v) = (%v, %v), want (true, nil)", proxySvc.GetNetworkEndpoint(), fpOK, err)
		}

		ctxCancel, cancel := context.WithCancel(t.Context())
		modeMu.Lock()
		cancelFunc = cancel
		modeMu.Unlock()
		if ok, err := h.TestCredential(ctxCancel, proxySvc, bruteforce.Credential{}); !errors.Is(err, context.Canceled) || ok {
			t.Fatalf("Handler.TestCredential(cancel) = (%v, %v), want (false, %v)", ok, err, context.Canceled)
		}

		modeMu.Lock()
		dropNext = true
		modeMu.Unlock()
		if ok, err := h.TestCredential(t.Context(), proxySvc, bruteforce.Credential{}); !errors.Is(err, rdpclient.ErrNotRDPService) || ok {
			t.Fatalf("Handler.TestCredential(transient drop) = (%v, %v), want (false, %v)", ok, err, rdpclient.ErrNotRDPService)
		}

		ok, err := h.TestCredential(t.Context(), proxySvc, bruteforce.Credential{})
		if err != nil || !ok {
			t.Errorf("Handler.TestCredential(retry after transient drop) = (%v, %v), want (true, nil)", ok, err)
		}
	})

	t.Run("detect_retries_transient_noauth_errors_and_reports_finding", func(t *testing.T) {
		var connCount atomic.Int32
		proxyAddr := startTrackedTCPListener(t, func(client net.Conn) {
			n := connCount.Add(1)
			// Connection 1 is Fingerprint; drop connections 2 and 3, succeed on connection 4.
			if n == 2 || n == 3 {
				return
			}
			forwardToTarget(client)
		})
		proxySvc := serviceFromAddr(t, proxyAddr)
		d, err := NewWithOptions(t.Context(), fastConfig(true), &bruteforce.Options{
			CredentialStore: smallStore([]string{"admin"}, []string{"password"}),
		})
		if err != nil {
			t.Fatalf("NewWithOptions() error = %v, want nil", err)
		}
		reports, err := d.Detect(t.Context(), proxySvc)
		if err != nil {
			t.Fatalf("Detect(%v) error = %v, want nil", proxySvc.GetNetworkEndpoint(), err)
		}
		if diff := cmp.Diff([]string{":"}, extractFoundCredentials(reports)); diff != "" {
			t.Errorf("Detect(%v) credentials diff (-want +got):\n%s", proxySvc.GetNetworkEndpoint(), diff)
		}
		if got, want := connCount.Load(), int32(4); got != want {
			t.Errorf("Detect(%v) connection count = %d, want %d (1 probe + 2 drops + 1 success)", proxySvc.GetNetworkEndpoint(), got, want)
		}
	})

	t.Run("worker_and_detect_stop_after_three_consecutive_noauth_transport_errors", func(t *testing.T) {
		var connCount atomic.Int32
		proxyAddr := startTrackedTCPListener(t, func(client net.Conn) {
			if connCount.Add(1) == 1 {
				forwardToTarget(client)
				return
			}
		})
		proxySvc := serviceFromAddr(t, proxyAddr)

		h := NewHandler(fastConfig(true))
		if fpOK, err := h.Fingerprint(t.Context(), proxySvc); err != nil || !fpOK {
			t.Fatalf("Handler.Fingerprint(%v) = (%v, %v), want (true, nil)", proxySvc.GetNetworkEndpoint(), fpOK, err)
		}
		w := h.NewWorker()
		defer w.Close()
		if ok, err := w.TestCredential(t.Context(), proxySvc, bruteforce.Credential{}); !errors.Is(err, bruteforce.ErrStopBruteForce) || ok {
			t.Errorf("Worker.TestCredential(3 consecutive NoAuth drops) = (%v, %v), want (false, %v)", ok, err, bruteforce.ErrStopBruteForce)
		}
		if got, want := connCount.Load(), int32(1+maxConsecutiveTransportErrors); got != want {
			t.Errorf("Worker.TestCredential connection count = %d, want %d", got, want)
		}

		// Reset counter and verify full Detect run also stops after 1 probe + 3 attempts.
		connCount.Store(0)
		d, err := NewWithOptions(t.Context(), fastConfig(true), &bruteforce.Options{
			CredentialStore: smallStore([]string{"admin"}, []string{"password"}),
		})
		if err != nil {
			t.Fatalf("NewWithOptions() error = %v, want nil", err)
		}
		reports, err := d.Detect(t.Context(), proxySvc)
		if err != nil {
			t.Fatalf("Detect(%v) error = %v, want nil", proxySvc.GetNetworkEndpoint(), err)
		}
		if got := len(reports.GetDetectionReports()); got != 0 {
			t.Errorf("len(Detect(%v).DetectionReports) = %d, want 0", proxySvc.GetNetworkEndpoint(), got)
		}
		if got, want := connCount.Load(), int32(1+maxConsecutiveTransportErrors); got != want {
			t.Errorf("Detect(%v) connection count = %d, want %d", proxySvc.GetNetworkEndpoint(), got, want)
		}
	})
}

func TestDetect_SkipsOversizedCredentialWithoutAbortingOrResettingErrors(t *testing.T) {
	_, realSvc := startFakeRDPServer(t, fakerdp.Options{
		Mode:       fakerdp.ModeCredSSP,
		ValidCreds: map[string]string{"admin": "password"},
	})
	oversizedUser := strings.Repeat("a", 32768)

	t.Run("detect_skips_oversized_entry_and_reports_subsequent_valid_credential", func(t *testing.T) {
		store := credentialstore.New()
		_ = store.AddUser(oversizedUser)
		_ = store.AddPasswordForUser(oversizedUser, "p1")
		_ = store.AddUser("admin")
		_ = store.AddPasswordForUser("admin", "password")

		d, err := NewWithOptions(t.Context(), fastConfig(true), &bruteforce.Options{CredentialStore: store})
		if err != nil {
			t.Fatalf("NewWithOptions() error = %v, want nil", err)
		}
		reports, err := d.Detect(t.Context(), realSvc)
		if err != nil {
			t.Fatalf("Detect(%v) error = %v, want nil", realSvc.GetNetworkEndpoint(), err)
		}
		if diff := cmp.Diff([]string{"admin:password"}, extractFoundCredentials(reports)); diff != "" {
			t.Errorf("Detect(%v) credentials diff (-want +got):\n%s", realSvc.GetNetworkEndpoint(), diff)
		}
	})

	t.Run("worker_oversized_entry_preserves_consecutive_error_counter", func(t *testing.T) {
		realAddr, err := netendpoint.ToURIAuthority(realSvc.GetNetworkEndpoint())
		if err != nil {
			t.Fatalf("netendpoint.ToURIAuthority(%v) error = %v, want nil", realSvc.GetNetworkEndpoint(), err)
		}
		var dropConns atomic.Bool
		proxyAddr := startTrackedTCPListener(t, func(client net.Conn) {
			if dropConns.Load() {
				return
			}
			up, err := net.Dial("tcp", realAddr)
			if err != nil {
				return
			}
			defer up.Close()
			done := make(chan struct{})
			go func() {
				_, _ = io.Copy(up, client)
				_ = up.Close()
				close(done)
			}()
			_, _ = io.Copy(client, up)
			_ = client.Close()
			<-done
		})
		proxySvc := serviceFromAddr(t, proxyAddr)
		h := NewHandler(fastConfig(true))
		if fpOK, err := h.Fingerprint(t.Context(), proxySvc); err != nil || !fpOK {
			t.Fatalf("Handler.Fingerprint(%v) = (%v, %v), want (true, nil)", proxySvc.GetNetworkEndpoint(), fpOK, err)
		}
		w := h.NewWorker()
		defer w.Close()

		// Accumulate 2 consecutive transport errors.
		dropConns.Store(true)
		for i := range 2 {
			if ok, err := w.TestCredential(t.Context(), proxySvc, bruteforce.Credential{Username: "admin", Password: "p1"}); err != nil || ok {
				t.Fatalf("Worker.TestCredential(drop=%d) = (%v, %v), want (false, nil)", i+1, ok, err)
			}
		}
		// Forward oversized credential to real server so Authenticate returns ErrInvalidCredential:
		// must skip without aborting AND without resetting consecutiveErrors.
		dropConns.Store(false)
		if ok, err := w.TestCredential(t.Context(), proxySvc, bruteforce.Credential{Username: oversizedUser, Password: "p1"}); err != nil || ok {
			t.Fatalf("Worker.TestCredential(oversizedUser) = (%v, %v), want (false, nil)", ok, err)
		}
		// Next transport error must be #3 -> ErrStopBruteForce.
		dropConns.Store(true)
		if _, err := w.TestCredential(t.Context(), proxySvc, bruteforce.Credential{Username: "admin", Password: "p2"}); !errors.Is(err, bruteforce.ErrStopBruteForce) {
			t.Errorf("Worker.TestCredential(3rd drop after oversized skip) = %v, want %v", err, bruteforce.ErrStopBruteForce)
		}
	})
}
