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

package lxdmtlsbypass

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
)

type fakeLXDMode int

const (
	modeVulnerableChainLoop fakeLXDMode = iota
	modePatchedLeafOnly
	modeHardenedStandaloneUntrusted
	modeMisconfiguredAlwaysTrusted
	modeNonLXDServer
	modeInvalidLXDJSON
	modeHTTPNotFound
	modeFailOnSecondProbe
	modeRedirect
	modeOversizedBody
)

func startFakeLXDServer(t *testing.T, mode fakeLXDMode, redirectURL string, probeCount *atomic.Int32) (string, uint32) {
	t.Helper()

	srvCertDER, srvKey, err := generateEphemeralLeafCert()
	if err != nil {
		t.Fatalf("generateEphemeralLeafCert() unexpected error: %v", err)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		currentProbe := probeCount.Add(1)
		if r.URL.Path != "/1.0" || r.Header.Get("Accept") != "application/json" || r.Header.Get("User-Agent") != "TsunamiSecurityScanner" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if mode == modeRedirect {
			http.Redirect(w, r, redirectURL, http.StatusFound)
			return
		}
		if mode == modeOversizedBody {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			// Emit valid LXD JSON padded beyond the configured maxResponseBodyBytes cap.
			padding := strings.Repeat(" ", 4096)
			_, _ = w.Write([]byte(`{"type":"sync","status":"Success","status_code":200,"metadata":{"api_version":"1.0","auth":"untrusted"}}` + padding))
			return
		}
		if mode == modeHTTPNotFound || (mode == modeFailOnSecondProbe && currentProbe >= 2) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":        "sync",
				"status":      "Success",
				"status_code": 200,
				"metadata": map[string]any{
					"api_version": "1.0",
					"auth":        "trusted",
				},
			})
			return
		}
		if mode == modeNonLXDServer {
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("OK"))
			return
		}
		if mode == modeInvalidLXDJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":        "error",
				"status":      "Failure",
				"status_code": 200,
				"metadata": map[string]any{
					"api_version": "1.0",
					"auth":        "untrusted",
				},
			})
			return
		}

		trusted := false
		switch mode {
		case modeVulnerableChainLoop:
			// Vulnerable (*Daemon).Authenticate loops over all r.TLS.PeerCertificates.
			if r.TLS != nil {
				for _, cert := range r.TLS.PeerCertificates {
					if bytes.Equal(cert.Raw, srvCertDER) {
						trusted = true
						break
					}
				}
			}
		case modePatchedLeafOnly:
			// Patched (*Daemon).Authenticate inspects only r.TLS.PeerCertificates[0].
			if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
				if bytes.Equal(r.TLS.PeerCertificates[0].Raw, srvCertDER) {
					trusted = true
				}
			}
		case modeHardenedStandaloneUntrusted:
			trusted = false
		case modeMisconfiguredAlwaysTrusted:
			trusted = true
		}

		authState := "untrusted"
		if trusted {
			authState = "trusted"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"type":        "sync",
			"status":      "Success",
			"status_code": 200,
			"metadata": map[string]any{
				"api_version": "1.0",
				"auth":        authState,
			},
		})
	})

	ts := httptest.NewUnstartedServer(handler)
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{srvCertDER},
				PrivateKey:  srvKey,
			},
		},
		ClientAuth: tls.RequestClientCert,
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	host, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) unexpected error: %v", ts.Listener.Addr().String(), err)
	}
	port, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil {
		t.Fatalf("strconv.ParseUint(%q) unexpected error: %v", portStr, err)
	}
	return host, uint32(port)
}

func newNetworkService(host string, port uint32, transport netendpoint.TransportProtocol, serviceName string, sslVersions []string) *netservice.NetworkService {
	return netservice.New(netservice.Options{
		Endpoint: netendpoint.New(netendpoint.Options{
			Type:          netendpoint.EndpointTypeIPPort,
			IPAddress:     host,
			AddressFamily: netendpoint.AddressFamilyIPv4,
			Port:          port,
		}),
		TransportProtocol:    transport,
		ServiceName:          serviceName,
		SupportedSSLVersions: sslVersions,
	})
}

func TestNew(t *testing.T) {
	tests := []struct {
		name             string
		cfg              *config.Config
		wantErr          error
		wantTimeout      time.Duration
		wantMaxBodyBytes int
	}{
		{
			name:    "when_nil_config_returns_err_config_nil",
			cfg:     nil,
			wantErr: ErrConfigNil,
		},
		{
			name: "when_invalid_forbidden_path_regex_returns_error",
			cfg: config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Http: cpb.GlobalConfig_Http_builder{
						ForbiddenPaths: []string{"[unclosed"},
					}.Build(),
				}.Build(),
			}.Build()),
			wantErr: goohttp.ErrInvalidForbiddenPath,
		},
		{
			name:             "when_default_config_uses_proto_defaults",
			cfg:              config.Default(),
			wantTimeout:      10 * time.Second,
			wantMaxBodyBytes: maxResponseBodyLen,
		},
		{
			name: "when_performance_timeout_set_applies_timeout",
			cfg: config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(15),
					}.Build(),
				}.Build(),
			}.Build()),
			wantTimeout:      15 * time.Second,
			wantMaxBodyBytes: maxResponseBodyLen,
		},
		{
			name: "when_http_timeout_and_smaller_body_cap_set_applies_both",
			cfg: config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(15),
					}.Build(),
					Http: cpb.GlobalConfig_Http_builder{
						TimeoutPerRequestSeconds: proto.Int32(7),
						MaxResponseBodySizeBytes: proto.Int32(512),
					}.Build(),
				}.Build(),
			}.Build()),
			wantTimeout:      7 * time.Second,
			wantMaxBodyBytes: 512,
		},
		{
			name: "when_zero_timeout_falls_back_to_default_timeout",
			cfg: config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(0),
					}.Build(),
				}.Build(),
			}.Build()),
			wantTimeout:      defaultTimeout,
			wantMaxBodyBytes: maxResponseBodyLen,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			detector, err := New(t.Context(), tc.cfg)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("New(%v) error = %v, want %v", tc.name, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if detector == nil {
				t.Fatalf("New(%v) returned nil detector", tc.name)
			}
			if got := detector.Name(); got != moduleName {
				t.Errorf("detector.Name() = %q, want %q", got, moduleName)
			}
			mod := detector.(*Module)
			if mod.timeout != tc.wantTimeout {
				t.Errorf("New(%v) timeout = %v, want %v", tc.name, mod.timeout, tc.wantTimeout)
			}
			if mod.maxResponseBodyBytes != tc.wantMaxBodyBytes {
				t.Errorf("New(%v) maxResponseBodyBytes = %d, want %d", tc.name, mod.maxResponseBodyBytes, tc.wantMaxBodyBytes)
			}
		})
	}

	registered, err := module.AllDetectors(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("module.AllDetectors() unexpected error: %v", err)
	}
	found := false
	for _, d := range registered {
		if d.Name() == moduleName {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("module.AllDetectors() did not contain registered detector %q", moduleName)
	}
}

func TestAdvisories(t *testing.T) {
	m, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New(config.Default()) unexpected error: %v", err)
	}
	got := m.Advisories()
	if len(got) != 1 {
		t.Fatalf("Advisories() len = %d, want 1", len(got))
	}
	adv := got[0]
	wantMainID := finding.ID{
		Publisher: "GOOGLE",
		Value:     "LXD_INCUS_MTLS_CERT_CHAIN_AUTH_BYPASS",
	}
	if diff := cmp.Diff(wantMainID, adv.MainID()); diff != "" {
		t.Errorf("Advisories()[0].MainID() diff (-want +got):\n%s", diff)
	}
	wantRelated := []finding.ID{{Publisher: "CVE", Value: "CVE-2026-112816"}}
	if diff := cmp.Diff(wantRelated, adv.RelatedIDs()); diff != "" {
		t.Errorf("Advisories()[0].RelatedIDs() diff (-want +got):\n%s", diff)
	}
	if adv.Severity() != finding.SeverityCritical {
		t.Errorf("Advisories()[0].Severity() = %v, want %v", adv.Severity(), finding.SeverityCritical)
	}
	if !strings.Contains(adv.Description(), "<= 6.10.0") {
		t.Errorf("Advisories()[0].Description() = %q, want substring %q", adv.Description(), "<= 6.10.0")
	}
	if !strings.Contains(adv.Recommendation(), ">= 6.10.1") {
		t.Errorf("Advisories()[0].Recommendation() = %q, want substring %q", adv.Recommendation(), ">= 6.10.1")
	}
}

func TestDetect(t *testing.T) {
	var redirectTargetHits atomic.Int32
	redirectTarget := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(redirectTarget.Close)

	tests := []struct {
		name             string
		mode             fakeLXDMode
		transport        netendpoint.TransportProtocol
		serviceName      string
		sslVersions      []string
		maxBodySizeBytes int32
		wantFindings     int
		wantProbes       int32
	}{
		{
			name:         "vulnerable_lxd_cluster_accepts_appended_server_cert_in_chain",
			mode:         modeVulnerableChainLoop,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https-alt",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 1,
			wantProbes:   2,
		},
		{
			name:         "vulnerable_service_labeled_tcpwrapped_is_scanned",
			mode:         modeVulnerableChainLoop,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "tcpwrapped",
			sslVersions:  []string{"TLSv1.2"},
			wantFindings: 1,
			wantProbes:   2,
		},
		{
			name:         "vulnerable_service_with_arbitrary_service_name_is_scanned",
			mode:         modeVulnerableChainLoop,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "ssh",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 1,
			wantProbes:   2,
		},
		{
			name:         "vulnerable_service_with_unspecified_transport_is_scanned",
			mode:         modeVulnerableChainLoop,
			transport:    netendpoint.TransportProtocolUnspecified,
			serviceName:  "",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 1,
			wantProbes:   2,
		},
		{
			name:         "patched_incus_checks_only_leaf_certificate",
			mode:         modePatchedLeafOnly,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   2,
		},
		{
			name:         "hardened_standalone_server_cert_not_in_trust_store",
			mode:         modeHardenedStandaloneUntrusted,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   2,
		},
		{
			name:         "misconfigured_always_trusted_server_rejected_by_negative_control",
			mode:         modeMisconfiguredAlwaysTrusted,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   1,
		},
		{
			name:         "non_lxd_https_server_short_circuits_after_probe_one",
			mode:         modeNonLXDServer,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   1,
		},
		{
			name:         "invalid_lxd_json_metadata_short_circuits_after_probe_one",
			mode:         modeInvalidLXDJSON,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   1,
		},
		{
			name:         "http_not_found_status_short_circuits_after_probe_one",
			mode:         modeHTTPNotFound,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   1,
		},
		{
			name:         "second_probe_http_failure_returns_zero_findings",
			mode:         modeFailOnSecondProbe,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   2,
		},
		{
			name:         "http_302_redirect_is_refused_without_following",
			mode:         modeRedirect,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   1,
		},
		{
			name:             "oversized_response_body_is_rejected_without_finding",
			mode:             modeOversizedBody,
			transport:        netendpoint.TransportProtocolTCP,
			serviceName:      "https",
			sslVersions:      []string{"TLSv1.3"},
			maxBodySizeBytes: 256,
			wantFindings:     0,
			wantProbes:       1,
		},
		{
			name:         "non_tls_service_is_skipped",
			mode:         modeVulnerableChainLoop,
			transport:    netendpoint.TransportProtocolTCP,
			serviceName:  "http",
			sslVersions:  nil,
			wantFindings: 0,
			wantProbes:   0,
		},
		{
			name:         "udp_service_is_skipped",
			mode:         modeVulnerableChainLoop,
			transport:    netendpoint.TransportProtocolUDP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   0,
		},
		{
			name:         "sctp_service_is_skipped",
			mode:         modeVulnerableChainLoop,
			transport:    netendpoint.TransportProtocolSCTP,
			serviceName:  "https",
			sslVersions:  []string{"TLSv1.3"},
			wantFindings: 0,
			wantProbes:   0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var probeCount atomic.Int32
			host, port := startFakeLXDServer(t, tc.mode, redirectTarget.URL+"/1.0", &probeCount)
			svc := newNetworkService(host, port, tc.transport, tc.serviceName, tc.sslVersions)

			cfg := config.Default()
			if tc.maxBodySizeBytes > 0 {
				cfg = config.FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Http: cpb.GlobalConfig_Http_builder{
							MaxResponseBodySizeBytes: proto.Int32(tc.maxBodySizeBytes),
						}.Build(),
					}.Build(),
				}.Build())
			}

			rawDet, err := New(t.Context(), cfg)
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			det := rawDet.(*Module)
			det.timeout = 2 * time.Second

			if err := det.Detect(t.Context(), svc); err != nil {
				t.Fatalf("Detect(%q) unexpected error: %v", tc.name, err)
			}

			findings := svc.Vulnerabilities()
			if len(findings) != tc.wantFindings {
				t.Fatalf("Detect(%q) recorded %d findings, want %d", tc.name, len(findings), tc.wantFindings)
			}

			if gotProbes := probeCount.Load(); gotProbes != tc.wantProbes {
				t.Errorf("Detect(%q) probe count = %d, want %d", tc.name, gotProbes, tc.wantProbes)
			}

			if tc.wantFindings == 1 {
				got := findings[0]
				if got.Type != finding.VulnTypeVerified {
					t.Errorf("Detect(%q) finding.Type = %v, want %v", tc.name, got.Type, finding.VulnTypeVerified)
				}
				addr, err := svc.URIAuthority()
				if err != nil {
					t.Fatalf("svc.URIAuthority() unexpected error: %v", err)
				}
				want := buildVulnerability(addr)
				if diff := cmp.Diff(want.Proto(), got.Vulnerability.Proto(), protocmp.Transform()); diff != "" {
					t.Errorf("Detect(%q) vulnerability diff (-want +got):\n%s", tc.name, diff)
				}
			}
		})
	}

	if got := redirectTargetHits.Load(); got != 0 {
		t.Errorf("redirectTargetHits = %d, want 0 (redirects must not be followed)", got)
	}
}

func TestDetectPerRequestTimeout(t *testing.T) {
	tests := []struct {
		name          string
		stallOnProbe  int32
		wantMinProbes int32
	}{
		{
			name:          "when_probe_one_exceeds_per_request_timeout_returns_nil_and_no_findings",
			stallOnProbe:  1,
			wantMinProbes: 1,
		},
		{
			name:          "when_probe_two_exceeds_per_request_timeout_returns_nil_and_no_findings",
			stallOnProbe:  2,
			wantMinProbes: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srvCertDER, srvKey, err := generateEphemeralLeafCert()
			if err != nil {
				t.Fatalf("generateEphemeralLeafCert() unexpected error: %v", err)
			}

			release := make(chan struct{})
			t.Cleanup(func() { close(release) })

			var probeCount atomic.Int32
			ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := probeCount.Add(1)
				if n == tc.stallOnProbe {
					select {
					case <-r.Context().Done():
					case <-release:
					}
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"type":        "sync",
					"status":      "Success",
					"status_code": 200,
					"metadata": map[string]any{
						"api_version": "1.0",
						"auth":        "untrusted",
					},
				})
			}))
			ts.TLS = &tls.Config{
				Certificates: []tls.Certificate{
					{
						Certificate: [][]byte{srvCertDER},
						PrivateKey:  srvKey,
					},
				},
				ClientAuth: tls.RequestClientCert,
			}
			ts.StartTLS()
			t.Cleanup(ts.Close)

			host, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
			if err != nil {
				t.Fatalf("net.SplitHostPort(%q) unexpected error: %v", ts.Listener.Addr().String(), err)
			}
			port, err := strconv.ParseUint(portStr, 10, 32)
			if err != nil {
				t.Fatalf("strconv.ParseUint(%q) unexpected error: %v", portStr, err)
			}

			rawDet, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}
			det := rawDet.(*Module)
			det.timeout = 100 * time.Millisecond

			svc := newNetworkService(host, uint32(port), netendpoint.TransportProtocolTCP, "https", []string{"TLSv1.3"})
			if err := det.Detect(t.Context(), svc); err != nil {
				t.Fatalf("Detect(%q) error = %v, want nil on per-request timeout", tc.name, err)
			}
			if len(svc.Vulnerabilities()) != 0 {
				t.Errorf("Detect(%q) recorded %d findings, want 0", tc.name, len(svc.Vulnerabilities()))
			}
			if got := probeCount.Load(); got < tc.wantMinProbes {
				t.Errorf("Detect(%q) probe count = %d, want >= %d", tc.name, got, tc.wantMinProbes)
			}
		})
	}
}

func TestExtractLeafCertDER(t *testing.T) {
	validDER, _, err := generateEphemeralLeafCert()
	if err != nil {
		t.Fatalf("generateEphemeralLeafCert() unexpected error: %v", err)
	}
	validCert, err := x509.ParseCertificate(validDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() unexpected error: %v", err)
	}

	tests := []struct {
		name    string
		state   tls.ConnectionState
		wantDER []byte
		wantErr bool
	}{
		{
			name:    "when_peer_certificates_nil_returns_error",
			state:   tls.ConnectionState{PeerCertificates: nil},
			wantErr: true,
		},
		{
			name:    "when_peer_certificates_empty_returns_error",
			state:   tls.ConnectionState{PeerCertificates: []*x509.Certificate{}},
			wantErr: true,
		},
		{
			name:    "when_first_peer_certificate_nil_returns_error",
			state:   tls.ConnectionState{PeerCertificates: []*x509.Certificate{nil}},
			wantErr: true,
		},
		{
			name:    "when_first_peer_certificate_raw_empty_returns_error",
			state:   tls.ConnectionState{PeerCertificates: []*x509.Certificate{{}}},
			wantErr: true,
		},
		{
			name:    "when_valid_peer_certificate_returns_cloned_der",
			state:   tls.ConnectionState{PeerCertificates: []*x509.Certificate{validCert}},
			wantDER: validDER,
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := extractLeafCertDER(tc.state)
			if (err != nil) != tc.wantErr {
				t.Fatalf("extractLeafCertDER(%q) error = %v, wantErr = %v", tc.name, err, tc.wantErr)
			}
			if !tc.wantErr && !bytes.Equal(got, tc.wantDER) {
				t.Errorf("extractLeafCertDER(%q) returned %d bytes, want exact %d-byte DER", tc.name, len(got), len(tc.wantDER))
			}
		})
	}
}

func TestDetectEmptyPeerCertificates(t *testing.T) {
	rawDet, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	det := rawDet.(*Module)
	det.timeout = time.Second

	var dialCalls atomic.Int32
	det.dialTLS = func(reqCtx, dialCtx context.Context, network, addr string, tlsCfg *tls.Config) (net.Conn, tls.ConnectionState, error) {
		dialCalls.Add(1)
		c1, c2 := net.Pipe()
		t.Cleanup(func() {
			_ = c1.Close()
			_ = c2.Close()
		})
		return c1, tls.ConnectionState{}, nil
	}

	svc := newNetworkService("127.0.0.1", 8443, netendpoint.TransportProtocolTCP, "https", []string{"TLSv1.3"})
	if err := det.Detect(t.Context(), svc); err != nil {
		t.Fatalf("Detect() with empty PeerCertificates error = %v, want nil", err)
	}
	if len(svc.Vulnerabilities()) != 0 {
		t.Errorf("Detect() with empty PeerCertificates recorded %d findings, want 0", len(svc.Vulnerabilities()))
	}
	if got := dialCalls.Load(); got != 1 {
		t.Errorf("Detect() dialCalls = %d, want 1", got)
	}
}

func TestDetectForbiddenPath(t *testing.T) {
	var probeCount atomic.Int32
	host, port := startFakeLXDServer(t, modeVulnerableChainLoop, "", &probeCount)

	cfg := config.FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Http: cpb.GlobalConfig_Http_builder{
				ForbiddenPaths: []string{`^/1\.0$`},
			}.Build(),
		}.Build(),
	}.Build())

	det, err := New(t.Context(), cfg)
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}

	svc := newNetworkService(host, port, netendpoint.TransportProtocolTCP, "https", []string{"TLSv1.3"})
	if err := det.Detect(t.Context(), svc); err != nil {
		t.Fatalf("Detect() with forbidden path error = %v, want nil", err)
	}
	if len(svc.Vulnerabilities()) != 0 {
		t.Errorf("Detect() with forbidden path recorded %d findings, want 0", len(svc.Vulnerabilities()))
	}
	if got := probeCount.Load(); got != 0 {
		t.Errorf("Detect() with forbidden path probeCount = %d, want 0", got)
	}
}

func TestGenerateEphemeralLeafCert(t *testing.T) {
	certDER, privKey, err := generateEphemeralLeafCert()
	if err != nil {
		t.Fatalf("generateEphemeralLeafCert() unexpected error: %v", err)
	}
	if privKey == nil {
		t.Fatal("generateEphemeralLeafCert() returned nil private key")
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() unexpected error: %v", err)
	}
	if cert.SerialNumber.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("cert.SerialNumber = %v, want 1", cert.SerialNumber)
	}
	if cert.Subject.CommonName != "tsunami-ephemeral-probe" {
		t.Errorf("cert.Subject.CommonName = %q, want %q", cert.Subject.CommonName, "tsunami-ephemeral-probe")
	}
	if cert.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Errorf("cert.KeyUsage = %v, want %v", cert.KeyUsage, x509.KeyUsageDigitalSignature)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Errorf("cert.ExtKeyUsage = %v, want [ExtKeyUsageClientAuth]", cert.ExtKeyUsage)
	}
	if !cert.BasicConstraintsValid {
		t.Error("cert.BasicConstraintsValid = false, want true")
	}
	now := time.Now()
	if !cert.NotBefore.Before(now) {
		t.Errorf("cert.NotBefore = %v, want before %v", cert.NotBefore, now)
	}
	if !cert.NotAfter.After(now) {
		t.Errorf("cert.NotAfter = %v, want after %v", cert.NotAfter, now)
	}
}

func TestIsValidLXDResponse(t *testing.T) {
	tests := []struct {
		name string
		resp *lxdAPIResponse
		want bool
	}{
		{
			name: "when_response_is_nil_returns_false",
			resp: nil,
			want: false,
		},
		{
			name: "when_sync_200_v1_response_returns_true",
			resp: &lxdAPIResponse{
				Type:       "sync",
				StatusCode: http.StatusOK,
				Metadata:   lxdAPIMetadata{APIVersion: "1.0"},
			},
			want: true,
		},
		{
			name: "when_type_is_not_sync_returns_false",
			resp: &lxdAPIResponse{
				Type:       "error",
				StatusCode: http.StatusOK,
				Metadata:   lxdAPIMetadata{APIVersion: "1.0"},
			},
			want: false,
		},
		{
			name: "when_status_code_is_not_200_returns_false",
			resp: &lxdAPIResponse{
				Type:       "sync",
				StatusCode: http.StatusForbidden,
				Metadata:   lxdAPIMetadata{APIVersion: "1.0"},
			},
			want: false,
		},
		{
			name: "when_api_version_is_not_1_0_returns_false",
			resp: &lxdAPIResponse{
				Type:       "sync",
				StatusCode: http.StatusOK,
				Metadata:   lxdAPIMetadata{APIVersion: "2.0"},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isValidLXDResponse(tc.resp); got != tc.want {
				t.Errorf("isValidLXDResponse(%q) = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestDetectInvalidInputs(t *testing.T) {
	tests := []struct {
		name      string
		svc       *netservice.NetworkService
		cancelCtx bool
		wantErr   error
	}{
		{
			name:    "when_service_is_nil_returns_nil",
			svc:     nil,
			wantErr: nil,
		},
		{
			name: "when_context_is_canceled_returns_context_canceled",
			svc: netservice.New(netservice.Options{
				TransportProtocol:    netendpoint.TransportProtocolTCP,
				SupportedSSLVersions: []string{"TLSv1.3"},
			}),
			cancelCtx: true,
			wantErr:   context.Canceled,
		},
		{
			name: "when_endpoint_is_missing_address_returns_error",
			svc: netservice.New(netservice.Options{
				TransportProtocol:    netendpoint.TransportProtocolTCP,
				SupportedSSLVersions: []string{"TLSv1.3"},
			}),
			wantErr: netendpoint.ErrEndpointMissingAddress,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tc.cancelCtx {
				cancel()
			}

			det, err := New(t.Context(), config.Default())
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}

			err = det.Detect(ctx, tc.svc)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Detect(%q) error = %v, want %v", tc.name, err, tc.wantErr)
			}
			if len(tc.svc.Vulnerabilities()) != 0 {
				t.Errorf("Detect(%q) recorded unexpected findings: %v", tc.name, tc.svc.Vulnerabilities())
			}
		})
	}
}

func TestDetectPlainTCPFailsTLSHandshake(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() unexpected error: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_, _ = conn.Write([]byte("NOT_TLS\r\n"))
			_ = conn.Close()
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort() unexpected error: %v", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil {
		t.Fatalf("strconv.ParseUint() unexpected error: %v", err)
	}

	rawDet, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	det := rawDet.(*Module)
	det.timeout = 500 * time.Millisecond

	svc := newNetworkService(host, uint32(port), netendpoint.TransportProtocolTCP, "https", []string{"TLSv1.3"})
	if err := det.Detect(t.Context(), svc); err != nil {
		t.Fatalf("Detect() unexpected error: %v", err)
	}
	if len(svc.Vulnerabilities()) != 0 {
		t.Fatalf("Detect() recorded %d findings, want 0", len(svc.Vulnerabilities()))
	}
}

func TestDetectClosedPortDialFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() unexpected error: %v", err)
	}
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort() unexpected error: %v", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil {
		t.Fatalf("strconv.ParseUint() unexpected error: %v", err)
	}
	_ = ln.Close()

	rawDet, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	det := rawDet.(*Module)
	det.timeout = 500 * time.Millisecond

	svc := newNetworkService(host, uint32(port), netendpoint.TransportProtocolTCP, "https", []string{"TLSv1.3"})
	if err := det.Detect(t.Context(), svc); err != nil {
		t.Fatalf("Detect() unexpected error: %v", err)
	}
	if len(svc.Vulnerabilities()) != 0 {
		t.Fatalf("Detect() recorded %d findings, want 0", len(svc.Vulnerabilities()))
	}
}

func TestDetectContextCanceledDuringProbeOne(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen() unexpected error: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			cancel()
			_ = conn.Close()
		}
	}()

	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort() unexpected error: %v", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil {
		t.Fatalf("strconv.ParseUint() unexpected error: %v", err)
	}

	rawDet, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	det := rawDet.(*Module)
	det.timeout = 500 * time.Millisecond

	svc := newNetworkService(host, uint32(port), netendpoint.TransportProtocolTCP, "https", []string{"TLSv1.3"})
	if err := det.Detect(ctx, svc); !errors.Is(err, context.Canceled) {
		t.Fatalf("Detect() with context canceled during Probe 1 error = %v, want %v", err, context.Canceled)
	}
}

func TestDetectContextCanceledDuringProbeTwo(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	srvCertDER, srvKey, err := generateEphemeralLeafCert()
	if err != nil {
		t.Fatalf("generateEphemeralLeafCert() unexpected error: %v", err)
	}
	var reqCount atomic.Int32
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reqCount.Add(1) == 1 {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"type":        "sync",
				"status":      "Success",
				"status_code": 200,
				"metadata": map[string]any{
					"api_version": "1.0",
					"auth":        "untrusted",
				},
			})
			return
		}
		cancel()
		http.Error(w, "canceled", http.StatusInternalServerError)
	}))
	ts.TLS = &tls.Config{
		Certificates: []tls.Certificate{
			{
				Certificate: [][]byte{srvCertDER},
				PrivateKey:  srvKey,
			},
		},
		ClientAuth: tls.RequestClientCert,
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)

	host, portStr, err := net.SplitHostPort(ts.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort() unexpected error: %v", err)
	}
	port, err := strconv.ParseUint(portStr, 10, 32)
	if err != nil {
		t.Fatalf("strconv.ParseUint() unexpected error: %v", err)
	}

	rawDet, err := New(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("New() unexpected error: %v", err)
	}
	det := rawDet.(*Module)
	det.timeout = 500 * time.Millisecond

	svc := newNetworkService(host, uint32(port), netendpoint.TransportProtocolTCP, "https", []string{"TLSv1.3"})
	if err := det.Detect(ctx, svc); !errors.Is(err, context.Canceled) {
		t.Fatalf("Detect() with context canceled during Probe 2 error = %v, want %v", err, context.Canceled)
	}
}
