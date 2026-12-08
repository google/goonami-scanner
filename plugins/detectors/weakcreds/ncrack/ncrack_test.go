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

package ncrack

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/common/bruteforce"
	ncrackclient "github.com/google/goonami-scanner/common/clients/ncrack"
	"github.com/google/goonami-scanner/common/credentialstore"
	"github.com/google/goonami-scanner/common/testfakes/fakencrack"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/net/netendpoint"

	drpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	spb "github.com/google/tsunami-security-scanner/proto/go/software_go_proto"
)

func makeTestService(t *testing.T, serviceName string, port uint32, protocol npb.TransportProtocol) *nspb.NetworkService {
	t.Helper()
	ep, err := netendpoint.WithPort(netendpoint.FromString("127.0.0.1"), port)
	if err != nil {
		t.Fatalf("netendpoint.WithPort() failed: %v", err)
	}
	return nspb.NetworkService_builder{
		NetworkEndpoint:   ep,
		ServiceName:       serviceName,
		TransportProtocol: protocol,
	}.Build()
}

func TestSupportedServicesAndLookup(t *testing.T) {
	services := SupportedServices()
	if len(services) != 18 {
		t.Fatalf("SupportedServices() returned %d services, want 18", len(services))
	}

	testCases := []struct {
		name          string
		query         string
		wantOK        bool
		wantTarget    string
		wantCredCount int
	}{
		{
			name:          "when_query_is_cassandra_returns_cassandra_with_default_creds",
			query:         "cassandra",
			wantOK:        true,
			wantTarget:    "cassandra",
			wantCredCount: 1,
		},
		{
			name:          "when_query_is_cvspserver_alias_returns_cvs",
			query:         "cvspserver",
			wantOK:        true,
			wantTarget:    "cvs",
			wantCredCount: 0,
		},
		{
			name:          "when_query_is_netbios_ssn_alias_returns_smb",
			query:         "netbios-ssn",
			wantOK:        true,
			wantTarget:    "smb",
			wantCredCount: 0,
		},
		{
			name:          "when_query_is_microsoft_ds_alias_returns_smb2",
			query:         "microsoft-ds",
			wantOK:        true,
			wantTarget:    "smb2",
			wantCredCount: 0,
		},
		{
			name:          "when_query_is_ms_sql_s_alias_returns_mssql_with_default_creds",
			query:         "ms-sql-s",
			wantOK:        true,
			wantTarget:    "mssql",
			wantCredCount: 1,
		},
		{
			name:          "when_query_is_mongod_alias_returns_mongodb_with_default_creds",
			query:         "mongod",
			wantOK:        true,
			wantTarget:    "mongodb",
			wantCredCount: 1,
		},
		{
			name:          "when_query_is_wordpress_uppercase_returns_wordpress_with_default_creds",
			query:         "WORDPRESS",
			wantOK:        true,
			wantTarget:    "wordpress",
			wantCredCount: 1,
		},
		{
			name:   "when_query_is_empty_returns_false",
			query:  "  ",
			wantOK: false,
		},
		{
			name:   "when_query_is_unknown_returns_false",
			query:  "unknown_service",
			wantOK: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			spec, ok := LookupService(tc.query)
			if ok != tc.wantOK {
				t.Fatalf("LookupService(%q) ok = %v, want %v", tc.query, ok, tc.wantOK)
			}
			if !tc.wantOK {
				return
			}
			if spec.TargetService != tc.wantTarget {
				t.Errorf("LookupService(%q).TargetService = %q, want %q", tc.query, spec.TargetService, tc.wantTarget)
			}
			if len(spec.DefaultCredentials) != tc.wantCredCount {
				t.Errorf("len(LookupService(%q).DefaultCredentials) = %d, want %d", tc.query, len(spec.DefaultCredentials), tc.wantCredCount)
			}
		})
	}
}

func TestHandlerCreationAndMetadata(t *testing.T) {
	t.Run("when_valid_service_returns_handler_with_expected_name_and_vulnerability", func(t *testing.T) {
		h, err := NewHandler(config.Default(), "ftp")
		if err != nil {
			t.Fatalf("NewHandler() unexpected error: %v", err)
		}
		if got := h.Name(); got != "dt/wk/ncrack/ftp" {
			t.Errorf("Name() = %q, want %q", got, "dt/wk/ncrack/ftp")
		}
		vuln := h.Vulnerability()
		if vuln == nil || vuln.GetMainId().GetValue() != "WEAK_CREDENTIALS_FOR_FTP" {
			t.Errorf("Vulnerability() = %v, want WEAK_CREDENTIALS_FOR_FTP", vuln)
		}
		if vuln.GetTitle() != "Weak 'ftp' service credential" {
			t.Errorf("Vulnerability().GetTitle() = %q, want %q", vuln.GetTitle(), "Weak 'ftp' service credential")
		}
	})

	t.Run("when_config_is_nil_returns_error", func(t *testing.T) {
		if _, err := NewHandler(nil, "ssh"); !errors.Is(err, bruteforce.ErrConfigNil) {
			t.Errorf("NewHandler(nil) error = %v, want %v", err, bruteforce.ErrConfigNil)
		}
	})

	t.Run("when_client_is_nil_returns_error", func(t *testing.T) {
		if _, err := NewHandlerWithClient(nil, "ssh"); !errors.Is(err, ErrNilClient) {
			t.Errorf("NewHandlerWithClient(nil) error = %v, want %v", err, ErrNilClient)
		}
	})

	t.Run("when_service_is_unsupported_returns_error", func(t *testing.T) {
		if _, err := NewHandler(config.Default(), "unsupported"); !errors.Is(err, ErrUnsupportedService) {
			t.Errorf("NewHandler(\"unsupported\") error = %v, want %v", err, ErrUnsupportedService)
		}
	})
}

func TestFingerprint(t *testing.T) {
	testCases := []struct {
		name             string
		targetService    string
		excludedServices []string
		cancelCtx        bool
		modifyService    func(svc *nspb.NetworkService)
		wantMatch        bool
		wantErr          bool
	}{
		{
			name:          "when_context_canceled_returns_error",
			targetService: "ssh",
			cancelCtx:     true,
			wantMatch:     false,
			wantErr:       true,
		},
		{
			name:          "when_protocol_is_udp_returns_false",
			targetService: "ssh",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetTransportProtocol(npb.TransportProtocol_UDP)
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:             "when_service_is_excluded_returns_false",
			targetService:    "ssh",
			excludedServices: []string{"ssh"},
			wantMatch:        false,
			wantErr:          false,
		},
		{
			name:          "when_service_name_does_not_match_returns_false",
			targetService: "ftp",
			wantMatch:     false,
			wantErr:       false,
		},
		{
			name:          "when_endpoint_is_invalid_returns_error",
			targetService: "ssh",
			modifyService: func(svc *nspb.NetworkService) {
				svc.ClearNetworkEndpoint()
			},
			wantMatch: false,
			wantErr:   true,
		},
		{
			name:          "when_service_matches_by_service_name_returns_true",
			targetService: "ssh",
			wantMatch:     true,
			wantErr:       false,
		},
		{
			name:          "when_service_matches_by_alias_netbios_ssn_returns_true",
			targetService: "smb",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("netbios-ssn")
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:          "when_service_matches_by_software_name_returns_true",
			targetService: "redis",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("")
				svc.SetSoftware(spb.Software_builder{Name: "Redis"}.Build())
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:          "when_web_service_matches_wordpress_in_web_service_context_returns_true",
			targetService: "wordpress",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("http")
				svc.SetSupportedHttpMethods([]string{"GET", "POST"})
				svc.SetServiceContext(nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						Software: spb.Software_builder{Name: "WordPress"}.Build(),
					}.Build(),
				}.Build())
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:          "when_web_service_is_generic_http_for_non_web_detector_returns_false",
			targetService: "ssh",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("http")
				svc.SetSupportedHttpMethods([]string{"GET"})
			},
			wantMatch: false,
			wantErr:   false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fakeClient := fakencrack.New(&ncrackclient.OutputNormal{}, nil).WithExcludedServices(tc.excludedServices...)
			h, err := NewHandlerWithClient(fakeClient, tc.targetService)
			if err != nil {
				t.Fatalf("NewHandlerWithClient() unexpected error: %v", err)
			}

			svc := makeTestService(t, "ssh", 22, npb.TransportProtocol_TCP)
			if tc.modifyService != nil {
				tc.modifyService(svc)
			}

			ctx := t.Context()
			if tc.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			got, err := h.Fingerprint(ctx, svc)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Fingerprint() error = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.wantMatch {
				t.Errorf("Fingerprint() = %v, want %v", got, tc.wantMatch)
			}
		})
	}
}

func TestTestCredential(t *testing.T) {
	testCases := []struct {
		name        string
		cred        bruteforce.Credential
		badEndpoint bool
		cancelCtx   bool
		withTLS     bool
		runFunc     fakencrack.RunFunc
		wantOK      bool
		wantErr     error
	}{
		{
			name:      "when_context_canceled_returns_error",
			cred:      bruteforce.Credential{Username: "root", Password: "toor"},
			cancelCtx: true,
			wantOK:    false,
			wantErr:   context.Canceled,
		},
		{
			name:        "when_endpoint_is_invalid_returns_error",
			cred:        bruteforce.Credential{Username: "root", Password: "toor"},
			badEndpoint: true,
			wantOK:      false,
			wantErr:     netendpoint.ErrEndpointMissingAddress,
		},
		{
			name: "when_ncrack_discovers_matching_credential_returns_true",
			cred: bruteforce.Credential{Username: "root", Password: "toor"},
			runFunc: func(ctx context.Context, req *ncrackclient.Request) (*ncrackclient.OutputNormal, error) {
				return &ncrackclient.OutputNormal{
					DiscoveredCredentials: []ncrackclient.DiscoveredCredential{
						{Service: "ssh", Username: "root", Password: "toor"},
					},
				}, nil
			},
			wantOK:  true,
			wantErr: nil,
		},
		{
			name: "when_ncrack_discovers_no_credentials_returns_false",
			cred: bruteforce.Credential{Username: "root", Password: "wrong"},
			runFunc: func(ctx context.Context, req *ncrackclient.Request) (*ncrackclient.OutputNormal, error) {
				return &ncrackclient.OutputNormal{}, nil
			},
			wantOK:  false,
			wantErr: nil,
		},
		{
			name: "when_ncrack_returns_execution_error_returns_error",
			cred: bruteforce.Credential{Username: "root", Password: "toor"},
			runFunc: func(ctx context.Context, req *ncrackclient.Request) (*ncrackclient.OutputNormal, error) {
				return nil, ncrackclient.ErrNcrackExecution
			},
			wantOK:  false,
			wantErr: ncrackclient.ErrNcrackExecution,
		},
		{
			name:    "when_service_has_tls_passes_ssl_true_to_ncrack",
			cred:    bruteforce.Credential{Username: "admin", Password: "password"},
			withTLS: true,
			runFunc: func(ctx context.Context, req *ncrackclient.Request) (*ncrackclient.OutputNormal, error) {
				if !req.SSL {
					return nil, errors.New("expected req.SSL to be true")
				}
				return &ncrackclient.OutputNormal{
					DiscoveredCredentials: []ncrackclient.DiscoveredCredential{
						{Service: "ssh", Username: "admin", Password: "password"},
					},
				}, nil
			},
			wantOK:  true,
			wantErr: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fakeClient := fakencrack.NewWithFunc(tc.runFunc)
			h, err := NewHandlerWithClient(fakeClient, "ssh")
			if err != nil {
				t.Fatalf("NewHandlerWithClient() unexpected error: %v", err)
			}
			worker := h.NewWorker()
			defer worker.Close()

			svc := makeTestService(t, "ssh", 22, npb.TransportProtocol_TCP)
			if tc.badEndpoint {
				svc.ClearNetworkEndpoint()
			}
			if tc.withTLS {
				svc.SetSupportedSslVersions([]string{"TLSv1.3"})
			}

			ctx := t.Context()
			if tc.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			gotOK, err := worker.TestCredential(ctx, svc, tc.cred)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("TestCredential() error = %v, want errors.Is(_, %v)", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatalf("TestCredential() unexpected error: %v", err)
			}
			if gotOK != tc.wantOK {
				t.Errorf("TestCredential() = %v, want %v", gotOK, tc.wantOK)
			}
		})
	}
}

func TestDetectorDetect(t *testing.T) {
	t.Run("when_new_for_service_called_validates_target_service", func(t *testing.T) {
		det, err := NewForService(t.Context(), config.Default(), "redis")
		if err != nil {
			t.Fatalf("NewForService(\"redis\") unexpected error: %v", err)
		}
		if det.Name() != "dt/wk/ncrack/redis" {
			t.Errorf("det.Name() = %q, want %q", det.Name(), "dt/wk/ncrack/redis")
		}
		if _, err := NewForService(t.Context(), config.Default(), "unknown"); !errors.Is(err, ErrUnsupportedService) {
			t.Errorf("NewForService(\"unknown\") error = %v, want %v", err, ErrUnsupportedService)
		}
	})

	testCases := []struct {
		name          string
		targetService string
		serviceName   string
		validUser     string
		validPass     string
		wantFindings  int
		wantVulnID    string
		wantUsers     []string
		wantPasswords []string
	}{
		{
			name:          "when_vulnerable_default_credentials_for_redis_reports_finding",
			targetService: "redis",
			serviceName:   "redis",
			validUser:     "default",
			validPass:     "",
			wantFindings:  1,
			wantVulnID:    "WEAK_CREDENTIALS_FOR_REDIS",
			wantUsers:     []string{"default", "admin"},
			wantPasswords: []string{"", "admin"},
		},
		{
			name:          "when_vulnerable_store_credentials_for_ftp_reports_finding",
			targetService: "ftp",
			serviceName:   "ftp",
			validUser:     "admin",
			validPass:     "admin",
			wantFindings:  1,
			wantVulnID:    "WEAK_CREDENTIALS_FOR_FTP",
			wantUsers:     []string{"admin"},
			wantPasswords: []string{"", "admin"},
		},
		{
			name:          "when_strong_credentials_configured_reports_no_findings",
			targetService: "ftp",
			serviceName:   "ftp",
			validUser:     "admin",
			validPass:     "unbruteforceable_9f8e7d6c5b4a3210",
			wantFindings:  0,
			wantUsers:     []string{"admin"},
			wantPasswords: []string{"", "admin"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var gotReqs []*ncrackclient.Request
			fakeClient := fakencrack.NewWithFunc(func(ctx context.Context, req *ncrackclient.Request) (*ncrackclient.OutputNormal, error) {
				gotReqs = append(gotReqs, req)
				var found []ncrackclient.DiscoveredCredential
				if slices.Contains(req.Usernames, tc.validUser) && slices.Contains(req.Passwords, tc.validPass) {
					found = append(found, ncrackclient.DiscoveredCredential{
						Service:  req.TargetService,
						Username: tc.validUser,
						Password: tc.validPass,
					})
				}
				return &ncrackclient.OutputNormal{DiscoveredCredentials: found}, nil
			})

			handler, err := NewHandlerWithClient(fakeClient, tc.targetService)
			if err != nil {
				t.Fatalf("NewHandlerWithClient() unexpected error: %v", err)
			}

			store := credentialstore.New()
			_ = store.AddUser("admin")
			store.AddMultiplePasswordsForUser("admin", []string{"", "admin"})

			det, err := NewWithHandler(t.Context(), config.Default(), handler, &bruteforce.Options{
				CredentialStore:    store,
				DefaultCredentials: handler.spec.DefaultCredentials,
			})
			if err != nil {
				t.Fatalf("NewWithHandler() unexpected error: %v", err)
			}

			svc := makeTestService(t, tc.serviceName, 6379, npb.TransportProtocol_TCP)
			reports, err := det.Detect(t.Context(), svc)
			if err != nil {
				t.Fatalf("Detect() unexpected error: %v", err)
			}
			if len(gotReqs) != 1 {
				t.Fatalf("len(gotReqs) = %d, want 1", len(gotReqs))
			}
			if diff := cmp.Diff(tc.wantUsers, gotReqs[0].Usernames); diff != "" {
				t.Errorf("req.Usernames mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tc.wantPasswords, gotReqs[0].Passwords); diff != "" {
				t.Errorf("req.Passwords mismatch (-want +got):\n%s", diff)
			}
			if got := len(reports.GetDetectionReports()); got != tc.wantFindings {
				t.Fatalf("len(DetectionReports) = %d, want %d", got, tc.wantFindings)
			}
			if tc.wantFindings > 0 {
				rep := reports.GetDetectionReports()[0]
				if rep.GetDetectionStatus() != drpb.DetectionStatus_VULNERABILITY_VERIFIED {
					t.Errorf("DetectionStatus = %v, want VULNERABILITY_VERIFIED", rep.GetDetectionStatus())
				}
				if gotID := rep.GetVulnerability().GetMainId().GetValue(); gotID != tc.wantVulnID {
					t.Errorf("Vulnerability MainId.Value = %q, want %q", gotID, tc.wantVulnID)
				}
			}
		})
	}
}
