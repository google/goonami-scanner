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
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"

	drpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	spb "github.com/google/tsunami-security-scanner/proto/go/software_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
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
	if len(services) != 16 {
		t.Fatalf("SupportedServices() returned %d services, want 16", len(services))
	}

	gotMapping := make(map[string]string, len(services))
	for _, svc := range services {
		gotMapping[svc.ServiceName] = svc.TargetService
	}
	wantMapping := map[string]string{
		"cassandra":    "cassandra",
		"cvspserver":   "cvs",
		"dicom":        "dicom",
		"ftp":          "ftp",
		"microsoft-ds": "smb2",
		"mongod":       "mongodb",
		"mongodb":      "mongodb",
		"mqtt":         "mqtt",
		"ms-sql-s":     "mssql",
		"netbios-ssn":  "smb",
		"pop3":         "pop3",
		"redis":        "redis",
		"sip":          "sip",
		"telnet":       "telnet",
		"vnc":          "vnc",
		"winrm":        "winrm",
	}
	if diff := cmp.Diff(wantMapping, gotMapping); diff != "" {
		t.Errorf("SupportedServices() service-to-target mapping mismatch (-want +got):\n%s", diff)
	}

	testCases := []struct {
		name          string
		query         string
		wantOK        bool
		wantService   string
		wantTarget    string
		wantCredCount int
	}{
		{
			name:          "when_query_is_cassandra_returns_cassandra_with_default_creds",
			query:         "cassandra",
			wantOK:        true,
			wantService:   "cassandra",
			wantTarget:    "cassandra",
			wantCredCount: 1,
		},
		{
			name:          "when_query_is_cvspserver_returns_cvs",
			query:         "cvspserver",
			wantOK:        true,
			wantService:   "cvspserver",
			wantTarget:    "cvs",
			wantCredCount: 0,
		},
		{
			name:          "when_query_is_netbios_ssn_returns_smb",
			query:         "netbios-ssn",
			wantOK:        true,
			wantService:   "netbios-ssn",
			wantTarget:    "smb",
			wantCredCount: 0,
		},
		{
			name:          "when_query_is_microsoft_ds_returns_smb2",
			query:         "microsoft-ds",
			wantOK:        true,
			wantService:   "microsoft-ds",
			wantTarget:    "smb2",
			wantCredCount: 0,
		},
		{
			name:          "when_query_is_ms_sql_s_returns_mssql_with_default_creds",
			query:         "ms-sql-s",
			wantOK:        true,
			wantService:   "ms-sql-s",
			wantTarget:    "mssql",
			wantCredCount: 1,
		},
		{
			name:          "when_query_is_mongod_returns_mongodb_with_default_creds",
			query:         "mongod",
			wantOK:        true,
			wantService:   "mongod",
			wantTarget:    "mongodb",
			wantCredCount: 1,
		},
		{
			name:          "when_query_is_mongodb_returns_mongodb_with_default_creds",
			query:         "mongodb",
			wantOK:        true,
			wantService:   "mongodb",
			wantTarget:    "mongodb",
			wantCredCount: 1,
		},
		{
			name:          "when_query_is_cassandra_uppercase_returns_cassandra_with_default_creds",
			query:         "CASSANDRA",
			wantOK:        true,
			wantService:   "cassandra",
			wantTarget:    "cassandra",
			wantCredCount: 1,
		},
		{
			name:   "when_query_is_ssh_returns_false",
			query:  "ssh",
			wantOK: false,
		},
		{
			name:   "when_query_is_imap_returns_false",
			query:  "imap",
			wantOK: false,
		},
		{
			name:   "when_query_is_wordpress_returns_false",
			query:  "wordpress",
			wantOK: false,
		},
		{
			name:   "when_query_is_cvs_ncrack_module_name_returns_false",
			query:  "cvs",
			wantOK: false,
		},
		{
			name:   "when_query_is_smb_ncrack_module_name_returns_false",
			query:  "smb",
			wantOK: false,
		},
		{
			name:   "when_query_is_smb2_ncrack_module_name_returns_false",
			query:  "smb2",
			wantOK: false,
		},
		{
			name:   "when_query_is_mssql_ncrack_module_name_returns_false",
			query:  "mssql",
			wantOK: false,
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
			if spec.ServiceName != tc.wantService {
				t.Errorf("LookupService(%q).ServiceName = %q, want %q", tc.query, spec.ServiceName, tc.wantService)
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

func TestRegisteredDetectors(t *testing.T) {
	detectors, err := module.AllDetectors(t.Context(), config.Default())
	if err != nil {
		t.Fatalf("module.AllDetectors() unexpected error: %v", err)
	}

	registered := make(map[string]bool)
	for _, det := range detectors {
		registered[det.Name()] = true
	}

	wantRegistered := []string{
		"dt/wk/ncrack/cassandra",
		"dt/wk/ncrack/cvspserver",
		"dt/wk/ncrack/dicom",
		"dt/wk/ncrack/ftp",
		"dt/wk/ncrack/microsoft-ds",
		"dt/wk/ncrack/mongod",
		"dt/wk/ncrack/mongodb",
		"dt/wk/ncrack/mqtt",
		"dt/wk/ncrack/ms-sql-s",
		"dt/wk/ncrack/netbios-ssn",
		"dt/wk/ncrack/pop3",
		"dt/wk/ncrack/redis",
		"dt/wk/ncrack/sip",
		"dt/wk/ncrack/telnet",
		"dt/wk/ncrack/vnc",
		"dt/wk/ncrack/winrm",
	}
	for _, name := range wantRegistered {
		if !registered[name] {
			t.Errorf("module.AllDetectors() missing %q", name)
		}
	}

	wantAbsent := []string{
		"dt/wk/ncrack/cvs",
		"dt/wk/ncrack/smb",
		"dt/wk/ncrack/smb2",
		"dt/wk/ncrack/mssql",
		"dt/wk/ncrack/imap",
		"dt/wk/ncrack/ssh",
		"dt/wk/ncrack/wordpress",
	}
	for _, name := range wantAbsent {
		if registered[name] {
			t.Errorf("module.AllDetectors() unexpectedly registered %q", name)
		}
	}
}

func TestHandlerCreationAndMetadata(t *testing.T) {
	metadataCases := []struct {
		name        string
		serviceName string
		wantModule  string
		wantVulnID  string
		wantTitle   string
		wantDesc    string
	}{
		{
			name:        "when_service_is_ftp_returns_expected_metadata",
			serviceName: "ftp",
			wantModule:  "dt/wk/ncrack/ftp",
			wantVulnID:  "WEAK_CREDENTIALS_FOR_FTP",
			wantTitle:   "Weak 'ftp' service credential",
			wantDesc:    "Well known or weak credentials are detected for 'ftp' service.",
		},
		{
			name:        "when_service_is_cvspserver_returns_expected_metadata",
			serviceName: "cvspserver",
			wantModule:  "dt/wk/ncrack/cvspserver",
			wantVulnID:  "WEAK_CREDENTIALS_FOR_CVSPSERVER",
			wantTitle:   "Weak 'cvspserver' service credential",
			wantDesc:    "Well known or weak credentials are detected for 'cvspserver' service.",
		},
		{
			name:        "when_service_is_netbios_ssn_returns_expected_metadata",
			serviceName: "netbios-ssn",
			wantModule:  "dt/wk/ncrack/netbios-ssn",
			wantVulnID:  "WEAK_CREDENTIALS_FOR_NETBIOS-SSN",
			wantTitle:   "Weak 'netbios-ssn' service credential",
			wantDesc:    "Well known or weak credentials are detected for 'netbios-ssn' service.",
		},
		{
			name:        "when_service_is_microsoft_ds_returns_expected_metadata",
			serviceName: "microsoft-ds",
			wantModule:  "dt/wk/ncrack/microsoft-ds",
			wantVulnID:  "WEAK_CREDENTIALS_FOR_MICROSOFT-DS",
			wantTitle:   "Weak 'microsoft-ds' service credential",
			wantDesc:    "Well known or weak credentials are detected for 'microsoft-ds' service.",
		},
		{
			name:        "when_service_is_ms_sql_s_returns_expected_metadata",
			serviceName: "ms-sql-s",
			wantModule:  "dt/wk/ncrack/ms-sql-s",
			wantVulnID:  "WEAK_CREDENTIALS_FOR_MS-SQL-S",
			wantTitle:   "Weak 'ms-sql-s' service credential",
			wantDesc:    "Well known or weak credentials are detected for 'ms-sql-s' service.",
		},
		{
			name:        "when_service_is_mongod_returns_expected_metadata",
			serviceName: "mongod",
			wantModule:  "dt/wk/ncrack/mongod",
			wantVulnID:  "WEAK_CREDENTIALS_FOR_MONGOD",
			wantTitle:   "Weak 'mongod' service credential",
			wantDesc:    "Well known or weak credentials are detected for 'mongod' service.",
		},
		{
			name:        "when_service_is_mongodb_returns_expected_metadata",
			serviceName: "mongodb",
			wantModule:  "dt/wk/ncrack/mongodb",
			wantVulnID:  "WEAK_CREDENTIALS_FOR_MONGODB",
			wantTitle:   "Weak 'mongodb' service credential",
			wantDesc:    "Well known or weak credentials are detected for 'mongodb' service.",
		},
	}

	for _, tc := range metadataCases {
		t.Run(tc.name, func(t *testing.T) {
			h, err := NewHandler(config.Default(), tc.serviceName)
			if err != nil {
				t.Fatalf("NewHandler(%q) unexpected error: %v", tc.serviceName, err)
			}
			if got := h.Name(); got != tc.wantModule {
				t.Errorf("Handler(%q).Name() = %q, want %q", tc.serviceName, got, tc.wantModule)
			}
			vuln := h.Vulnerability()
			if vuln == nil {
				t.Fatalf("Handler(%q).Vulnerability() = nil, want non-nil", tc.serviceName)
			}
			if got := vuln.GetMainId().GetPublisher(); got != "GOOGLE" {
				t.Errorf("Handler(%q).Vulnerability().GetMainId().GetPublisher() = %q, want %q", tc.serviceName, got, "GOOGLE")
			}
			if got := vuln.GetMainId().GetValue(); got != tc.wantVulnID {
				t.Errorf("Handler(%q).Vulnerability().GetMainId().GetValue() = %q, want %q", tc.serviceName, got, tc.wantVulnID)
			}
			if got := vuln.GetSeverity(); got != vpb.Severity_CRITICAL {
				t.Errorf("Handler(%q).Vulnerability().GetSeverity() = %v, want %v", tc.serviceName, got, vpb.Severity_CRITICAL)
			}
			if got := vuln.GetTitle(); got != tc.wantTitle {
				t.Errorf("Handler(%q).Vulnerability().GetTitle() = %q, want %q", tc.serviceName, got, tc.wantTitle)
			}
			if got := vuln.GetDescription(); got != tc.wantDesc {
				t.Errorf("Handler(%q).Vulnerability().GetDescription() = %q, want %q", tc.serviceName, got, tc.wantDesc)
			}
			if got, want := vuln.GetRecommendation(), "Change the password of all affected users to a strong one."; got != want {
				t.Errorf("Handler(%q).Vulnerability().GetRecommendation() = %q, want %q", tc.serviceName, got, want)
			}
		})
	}

	t.Run("when_config_is_nil_returns_error", func(t *testing.T) {
		if _, err := NewHandler(nil, "ftp"); !errors.Is(err, bruteforce.ErrConfigNil) {
			t.Errorf("NewHandler(nil, \"ftp\") error = %v, want %v", err, bruteforce.ErrConfigNil)
		}
	})

	t.Run("when_client_is_nil_returns_error", func(t *testing.T) {
		if _, err := NewHandlerWithClient(nil, "ftp"); !errors.Is(err, ErrNilClient) {
			t.Errorf("NewHandlerWithClient(nil, \"ftp\") error = %v, want %v", err, ErrNilClient)
		}
	})

	t.Run("when_service_is_unsupported_returns_error", func(t *testing.T) {
		if _, err := NewHandler(config.Default(), "unsupported"); !errors.Is(err, ErrUnsupportedService) {
			t.Errorf("NewHandler(\"unsupported\") error = %v, want %v", err, ErrUnsupportedService)
		}
	})

	t.Run("when_service_is_excluded_returns_error", func(t *testing.T) {
		for _, svc := range []string{"imap", "ssh", "wordpress"} {
			if _, err := NewHandler(config.Default(), svc); !errors.Is(err, ErrUnsupportedService) {
				t.Errorf("NewHandler(%q) error = %v, want %v", svc, err, ErrUnsupportedService)
			}
		}
	})

	t.Run("when_service_is_ncrack_module_alias_mssql_returns_error", func(t *testing.T) {
		if _, err := NewHandler(config.Default(), "mssql"); !errors.Is(err, ErrUnsupportedService) {
			t.Errorf("NewHandler(\"mssql\") error = %v, want %v", err, ErrUnsupportedService)
		}
	})
}

func TestFingerprint(t *testing.T) {
	testCases := []struct {
		name             string
		serviceName      string
		excludedServices []string
		cancelCtx        bool
		modifyService    func(svc *nspb.NetworkService)
		wantMatch        bool
		wantErr          bool
	}{
		{
			name:        "when_context_canceled_returns_error",
			serviceName: "ftp",
			cancelCtx:   true,
			wantMatch:   false,
			wantErr:     true,
		},
		{
			name:        "when_protocol_is_udp_returns_false",
			serviceName: "ftp",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetTransportProtocol(npb.TransportProtocol_UDP)
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:             "when_service_is_excluded_returns_false",
			serviceName:      "ftp",
			excludedServices: []string{"ftp"},
			wantMatch:        false,
			wantErr:          false,
		},
		{
			name:             "when_target_module_is_excluded_for_netbios_ssn_returns_false",
			serviceName:      "netbios-ssn",
			excludedServices: []string{"smb"},
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("netbios-ssn")
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:             "when_service_name_is_excluded_for_netbios_ssn_returns_false",
			serviceName:      "netbios-ssn",
			excludedServices: []string{"netbios-ssn"},
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("netbios-ssn")
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:             "when_target_module_is_excluded_for_mongod_returns_false",
			serviceName:      "mongod",
			excludedServices: []string{"mongodb"},
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("mongod")
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:        "when_service_name_does_not_match_returns_false",
			serviceName: "telnet",
			wantMatch:   false,
			wantErr:     false,
		},
		{
			name:        "when_endpoint_is_invalid_returns_error",
			serviceName: "ftp",
			modifyService: func(svc *nspb.NetworkService) {
				svc.ClearNetworkEndpoint()
			},
			wantMatch: false,
			wantErr:   true,
		},
		{
			name:        "when_service_matches_by_service_name_returns_true",
			serviceName: "ftp",
			wantMatch:   true,
			wantErr:     false,
		},
		{
			name:        "when_service_matches_netbios_ssn_returns_true",
			serviceName: "netbios-ssn",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("netbios-ssn")
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:        "when_netbios_ssn_detector_sees_smb_service_name_returns_false",
			serviceName: "netbios-ssn",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("smb")
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:        "when_mongod_detector_sees_mongod_returns_true",
			serviceName: "mongod",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("mongod")
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:        "when_mongod_detector_sees_mongodb_returns_false",
			serviceName: "mongod",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("mongodb")
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:        "when_mongodb_detector_sees_mongodb_returns_true",
			serviceName: "mongodb",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("mongodb")
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:        "when_mongodb_detector_sees_mongod_returns_false",
			serviceName: "mongodb",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("mongod")
			},
			wantMatch: false,
			wantErr:   false,
		},
		{
			name:        "when_service_matches_by_software_name_returns_true",
			serviceName: "redis",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("")
				svc.SetSoftware(spb.Software_builder{Name: "Redis"}.Build())
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:        "when_web_service_matches_winrm_in_web_service_context_returns_true",
			serviceName: "winrm",
			modifyService: func(svc *nspb.NetworkService) {
				svc.SetServiceName("http")
				svc.SetSupportedHttpMethods([]string{"POST"})
				svc.SetServiceContext(nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						Software: spb.Software_builder{Name: "WinRM"}.Build(),
					}.Build(),
				}.Build())
			},
			wantMatch: true,
			wantErr:   false,
		},
		{
			name:        "when_web_service_is_generic_http_for_non_web_detector_returns_false",
			serviceName: "ftp",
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
			h, err := NewHandlerWithClient(fakeClient, tc.serviceName)
			if err != nil {
				t.Fatalf("NewHandlerWithClient(%q) unexpected error: %v", tc.serviceName, err)
			}

			svc := makeTestService(t, "ftp", 21, npb.TransportProtocol_TCP)
			if tc.modifyService != nil {
				tc.modifyService(svc)
			}

			ctx := t.Context()
			if tc.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			got, err := h.Fingerprint(ctx, netservice.FromProto(svc))
			if (err != nil) != tc.wantErr {
				t.Fatalf("Fingerprint() error = %v, wantErr %v", err, tc.wantErr)
			}
			if got != tc.wantMatch {
				t.Errorf("Fingerprint() = %v, want %v", got, tc.wantMatch)
			}
		})
	}

	t.Run("when_service_is_nil_returns_false", func(t *testing.T) {
		fakeClient := fakencrack.New(&ncrackclient.OutputNormal{}, nil)
		h, err := NewHandlerWithClient(fakeClient, "ftp")
		if err != nil {
			t.Fatalf("NewHandlerWithClient(\"ftp\") unexpected error: %v", err)
		}
		got, err := h.Fingerprint(t.Context(), nil)
		if err != nil {
			t.Fatalf("Fingerprint(nil) unexpected error: %v", err)
		}
		if got {
			t.Errorf("Fingerprint(nil) = true, want false")
		}
	})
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
						{Service: "ftp", Username: "root", Password: "toor"},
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
						{Service: "ftp", Username: "admin", Password: "password"},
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
			h, err := NewHandlerWithClient(fakeClient, "ftp")
			if err != nil {
				t.Fatalf("NewHandlerWithClient() unexpected error: %v", err)
			}
			worker := h.NewWorker()
			defer worker.Close()

			svc := makeTestService(t, "ftp", 21, npb.TransportProtocol_TCP)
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

			gotOK, err := worker.TestCredential(ctx, netservice.FromProto(svc), tc.cred)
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
		name              string
		detectorService   string
		serviceName       string
		wantTargetService string
		validUser         string
		validPass         string
		wantFindings      int
		wantVulnID        string
		wantUsers         []string
		wantPasswords     []string
	}{
		{
			name:              "when_vulnerable_default_credentials_for_redis_reports_finding",
			detectorService:   "redis",
			serviceName:       "redis",
			wantTargetService: "redis",
			validUser:         "default",
			validPass:         "",
			wantFindings:      1,
			wantVulnID:        "WEAK_CREDENTIALS_FOR_REDIS",
			wantUsers:         []string{"default", "admin"},
			wantPasswords:     []string{"", "admin"},
		},
		{
			name:              "when_vulnerable_default_credentials_for_ms_sql_s_invokes_mssql_and_reports_ms_sql_s_finding",
			detectorService:   "ms-sql-s",
			serviceName:       "ms-sql-s",
			wantTargetService: "mssql",
			validUser:         "sa",
			validPass:         "",
			wantFindings:      1,
			wantVulnID:        "WEAK_CREDENTIALS_FOR_MS-SQL-S",
			wantUsers:         []string{"sa", "admin"},
			wantPasswords:     []string{"", "admin"},
		},
		{
			name:              "when_vulnerable_default_credentials_for_mongod_invokes_mongodb_and_reports_mongod_finding",
			detectorService:   "mongod",
			serviceName:       "mongod",
			wantTargetService: "mongodb",
			validUser:         "myUserAdmin",
			validPass:         "",
			wantFindings:      1,
			wantVulnID:        "WEAK_CREDENTIALS_FOR_MONGOD",
			wantUsers:         []string{"myUserAdmin", "admin"},
			wantPasswords:     []string{"", "admin"},
		},
		{
			name:              "when_vulnerable_default_credentials_for_mongodb_invokes_mongodb_and_reports_mongodb_finding",
			detectorService:   "mongodb",
			serviceName:       "mongodb",
			wantTargetService: "mongodb",
			validUser:         "myUserAdmin",
			validPass:         "",
			wantFindings:      1,
			wantVulnID:        "WEAK_CREDENTIALS_FOR_MONGODB",
			wantUsers:         []string{"myUserAdmin", "admin"},
			wantPasswords:     []string{"", "admin"},
		},
		{
			name:              "when_vulnerable_store_credentials_for_ftp_reports_finding",
			detectorService:   "ftp",
			serviceName:       "ftp",
			wantTargetService: "ftp",
			validUser:         "admin",
			validPass:         "admin",
			wantFindings:      1,
			wantVulnID:        "WEAK_CREDENTIALS_FOR_FTP",
			wantUsers:         []string{"admin"},
			wantPasswords:     []string{"", "admin"},
		},
		{
			name:              "when_strong_credentials_configured_reports_no_findings",
			detectorService:   "ftp",
			serviceName:       "ftp",
			wantTargetService: "ftp",
			validUser:         "admin",
			validPass:         "unbruteforceable_9f8e7d6c5b4a3210",
			wantFindings:      0,
			wantUsers:         []string{"admin"},
			wantPasswords:     []string{"", "admin"},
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

			handler, err := NewHandlerWithClient(fakeClient, tc.detectorService)
			if err != nil {
				t.Fatalf("NewHandlerWithClient(%q) unexpected error: %v", tc.detectorService, err)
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
			reports, err := det.Detect(t.Context(), netservice.FromProto(svc))
			if err != nil {
				t.Fatalf("Detect() unexpected error: %v", err)
			}
			if len(gotReqs) != 1 {
				t.Fatalf("len(gotReqs) = %d, want 1", len(gotReqs))
			}
			if gotReqs[0].TargetService != tc.wantTargetService {
				t.Errorf("req.TargetService = %q, want %q", gotReqs[0].TargetService, tc.wantTargetService)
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
