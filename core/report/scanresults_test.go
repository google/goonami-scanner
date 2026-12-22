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

package report

import (
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/testing/protocmp"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	durationpb "google.golang.org/protobuf/types/known/durationpb"
	timestamppb "google.golang.org/protobuf/types/known/timestamppb"
)

func TestScanStatusMapping(t *testing.T) {
	tests := []struct {
		name   string
		status ScanStatus
		wantPB srpb.ScanStatus
	}{
		{
			name:   "when_unknown_maps_to_unspecified",
			status: ScanStatusUnknown,
			wantPB: srpb.ScanStatus_SCAN_STATUS_UNSPECIFIED,
		},
		{
			name:   "when_succeeded_maps_to_succeeded",
			status: ScanStatusSucceeded,
			wantPB: srpb.ScanStatus_SUCCEEDED,
		},
		{
			name:   "when_partially_succeeded_maps_to_partially_succeeded",
			status: ScanStatusPartiallySucceeded,
			wantPB: srpb.ScanStatus_PARTIALLY_SUCCEEDED,
		},
		{
			name:   "when_failed_maps_to_failed",
			status: ScanStatusFailed,
			wantPB: srpb.ScanStatus_FAILED,
		},
		{
			name:   "when_cancelled_maps_to_cancelled",
			status: ScanStatusCancelled,
			wantPB: srpb.ScanStatus_CANCELLED,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.status.ToProto(); got != tc.wantPB {
				t.Errorf("ScanStatus.ToProto() = %v, want %v", got, tc.wantPB)
			}
			if got := ScanStatusFromProto(tc.wantPB); got != tc.status {
				t.Errorf("ScanStatusFromProto(%v) = %v, want %v", tc.wantPB, got, tc.status)
			}
		})
	}
}

func TestScanResultsRoundTrip(t *testing.T) {
	start := time.Date(2026, 12, 18, 16, 0, 0, 0, time.UTC)
	dur := 3 * time.Second
	ep := testEndpoint("example.com", 8080)
	svc := testService("example.com", 8080, "http")
	vuln := finding.NewVulnerability(finding.VulnerabilityOptions{Title: "Exposed Admin"}).Proto()
	targetInfo := rpb.TargetInfo_builder{
		NetworkEndpoints: []*npb.NetworkEndpoint{ep.Proto()},
	}.Build()

	detVerified := DetectionFromProto(dpb.DetectionReport_builder{
		TargetInfo:         targetInfo,
		NetworkService:     svc.Proto(),
		DetectionTimestamp: timestamppb.New(start),
		DetectionStatus:    dpb.DetectionStatus_VULNERABILITY_VERIFIED,
		Vulnerability:      vuln,
	}.Build())
	detSafe := DetectionFromProto(dpb.DetectionReport_builder{
		TargetInfo:         targetInfo,
		NetworkService:     svc.Proto(),
		DetectionTimestamp: timestamppb.New(start),
		DetectionStatus:    dpb.DetectionStatus_SAFE,
		Vulnerability:      finding.NewVulnerability(finding.VulnerabilityOptions{Title: "Safe"}).Proto(),
	}.Build())

	results := NewScanResults(ScanResultsOptions{
		Status:         ScanStatusSucceeded,
		StatusMessage:  "ok",
		TargetAlive:    true,
		StartTimestamp: start,
		Duration:       dur,
		TargetInfo:     targetInfo,
		Services:       []*netservice.NetworkService{svc, nil},
		Detections:     []*Detection{detVerified, nil, detSafe},
	})
	if results.Status() != ScanStatusSucceeded || results.StatusMessage() != "ok" ||
		!results.TargetAlive() || !results.StartTimestamp().Equal(start) || results.Duration() != dur {
		t.Errorf("ScanResults metadata accessors mismatch: (%v, %q, %v, %v, %v)",
			results.Status(), results.StatusMessage(), results.TargetAlive(), results.StartTimestamp(), results.Duration())
	}
	if len(results.Detections()) != 2 {
		t.Errorf("len(results.Detections()) = %d, want 2 (nil entries filtered)", len(results.Detections()))
	}
	if got := len(results.TargetInfo().GetNetworkEndpoints()); got != 1 {
		t.Errorf("len(results.TargetInfo().GetNetworkEndpoints()) = %d, want 1", got)
	}
	gotServices := results.Services()
	if len(gotServices) != 1 {
		t.Fatalf("len(results.Services()) = %d, want 1", len(gotServices))
	}
	gotServices[0].SetWebIdentity("mutated", nil, "")

	wantProto := srpb.ScanResults_builder{
		ScanStatus:         srpb.ScanStatus_SUCCEEDED,
		StatusMessage:      "ok",
		ScanStartTimestamp: timestamppb.New(start),
		ScanDuration:       durationpb.New(dur),
		TargetAlive:        true,
		ScanFindings: []*srpb.ScanFinding{
			srpb.ScanFinding_builder{
				TargetInfo:     targetInfo,
				NetworkService: svc.Proto(),
				Vulnerability:  vuln,
			}.Build(),
		},
		ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
			TargetInfo:      targetInfo,
			NetworkServices: []*nspb.NetworkService{svc.Proto()},
		}.Build(),
		FullDetectionReports: srpb.FullDetectionReports_builder{
			DetectionReports: []*dpb.DetectionReport{
				detVerified.ToProto(),
				detSafe.ToProto(),
			},
		}.Build(),
	}.Build()

	gotProto := results.ToProto()
	if diff := cmp.Diff(wantProto, gotProto, protocmp.Transform()); diff != "" {
		t.Errorf("ScanResults.ToProto() mismatch (-want +got):\n%s", diff)
	}

	rewrapped := ScanResultsFromProto(gotProto)
	if diff := cmp.Diff(wantProto, rewrapped.ToProto(), protocmp.Transform()); diff != "" {
		t.Errorf("ScanResultsFromProto().ToProto() mismatch (-want +got):\n%s", diff)
	}
	gotProto.GetReconnaissanceReport().GetNetworkServices()[0].SetServiceName("mutated")
	if got := rewrapped.Services()[0].ServiceName(); got != "http" {
		t.Errorf("ScanResultsFromProto aliased input service proto: got %q, want %q", got, "http")
	}
	if got := len(rewrapped.Findings()); got != 1 {
		t.Errorf("len(rewrapped.Findings()) = %d, want 1", got)
	}
	if ScanResultsFromProto(nil) != nil {
		t.Errorf("ScanResultsFromProto(nil) != nil")
	}
}

func TestScanResultsNilReceiver(t *testing.T) {
	var sr *ScanResults
	if sr.Status() != ScanStatusUnknown || sr.StatusMessage() != "" || sr.TargetAlive() ||
		!sr.StartTimestamp().IsZero() || sr.Duration() != 0 || sr.TargetInfo() != nil ||
		sr.Services() != nil || sr.Detections() != nil || sr.Findings() != nil ||
		sr.ToProto() != nil {
		t.Errorf("(*ScanResults)(nil) returned unexpected non-zero value")
	}
}

func TestScanResultsToProtoTargetIPBackfill(t *testing.T) {
	vuln := finding.NewVulnerability(finding.VulnerabilityOptions{
		MainID: finding.ID{Publisher: "FAKE", Value: "Vuln1"},
		Title:  "Fake Vulnerability 1",
	})

	ipv4 := func(addr string) *npb.IpAddress {
		return npb.IpAddress_builder{
			AddressFamily: npb.AddressFamily_IPV4,
			Address:       addr,
		}.Build()
	}
	ipv6 := func(addr string) *npb.IpAddress {
		return npb.IpAddress_builder{
			AddressFamily: npb.AddressFamily_IPV6,
			Address:       addr,
		}.Build()
	}

	targetEndpoint := func(epType npb.NetworkEndpoint_Type, hostname string, ip *npb.IpAddress) *npb.NetworkEndpoint {
		b := npb.NetworkEndpoint_builder{
			Type:      epType,
			IpAddress: ip,
		}
		if hostname != "" {
			b.Hostname = npb.Hostname_builder{Name: hostname}.Build()
		}
		return b.Build()
	}

	webService := func(epType npb.NetworkEndpoint_Type, hostname string, ip *npb.IpAddress, port uint32) *nspb.NetworkService {
		ep := npb.NetworkEndpoint_builder{
			Type:      epType,
			IpAddress: ip,
		}
		if hostname != "" {
			ep.Hostname = npb.Hostname_builder{Name: hostname}.Build()
		}
		if port > 0 {
			ep.Port = npb.Port_builder{PortNumber: port}.Build()
		}
		return nspb.NetworkService_builder{
			NetworkEndpoint: ep.Build(),
			ServiceName:     "http",
		}.Build()
	}

	tests := []struct {
		name                 string
		targetInfo           *rpb.TargetInfo
		detectionService     *nspb.NetworkService
		wantFindingService   *nspb.NetworkService
		wantDetectionService *nspb.NetworkService
	}{
		{
			name: "when_finding_is_hostname_port_and_target_has_single_ipv4_backfills_ip_without_mutating_detection_report",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", ipv4("1.1.1.1"), 443),
			wantDetectionService: webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
		},
		{
			name: "when_finding_is_hostname_without_port_backfills_ip_and_promotes_to_ip_hostname",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_HOSTNAME, "example.com", nil, 0),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv4("1.1.1.1"), 0),
			wantDetectionService: webService(npb.NetworkEndpoint_HOSTNAME, "example.com", nil, 0),
		},
		{
			name: "when_finding_is_hostname_port_and_target_has_single_ipv6_preserves_ipv6_address_family",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv6("2001:db8::1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", ipv6("2001:db8::1"), 443),
			wantDetectionService: webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
		},
		{
			name: "when_finding_is_ip_hostname_with_empty_ip_backfills_ip",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", nil, 0),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv4("1.1.1.1"), 0),
			wantDetectionService: webService(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", nil, 0),
		},
		{
			name: "when_finding_is_ip_hostname_port_with_empty_ip_backfills_ip",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", nil, 443),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", ipv4("1.1.1.1"), 443),
			wantDetectionService: webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", nil, 443),
		},
		{
			name: "when_finding_ip_hostname_port_already_has_ip_leaves_endpoint_unchanged",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", ipv4("9.9.9.9"), 443),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", ipv4("9.9.9.9"), 443),
			wantDetectionService: webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", ipv4("9.9.9.9"), 443),
		},
		{
			name: "when_finding_ip_port_already_has_ip_leaves_endpoint_unchanged",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_IP_PORT, "", ipv4("9.9.9.9"), 80),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_PORT, "", ipv4("9.9.9.9"), 80),
			wantDetectionService: webService(npb.NetworkEndpoint_IP_PORT, "", ipv4("9.9.9.9"), 80),
		},
		{
			name: "when_finding_ip_port_with_hostname_and_empty_ip_leaves_endpoint_unchanged",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_IP_PORT, "example.com", nil, 80),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_PORT, "example.com", nil, 80),
			wantDetectionService: webService(npb.NetworkEndpoint_IP_PORT, "example.com", nil, 80),
		},
		{
			name: "when_target_info_has_no_ip_leaves_hostname_port_unchanged",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_HOSTNAME, "example.com", nil),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
			wantFindingService:   webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
			wantDetectionService: webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
		},
		{
			name: "when_target_info_has_multiple_distinct_ips_leaves_hostname_port_unchanged",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("1.1.1.1")),
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("2.2.2.2")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
			wantFindingService:   webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
			wantDetectionService: webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
		},
		{
			name: "when_target_info_repeats_same_ip_backfills_ip",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_HOSTNAME, "alias.example.com", nil),
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("1.1.1.1")),
					targetEndpoint(npb.NetworkEndpoint_IP_HOSTNAME, "example.com", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
			wantFindingService:   webService(npb.NetworkEndpoint_IP_HOSTNAME_PORT, "example.com", ipv4("1.1.1.1"), 443),
			wantDetectionService: webService(npb.NetworkEndpoint_HOSTNAME_PORT, "example.com", nil, 443),
		},
		{
			name: "when_finding_endpoint_has_empty_hostname_leaves_endpoint_unchanged",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("1.1.1.1")),
				},
			}.Build(),
			detectionService:     webService(npb.NetworkEndpoint_HOSTNAME_PORT, "", nil, 443),
			wantFindingService:   webService(npb.NetworkEndpoint_HOSTNAME_PORT, "", nil, 443),
			wantDetectionService: webService(npb.NetworkEndpoint_HOSTNAME_PORT, "", nil, 443),
		},
		{
			name: "when_finding_has_nil_network_service_leaves_finding_service_nil",
			targetInfo: rpb.TargetInfo_builder{
				NetworkEndpoints: []*npb.NetworkEndpoint{
					targetEndpoint(npb.NetworkEndpoint_IP, "", ipv4("1.1.1.1")),
				},
			}.Build(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			det := DetectionFromProto(dpb.DetectionReport_builder{
				DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
				NetworkService:  tc.detectionService,
				Vulnerability:   vuln.Proto(),
			}.Build())
			results := NewScanResults(ScanResultsOptions{
				Status:      ScanStatusSucceeded,
				TargetAlive: true,
				TargetInfo:  tc.targetInfo,
				Detections:  []*Detection{det},
			})

			got := results.ToProto()
			if len(got.GetScanFindings()) != 1 {
				t.Fatalf("len(ScanResults.ToProto().ScanFindings) = %d, want 1", len(got.GetScanFindings()))
			}
			if len(got.GetFullDetectionReports().GetDetectionReports()) != 1 {
				t.Fatalf("len(ScanResults.ToProto().FullDetectionReports.DetectionReports) = %d, want 1", len(got.GetFullDetectionReports().GetDetectionReports()))
			}

			gotFindingSvc := got.GetScanFindings()[0].GetNetworkService()
			if diff := cmp.Diff(tc.wantFindingService, gotFindingSvc, protocmp.Transform()); diff != "" {
				t.Errorf("ScanResults.ToProto() ScanFindings[0].NetworkService diff (-want +got):\n%s", diff)
			}

			gotDetectionSvc := got.GetFullDetectionReports().GetDetectionReports()[0].GetNetworkService()
			if diff := cmp.Diff(tc.wantDetectionService, gotDetectionSvc, protocmp.Transform()); diff != "" {
				t.Errorf("ScanResults.ToProto() FullDetectionReports.DetectionReports[0].NetworkService diff (-want +got):\n%s", diff)
			}
		})
	}
}
