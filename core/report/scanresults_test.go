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
	"google.golang.org/protobuf/testing/protocmp"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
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
	vuln := vulnpb.Vulnerability_builder{Title: "Exposed Admin"}.Build()
	targetInfo := rpb.TargetInfo_builder{
		NetworkEndpoints: []*npb.NetworkEndpoint{ep},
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
		Vulnerability:      vulnpb.Vulnerability_builder{Title: "Safe"}.Build(),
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
