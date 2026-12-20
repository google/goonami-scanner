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
	"fmt"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/testing/protocmp"

	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

func TestDetectionAndServiceFindings(t *testing.T) {
	svc := testService("example.com", 8443, "https")
	if got := DetectionsFromService(svc); got != nil {
		t.Fatalf("DetectionsFromService(empty) = %v, want nil", got)
	}
	if DetectionFromProto(nil) != nil {
		t.Errorf("DetectionFromProto(nil) != nil")
	}

	verifiedVuln := vulnpb.Vulnerability_builder{Title: "Verified RCE"}.Build()
	safeVuln := vulnpb.Vulnerability_builder{Title: "Safe Check"}.Build()
	svc.AddVulnerability(verifiedVuln, finding.VulnTypeVerified)
	svc.AddVulnerability(safeVuln, finding.VulnTypeSafe)

	detections := DetectionsFromService(svc)
	if len(detections) != 2 {
		t.Fatalf("len(DetectionsFromService()) = %d, want 2", len(detections))
	}
	if !detections[0].IsFinding() {
		t.Errorf("detections[0].IsFinding() = false, want true")
	}
	if detections[1].IsFinding() {
		t.Errorf("detections[1].IsFinding() = true, want false")
	}
	if got := len(detections[0].TargetInfo().GetNetworkEndpoints()); got != 1 {
		t.Errorf("detections[0].TargetInfo() endpoints = %d, want 1", got)
	}
	if got := len(detections[0].Service().Vulnerabilities()); got != 0 {
		t.Errorf("detections[0].Service().Vulnerabilities() = %d, want 0 (snapshot should not duplicate findings)", got)
	}

	list := NewDetectionList(detections...)
	list.Add(nil)
	roundTripped := DetectionListFromProto(list.ToProto())
	if diff := cmp.Diff(list.ToProto(), roundTripped.ToProto(), protocmp.Transform()); diff != "" {
		t.Errorf("DetectionList round-trip diff (-want +got):\n%s", diff)
	}
	if DetectionListFromProto(nil) != nil {
		t.Errorf("DetectionListFromProto(nil) != nil")
	}

	direct := NewDetection(svc, verifiedVuln, finding.VulnTypePresent)
	if direct.Type() != finding.VulnTypePresent || direct.Timestamp().IsZero() {
		t.Errorf("NewDetection() = (%v, %v), want (PRESENT, non-zero)", direct.Type(), direct.Timestamp())
	}
	if got := len(direct.Service().Vulnerabilities()); got != 0 {
		t.Errorf("direct.Service().Vulnerabilities() = %d, want 0", got)
	}
}

func TestDetectionNilReceivers(t *testing.T) {
	var dr *Detection
	if dr.TargetInfo() != nil || dr.Service() != nil || dr.Vulnerability() != nil ||
		dr.Type() != finding.VulnTypeUnknown || !dr.Timestamp().IsZero() ||
		dr.IsFinding() || dr.ToProto() != nil {
		t.Errorf("(*Detection)(nil) returned unexpected non-zero value")
	}

	var dl *DetectionList
	dl.Add(&Detection{})
	if dl.Detections() != nil || dl.ToProto() != nil {
		t.Errorf("(*DetectionList)(nil) returned non-nil")
	}
}

func TestDetectionListConcurrentAccess(t *testing.T) {
	dl := NewDetectionList()
	var wg sync.WaitGroup
	for g := range 12 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				svc := testService("example.com", uint32(8000+id), fmt.Sprintf("svc-%d-%d", id, i))
				dl.Add(NewDetection(svc, vulnpb.Vulnerability_builder{Title: "v"}.Build(), finding.VulnTypeVerified))
				_ = dl.Detections()
				_ = dl.ToProto()
			}
		}(g)
	}
	wg.Wait()
}
