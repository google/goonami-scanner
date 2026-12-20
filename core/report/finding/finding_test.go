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

package finding

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

func TestVulnTypeMapping(t *testing.T) {
	tests := []struct {
		name     string
		vulnType VulnType
		wantPB   dpb.DetectionStatus
	}{
		{
			name:     "when_unknown_maps_to_unspecified",
			vulnType: VulnTypeUnknown,
			wantPB:   dpb.DetectionStatus_DETECTION_STATUS_UNSPECIFIED,
		},
		{
			name:     "when_safe_maps_to_safe",
			vulnType: VulnTypeSafe,
			wantPB:   dpb.DetectionStatus_SAFE,
		},
		{
			name:     "when_present_maps_to_vulnerability_present",
			vulnType: VulnTypePresent,
			wantPB:   dpb.DetectionStatus_VULNERABILITY_PRESENT,
		},
		{
			name:     "when_verified_maps_to_vulnerability_verified",
			vulnType: VulnTypeVerified,
			wantPB:   dpb.DetectionStatus_VULNERABILITY_VERIFIED,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectionStatus(tc.vulnType); got != tc.wantPB {
				t.Errorf("DetectionStatus(%v) = %v, want %v", tc.vulnType, got, tc.wantPB)
			}
			if got := VulnTypeFromDetectionStatus(tc.wantPB); got != tc.vulnType {
				t.Errorf("VulnTypeFromDetectionStatus(%v) = %v, want %v", tc.wantPB, got, tc.vulnType)
			}
		})
	}
}

func TestVulnTypeIsFinding(t *testing.T) {
	tests := []struct {
		name     string
		vulnType VulnType
		want     bool
	}{
		{
			name:     "when_unknown_returns_false",
			vulnType: VulnTypeUnknown,
			want:     false,
		},
		{
			name:     "when_safe_returns_false",
			vulnType: VulnTypeSafe,
			want:     false,
		},
		{
			name:     "when_present_returns_true",
			vulnType: VulnTypePresent,
			want:     true,
		},
		{
			name:     "when_verified_returns_true",
			vulnType: VulnTypeVerified,
			want:     true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.vulnType.IsFinding(); got != tc.want {
				t.Errorf("(%v).IsFinding() = %v, want %v", tc.vulnType, got, tc.want)
			}
		})
	}
}

func TestNewAndCloneFinding(t *testing.T) {
	orig := vulnpb.Vulnerability_builder{Title: "RCE"}.Build()
	f := New(orig, VulnTypeVerified)

	if f.Type != VulnTypeVerified {
		t.Errorf("New().Type = %v, want %v", f.Type, VulnTypeVerified)
	}
	if f.Timestamp.IsZero() {
		t.Errorf("New().Timestamp is zero, want non-zero")
	}
	if !f.IsFinding() {
		t.Errorf("New().IsFinding() = false, want true")
	}
	if diff := cmp.Diff(orig, f.Vulnerability, protocmp.Transform()); diff != "" {
		t.Errorf("New().Vulnerability mismatch (-want +got):\n%s", diff)
	}

	orig.SetTitle("mutated-orig")
	if f.Vulnerability.GetTitle() != "RCE" {
		t.Errorf("mutating input affected New() finding: got %q, want %q", f.Vulnerability.GetTitle(), "RCE")
	}

	cloned := f.Clone()
	cloned.Vulnerability.SetTitle("mutated-clone")
	if f.Vulnerability.GetTitle() != "RCE" {
		t.Errorf("mutating Clone() affected original finding: got %q, want %q", f.Vulnerability.GetTitle(), "RCE")
	}
}
