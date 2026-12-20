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

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/net/netservice"
	"google.golang.org/protobuf/testing/protocmp"

	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
)

func TestFingerprint(t *testing.T) {
	tests := []struct {
		name  string
		proto *rpb.FingerprintingReport
	}{
		{
			name:  "when_nil_proto_returns_nil",
			proto: nil,
		},
		{
			name: "when_valid_proto_round_trips_identically",
			proto: rpb.FingerprintingReport_builder{
				NetworkServices: []*nspb.NetworkService{testService("example.com", 8080, "http").Proto()},
			}.Build(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := FingerprintFromProto(tc.proto)
			got := wrapped.ToProto()
			if diff := cmp.Diff(tc.proto, got, protocmp.Transform()); diff != "" {
				t.Errorf("ToProto() mismatch (-want +got):\n%s", diff)
			}
		})
	}

	if got := NewFingerprint(nil).Services(); got != nil {
		t.Errorf("NewFingerprint(nil).Services() = %v, want nil", got)
	}
	svc := testService("example.com", 443, "https")
	fp := NewFingerprint([]*netservice.NetworkService{svc, nil})
	if len(fp.Services()) != 1 || fp.Services()[0].ServiceName() != "https" {
		t.Errorf("NewFingerprint().Services() = %v, want single https service", fp.Services())
	}

	rawSvc := svc.Proto()
	rawReport := rpb.FingerprintingReport_builder{
		NetworkServices: []*nspb.NetworkService{rawSvc, nil},
	}.Build()
	wrapped := FingerprintFromProto(rawReport)
	if len(wrapped.Services()) != 1 {
		t.Fatalf("FingerprintFromProto len(Services()) = %d, want 1 (nil skipped)", len(wrapped.Services()))
	}
	rawSvc.SetServiceName("mutated")
	if got := wrapped.Services()[0].ServiceName(); got != "https" {
		t.Errorf("FingerprintFromProto aliased input service proto: got %q, want %q", got, "https")
	}
}

func TestFingerprintNilReceiver(t *testing.T) {
	var fp *Fingerprint
	if fp.Services() != nil || fp.ToProto() != nil {
		t.Errorf("(*Fingerprint)(nil) returned non-nil")
	}
}
