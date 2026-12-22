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
	"google.golang.org/protobuf/testing/protocmp"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
)

func TestPortScan(t *testing.T) {
	ep := testEndpoint("example.com", 8080)
	svc := testService("example.com", 8080, "http")

	tests := []struct {
		name  string
		proto *rpb.PortScanningReport
	}{
		{
			name:  "when_nil_proto_returns_nil",
			proto: nil,
		},
		{
			name: "when_valid_proto_round_trips_identically",
			proto: rpb.PortScanningReport_builder{
				TargetInfo: rpb.TargetInfo_builder{
					NetworkEndpoints: []*npb.NetworkEndpoint{ep.Proto()},
				}.Build(),
				NetworkServices: []*nspb.NetworkService{svc.Proto()},
			}.Build(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			wrapped := PortScanFromProto(tc.proto)
			got := wrapped.ToProto()
			if diff := cmp.Diff(tc.proto, got, protocmp.Transform()); diff != "" {
				t.Errorf("ToProto() mismatch (-want +got):\n%s", diff)
			}
		})
	}

	if got := NewPortScan(nil).TargetInfo(); got != nil {
		t.Errorf("NewPortScan(nil).TargetInfo() = %v, want nil", got)
	}
	if got := NewPortScan(nil, nil).TargetInfo(); got != nil {
		t.Errorf("NewPortScan(nil, nil).TargetInfo() = %v, want nil", got)
	}

	rep := NewPortScan(ep, nil)
	rep.AddService(svc, nil)
	if len(rep.Services()) != 1 {
		t.Fatalf("len(rep.Services()) = %d, want 1", len(rep.Services()))
	}
	newTarget := rpb.TargetInfo_builder{
		NetworkEndpoints: []*npb.NetworkEndpoint{testEndpoint("other.com", 443).Proto()},
	}.Build()
	rep.SetTargetInfo(newTarget)
	newTarget.SetNetworkEndpoints(nil)
	if got := len(rep.TargetInfo().GetNetworkEndpoints()); got != 1 {
		t.Errorf("SetTargetInfo did not clone input: got %d endpoints, want 1", got)
	}

	rawSvc := svc.Proto()
	rawReport := rpb.PortScanningReport_builder{
		NetworkServices: []*nspb.NetworkService{rawSvc, nil},
	}.Build()
	wrapped := PortScanFromProto(rawReport)
	if len(wrapped.Services()) != 1 {
		t.Fatalf("PortScanFromProto len(Services()) = %d, want 1 (nil skipped)", len(wrapped.Services()))
	}
	rawSvc.SetServiceName("mutated")
	if got := wrapped.Services()[0].ServiceName(); got != "http" {
		t.Errorf("PortScanFromProto aliased input service proto: got %q, want %q", got, "http")
	}
}

func TestPortScanNilReceiver(t *testing.T) {
	var ps *PortScan
	ps.SetTargetInfo(&rpb.TargetInfo{})
	ps.AddService(testService("example.com", 80, "http"))
	if ps.TargetInfo() != nil || ps.Services() != nil || ps.ToProto() != nil {
		t.Errorf("(*PortScan)(nil) returned non-nil")
	}
}

func TestPortScanConcurrentAccess(t *testing.T) {
	ps := NewPortScan(testEndpoint("example.com", 80))
	var wg sync.WaitGroup
	for g := range 12 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 20 {
				svc := testService("example.com", uint32(8000+id), fmt.Sprintf("svc-%d-%d", id, i))
				ps.AddService(svc)
				_ = ps.Services()
				_ = ps.ToProto()
			}
		}(g)
	}
	wg.Wait()
}
