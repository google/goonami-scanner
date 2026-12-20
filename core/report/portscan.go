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
	"slices"
	"sync"

	"github.com/google/goonami-scanner/core/net/netservice"
	"google.golang.org/protobuf/proto"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
)

// PortScan represents discovered target endpoints and open services from port scanning.
type PortScan struct {
	mu         sync.RWMutex
	targetInfo *rpb.TargetInfo
	services   []*netservice.NetworkService
}

// NewPortScan constructs a PortScan populated with clones of any non-nil endpoints.
func NewPortScan(endpoints ...*npb.NetworkEndpoint) *PortScan {
	var clonedEndpoints []*npb.NetworkEndpoint
	for _, ep := range endpoints {
		if ep != nil {
			clonedEndpoints = append(clonedEndpoints, proto.CloneOf(ep))
		}
	}
	var targetInfo *rpb.TargetInfo
	if len(clonedEndpoints) > 0 {
		targetInfo = rpb.TargetInfo_builder{
			NetworkEndpoints: clonedEndpoints,
		}.Build()
	}
	return &PortScan{
		targetInfo: targetInfo,
	}
}

// PortScanFromProto wraps a Tsunami PortScanningReport proto. Returns nil if p is nil.
func PortScanFromProto(p *rpb.PortScanningReport) *PortScan {
	if p == nil {
		return nil
	}
	var targetInfo *rpb.TargetInfo
	if p.HasTargetInfo() {
		targetInfo = proto.CloneOf(p.GetTargetInfo())
	}
	return &PortScan{
		targetInfo: targetInfo,
		services:   servicesFromProto(p.GetNetworkServices()),
	}
}

func servicesFromProto(protos []*nspb.NetworkService) []*netservice.NetworkService {
	if protos == nil {
		return nil
	}
	services := make([]*netservice.NetworkService, 0, len(protos))
	for _, p := range protos {
		if p != nil {
			services = append(services, netservice.FromProto(proto.CloneOf(p)))
		}
	}
	return services
}

// TargetInfo returns a clone of the target metadata recorded in the port scan, or nil.
func (r *PortScan) TargetInfo() *rpb.TargetInfo {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return proto.CloneOf(r.targetInfo)
}

// SetTargetInfo replaces the target metadata on the report with a clone of info.
func (r *PortScan) SetTargetInfo(info *rpb.TargetInfo) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.targetInfo = proto.CloneOf(info)
}

// Services returns a copy of the discovered network services slice.
func (r *PortScan) Services() []*netservice.NetworkService {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.services)
}

// AddService appends non-nil network services to the port scan report.
func (r *PortScan) AddService(services ...*netservice.NetworkService) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, svc := range services {
		if svc != nil {
			r.services = append(r.services, svc)
		}
	}
}

// ToProto converts the port scan into a cloned Tsunami PortScanningReport proto.
func (r *PortScan) ToProto() *rpb.PortScanningReport {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return rpb.PortScanningReport_builder{
		TargetInfo:      proto.CloneOf(r.targetInfo),
		NetworkServices: netservice.ToProtos(r.services),
	}.Build()
}
