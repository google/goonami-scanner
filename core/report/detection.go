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
	"time"

	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/proto"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
	timestamppb "google.golang.org/protobuf/types/known/timestamppb"
)

// Detection represents a single detector result for a network service.
type Detection struct {
	targetInfo *rpb.TargetInfo
	service    *netservice.NetworkService
	finding    finding.Finding
}

func newDetectionFromSnapshot(snapshot *netservice.NetworkService, targetInfo *rpb.TargetInfo, f finding.Finding) *Detection {
	return &Detection{
		targetInfo: proto.CloneOf(targetInfo),
		service:    snapshot.Clone(),
		finding:    f,
	}
}

// NewDetection creates a Detection for a service finding with the current timestamp.
func NewDetection(service *netservice.NetworkService, vulnerability *vulnpb.Vulnerability, vulnType finding.VulnType) *Detection {
	snapshot := netservice.FromProto(service.Proto())
	return newDetectionFromSnapshot(snapshot, snapshot.TargetInfo(), finding.New(vulnerability, vulnType))
}

// DetectionFromFinding converts a finding recorded on service into a Detection.
func DetectionFromFinding(service *netservice.NetworkService, f finding.Finding) *Detection {
	snapshot := netservice.FromProto(service.Proto())
	return newDetectionFromSnapshot(snapshot, snapshot.TargetInfo(), f.Clone())
}

// DetectionsFromService extracts all findings recorded on service into Detection entries.
func DetectionsFromService(service *netservice.NetworkService) []*Detection {
	findings := service.Vulnerabilities()
	if len(findings) == 0 {
		return nil
	}
	snapshot := netservice.FromProto(service.Proto())
	targetInfo := snapshot.TargetInfo()
	detections := make([]*Detection, 0, len(findings))
	for _, f := range findings {
		detections = append(detections, newDetectionFromSnapshot(snapshot, targetInfo, f))
	}
	return detections
}

// DetectionFromProto wraps a Tsunami DetectionReport proto. Returns nil if p is nil.
func DetectionFromProto(p *dpb.DetectionReport) *Detection {
	if p == nil {
		return nil
	}
	var ts time.Time
	if p.HasDetectionTimestamp() {
		ts = p.GetDetectionTimestamp().AsTime()
	}
	var targetInfo *rpb.TargetInfo
	if p.HasTargetInfo() {
		targetInfo = proto.CloneOf(p.GetTargetInfo())
	}
	return &Detection{
		targetInfo: targetInfo,
		service:    netservice.FromProto(proto.CloneOf(p.GetNetworkService())),
		finding: finding.Finding{
			Vulnerability: proto.CloneOf(p.GetVulnerability()),
			Type:          finding.VulnTypeFromDetectionStatus(p.GetDetectionStatus()),
			Timestamp:     ts,
		},
	}
}

// TargetInfo returns a clone of the target metadata associated with the detection.
func (r *Detection) TargetInfo() *rpb.TargetInfo {
	if r == nil {
		return nil
	}
	return proto.CloneOf(r.targetInfo)
}

// Service returns a clone of the network service associated with the detection.
func (r *Detection) Service() *netservice.NetworkService {
	if r == nil {
		return nil
	}
	return r.service.Clone()
}

// Vulnerability returns a clone of the vulnerability details in the detection.
func (r *Detection) Vulnerability() *vulnpb.Vulnerability {
	if r == nil {
		return nil
	}
	return proto.CloneOf(r.finding.Vulnerability)
}

// Type returns the finding.VulnType classification of the detection.
func (r *Detection) Type() finding.VulnType {
	if r == nil {
		return finding.VulnTypeUnknown
	}
	return r.finding.Type
}

// Timestamp returns when the detection was recorded.
func (r *Detection) Timestamp() time.Time {
	if r == nil {
		return time.Time{}
	}
	return r.finding.Timestamp
}

// IsFinding reports whether this detection represents a present or verified vulnerability.
func (r *Detection) IsFinding() bool {
	if r == nil {
		return false
	}
	return r.finding.IsFinding()
}

// ToProto converts the detection into a Tsunami DetectionReport proto.
func (r *Detection) ToProto() *dpb.DetectionReport {
	if r == nil {
		return nil
	}
	var ts *timestamppb.Timestamp
	if !r.finding.Timestamp.IsZero() {
		ts = timestamppb.New(r.finding.Timestamp)
	}
	return dpb.DetectionReport_builder{
		TargetInfo:         proto.CloneOf(r.targetInfo),
		NetworkService:     r.service.Proto(),
		DetectionTimestamp: ts,
		DetectionStatus:    finding.DetectionStatus(r.finding.Type),
		Vulnerability:      proto.CloneOf(r.finding.Vulnerability),
	}.Build()
}

// DetectionList wraps a slice of Detection items.
type DetectionList struct {
	mu         sync.RWMutex
	detections []*Detection
}

// NewDetectionList constructs a DetectionList containing the given non-nil detections.
func NewDetectionList(detections ...*Detection) *DetectionList {
	list := &DetectionList{}
	list.Add(detections...)
	return list
}

// DetectionListFromProto wraps a Tsunami DetectionReportList proto. Returns nil if p is nil.
func DetectionListFromProto(p *dpb.DetectionReportList) *DetectionList {
	if p == nil {
		return nil
	}
	list := &DetectionList{}
	for _, r := range p.GetDetectionReports() {
		list.Add(DetectionFromProto(r))
	}
	return list
}

// Detections returns a copy of the Detection slice.
func (l *DetectionList) Detections() []*Detection {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	return slices.Clone(l.detections)
}

// Add appends non-nil Detection entries to the list.
func (l *DetectionList) Add(detections ...*Detection) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, d := range detections {
		if d != nil {
			l.detections = append(l.detections, d)
		}
	}
}

// ToProto converts the list into a Tsunami DetectionReportList proto.
func (l *DetectionList) ToProto() *dpb.DetectionReportList {
	if l == nil {
		return nil
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	protos := make([]*dpb.DetectionReport, 0, len(l.detections))
	for _, d := range l.detections {
		if d != nil {
			protos = append(protos, d.ToProto())
		}
	}
	return dpb.DetectionReportList_builder{
		DetectionReports: protos,
	}.Build()
}
