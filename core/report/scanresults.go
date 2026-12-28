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

// Package report provides Goonami's internal abstractions over Tsunami scan report protos.
package report

import (
	"slices"
	"strings"
	"time"

	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/proto"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	durationpb "google.golang.org/protobuf/types/known/durationpb"
	timestamppb "google.golang.org/protobuf/types/known/timestamppb"
)

// ScanStatus represents the overall execution outcome of a scan.
type ScanStatus int

const (
	// ScanStatusUnknown indicates an unspecified scan status.
	ScanStatusUnknown ScanStatus = iota
	// ScanStatusSucceeded indicates all modules completed without errors.
	ScanStatusSucceeded
	// ScanStatusPartiallySucceeded indicates at least one non-fatal module failed.
	ScanStatusPartiallySucceeded
	// ScanStatusFailed indicates a fatal scan failure.
	ScanStatusFailed
	// ScanStatusCancelled indicates the scan was cancelled.
	ScanStatusCancelled
)

// ToProto converts a ScanStatus into Tsunami's ScanStatus enum.
func (s ScanStatus) ToProto() srpb.ScanStatus {
	switch s {
	case ScanStatusSucceeded:
		return srpb.ScanStatus_SUCCEEDED
	case ScanStatusPartiallySucceeded:
		return srpb.ScanStatus_PARTIALLY_SUCCEEDED
	case ScanStatusFailed:
		return srpb.ScanStatus_FAILED
	case ScanStatusCancelled:
		return srpb.ScanStatus_CANCELLED
	default:
		return srpb.ScanStatus_SCAN_STATUS_UNSPECIFIED
	}
}

// ScanStatusFromProto converts Tsunami's ScanStatus enum into ScanStatus.
func ScanStatusFromProto(status srpb.ScanStatus) ScanStatus {
	switch status {
	case srpb.ScanStatus_SUCCEEDED:
		return ScanStatusSucceeded
	case srpb.ScanStatus_PARTIALLY_SUCCEEDED:
		return ScanStatusPartiallySucceeded
	case srpb.ScanStatus_FAILED:
		return ScanStatusFailed
	case srpb.ScanStatus_CANCELLED:
		return ScanStatusCancelled
	default:
		return ScanStatusUnknown
	}
}

// ScanResults represents the complete output of a Goonami scan execution.
type ScanResults struct {
	status         ScanStatus
	statusMessage  string
	targetAlive    bool
	startTimestamp time.Time
	duration       time.Duration
	targetInfo     *rpb.TargetInfo
	services       []*netservice.NetworkService
	detections     []*Detection
}

// ScanResultsOptions configures the fields of a newly constructed ScanResults.
type ScanResultsOptions struct {
	// Status is the overall execution outcome of the scan.
	Status ScanStatus
	// StatusMessage provides optional human-readable detail about the scan status.
	StatusMessage string
	// TargetAlive indicates whether the target responded during reconnaissance.
	TargetAlive bool
	// StartTimestamp records when the scan began.
	StartTimestamp time.Time
	// Duration records the elapsed runtime of the scan.
	Duration time.Duration
	// TargetInfo holds the target metadata discovered by the port scanner.
	TargetInfo *rpb.TargetInfo
	// Services lists the enriched network services discovered on the target.
	Services []*netservice.NetworkService
	// Detections lists the detector findings produced for the target.
	Detections []*Detection
}

// NewScanResults constructs a ScanResults value from opts.
func NewScanResults(opts ScanResultsOptions) *ScanResults {
	copiedServices := cloneServices(opts.Services)
	var copiedDetections []*Detection
	for _, d := range opts.Detections {
		if d != nil {
			copiedDetections = append(copiedDetections, d)
		}
	}
	return &ScanResults{
		status:         opts.Status,
		statusMessage:  opts.StatusMessage,
		targetAlive:    opts.TargetAlive,
		startTimestamp: opts.StartTimestamp,
		duration:       opts.Duration,
		targetInfo:     proto.CloneOf(opts.TargetInfo),
		services:       copiedServices,
		detections:     copiedDetections,
	}
}

func cloneServices(services []*netservice.NetworkService) []*netservice.NetworkService {
	var copied []*netservice.NetworkService
	for _, svc := range services {
		if svc != nil {
			copied = append(copied, svc.Clone())
		}
	}
	return copied
}

// ScanResultsFromProto wraps a Tsunami ScanResults proto. Returns nil if p is nil.
func ScanResultsFromProto(p *srpb.ScanResults) *ScanResults {
	if p == nil {
		return nil
	}
	var start time.Time
	if p.HasScanStartTimestamp() {
		start = p.GetScanStartTimestamp().AsTime()
	}
	var duration time.Duration
	if p.HasScanDuration() {
		duration = p.GetScanDuration().AsDuration()
	}
	var targetInfo *rpb.TargetInfo
	if p.GetReconnaissanceReport().HasTargetInfo() {
		targetInfo = proto.CloneOf(p.GetReconnaissanceReport().GetTargetInfo())
	}
	var detections []*Detection
	for _, r := range p.GetFullDetectionReports().GetDetectionReports() {
		if wrapped := DetectionFromProto(r); wrapped != nil {
			detections = append(detections, wrapped)
		}
	}
	return &ScanResults{
		status:         ScanStatusFromProto(p.GetScanStatus()),
		statusMessage:  p.GetStatusMessage(),
		targetAlive:    p.GetTargetAlive(),
		startTimestamp: start,
		duration:       duration,
		targetInfo:     targetInfo,
		services:       servicesFromProto(p.GetReconnaissanceReport().GetNetworkServices()),
		detections:     detections,
	}
}

// Status returns the scan execution status.
func (s *ScanResults) Status() ScanStatus {
	if s == nil {
		return ScanStatusUnknown
	}
	return s.status
}

// StatusMessage returns any status detail message on the scan results.
func (s *ScanResults) StatusMessage() string {
	if s == nil {
		return ""
	}
	return s.statusMessage
}

// TargetAlive reports whether any open services were found during the scan.
func (s *ScanResults) TargetAlive() bool {
	if s == nil {
		return false
	}
	return s.targetAlive
}

// StartTimestamp returns when the scan started.
func (s *ScanResults) StartTimestamp() time.Time {
	if s == nil {
		return time.Time{}
	}
	return s.startTimestamp
}

// Duration returns the total duration of the scan.
func (s *ScanResults) Duration() time.Duration {
	if s == nil {
		return 0
	}
	return s.duration
}

// TargetInfo returns a clone of the scanned target metadata.
func (s *ScanResults) TargetInfo() *rpb.TargetInfo {
	if s == nil {
		return nil
	}
	return proto.CloneOf(s.targetInfo)
}

// Services returns clones of the reconnaissance network services slice.
func (s *ScanResults) Services() []*netservice.NetworkService {
	if s == nil {
		return nil
	}
	return cloneServices(s.services)
}

// Detections returns a copy of all detection entries recorded during the scan.
func (s *ScanResults) Detections() []*Detection {
	if s == nil {
		return nil
	}
	return slices.Clone(s.detections)
}

// Findings returns the subset of detection entries representing present or verified vulnerabilities,
// deduplicated per port and vulnerability advisory while preserving first-seen order.
func (s *ScanResults) Findings() []*Detection {
	if s == nil {
		return nil
	}
	return s.deduplicatedFindings()
}

// ToProto converts the ScanResults into a Tsunami ScanResults proto.
func (s *ScanResults) ToProto() *srpb.ScanResults {
	if s == nil {
		return nil
	}

	targetIP := uniqueTargetIP(s.targetInfo)
	var detectionProtos []*dpb.DetectionReport
	for _, d := range s.detections {
		if d == nil {
			continue
		}
		detectionProtos = append(detectionProtos, d.ToProto())
	}

	var scanFindings []*srpb.ScanFinding
	for _, d := range s.deduplicatedFindings() {
		scanFindings = append(scanFindings, srpb.ScanFinding_builder{
			TargetInfo:     proto.CloneOf(s.targetInfo),
			NetworkService: withTargetIP(d.Service().Proto(), targetIP),
			Vulnerability:  d.Vulnerability().Proto(),
		}.Build())
	}

	var startTS *timestamppb.Timestamp
	if !s.startTimestamp.IsZero() {
		startTS = timestamppb.New(s.startTimestamp)
	}

	return srpb.ScanResults_builder{
		ScanStatus:         s.status.ToProto(),
		StatusMessage:      s.statusMessage,
		ScanStartTimestamp: startTS,
		ScanDuration:       durationpb.New(s.duration),
		TargetAlive:        s.targetAlive,
		ScanFindings:       scanFindings,
		ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
			TargetInfo:      proto.CloneOf(s.targetInfo),
			NetworkServices: netservice.ToProtos(s.services),
		}.Build(),
		FullDetectionReports: srpb.FullDetectionReports_builder{
			DetectionReports: detectionProtos,
		}.Build(),
	}.Build()
}

func (s *ScanResults) deduplicatedFindings() []*Detection {
	seen := make(map[uint32][]string)
	var findings []*Detection

	for _, d := range s.detections {
		if d == nil || !d.IsFinding() {
			continue
		}

		port := d.Service().Port()
		advisory := advisoryKey(d.Vulnerability())
		if slices.Contains(seen[port], advisory) {
			continue
		}

		seen[port] = append(seen[port], advisory)
		findings = append(findings, d)
	}

	return findings
}

func advisoryKey(vuln *finding.Vulnerability) string {
	mainID := vuln.MainID()
	if mainID.Publisher != "" || mainID.Value != "" {
		return mainID.Publisher + ":" + mainID.Value
	}
	return vuln.Title()
}

// uniqueTargetIP returns the target IP address from info if every populated IP
// across its network endpoints resolves to the same address, or nil otherwise.
func uniqueTargetIP(info *rpb.TargetInfo) *npb.IpAddress {
	var resolved *npb.IpAddress
	for _, ep := range info.GetNetworkEndpoints() {
		ip := ep.GetIpAddress()
		addr := strings.TrimSpace(ip.GetAddress())
		if addr == "" {
			continue
		}
		if resolved == nil {
			resolved = ip
			continue
		}
		if strings.TrimSpace(resolved.GetAddress()) != addr {
			return nil
		}
	}
	return resolved
}

// withTargetIP returns a clone of svc with ip attached when svc has a
// hostname-based endpoint missing an IP address, promoting HOSTNAME to
// IP_HOSTNAME and HOSTNAME_PORT to IP_HOSTNAME_PORT. Otherwise it returns svc
// unchanged so detection reports are not mutated.
func withTargetIP(svc *nspb.NetworkService, ip *npb.IpAddress) *nspb.NetworkService {
	if svc == nil || ip == nil {
		return svc
	}
	ep := svc.GetNetworkEndpoint()
	if strings.TrimSpace(ep.GetIpAddress().GetAddress()) != "" {
		return svc
	}
	if strings.TrimSpace(ep.GetHostname().GetName()) == "" {
		return svc
	}

	var promotedType npb.NetworkEndpoint_Type
	switch ep.GetType() {
	case npb.NetworkEndpoint_HOSTNAME, npb.NetworkEndpoint_IP_HOSTNAME:
		promotedType = npb.NetworkEndpoint_IP_HOSTNAME
	case npb.NetworkEndpoint_HOSTNAME_PORT, npb.NetworkEndpoint_IP_HOSTNAME_PORT:
		promotedType = npb.NetworkEndpoint_IP_HOSTNAME_PORT
	default:
		return svc
	}

	cloned := proto.CloneOf(svc)
	clonedEp := cloned.GetNetworkEndpoint()
	clonedEp.SetType(promotedType)
	clonedEp.SetIpAddress(proto.CloneOf(ip))
	return cloned
}
