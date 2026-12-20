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

// Package finding provides shared types for vulnerability detection findings.
package finding

import (
	"time"

	"google.golang.org/protobuf/proto"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

// VulnType classifies the confidence level of a vulnerability finding.
type VulnType int

const (
	// VulnTypeUnknown indicates an unspecified detection status.
	VulnTypeUnknown VulnType = iota
	// VulnTypeSafe indicates the detector confirmed the service is not vulnerable.
	VulnTypeSafe
	// VulnTypePresent indicates the vulnerability appears present but unverified.
	VulnTypePresent
	// VulnTypeVerified indicates the vulnerability was deterministically verified.
	VulnTypeVerified
)

// IsFinding reports whether t represents a present or verified vulnerability.
func (t VulnType) IsFinding() bool {
	return t == VulnTypePresent || t == VulnTypeVerified
}

// DetectionStatus converts a VulnType into Tsunami's DetectionStatus enum.
func DetectionStatus(t VulnType) dpb.DetectionStatus {
	switch t {
	case VulnTypeSafe:
		return dpb.DetectionStatus_SAFE
	case VulnTypePresent:
		return dpb.DetectionStatus_VULNERABILITY_PRESENT
	case VulnTypeVerified:
		return dpb.DetectionStatus_VULNERABILITY_VERIFIED
	default:
		return dpb.DetectionStatus_DETECTION_STATUS_UNSPECIFIED
	}
}

// VulnTypeFromDetectionStatus converts a Tsunami DetectionStatus enum into VulnType.
func VulnTypeFromDetectionStatus(status dpb.DetectionStatus) VulnType {
	switch status {
	case dpb.DetectionStatus_SAFE:
		return VulnTypeSafe
	case dpb.DetectionStatus_VULNERABILITY_PRESENT:
		return VulnTypePresent
	case dpb.DetectionStatus_VULNERABILITY_VERIFIED:
		return VulnTypeVerified
	default:
		return VulnTypeUnknown
	}
}

// Finding represents a vulnerability recorded for a target service.
type Finding struct {
	Vulnerability *vulnpb.Vulnerability
	Type          VulnType
	Timestamp     time.Time
}

// New constructs a Finding with a cloned vulnerability payload and the current timestamp.
func New(vuln *vulnpb.Vulnerability, vulnType VulnType) Finding {
	return Finding{
		Vulnerability: proto.CloneOf(vuln),
		Type:          vulnType,
		Timestamp:     time.Now(),
	}
}

// Clone returns a deep copy of the finding with an independent vulnerability proto.
func (f Finding) Clone() Finding {
	return Finding{
		Vulnerability: proto.CloneOf(f.Vulnerability),
		Type:          f.Type,
		Timestamp:     f.Timestamp,
	}
}

// IsFinding reports whether this finding represents a present or verified vulnerability.
func (f Finding) IsFinding() bool {
	return f.Type.IsFinding()
}
