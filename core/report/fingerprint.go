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

	"github.com/google/goonami-scanner/core/net/netservice"

	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
)

// Fingerprint represents enriched network services produced by fingerprinting.
type Fingerprint struct {
	services []*netservice.NetworkService
}

// NewFingerprint constructs a Fingerprint holding the given non-nil network services.
func NewFingerprint(services []*netservice.NetworkService) *Fingerprint {
	var copied []*netservice.NetworkService
	for _, svc := range services {
		if svc != nil {
			copied = append(copied, svc)
		}
	}
	return &Fingerprint{services: copied}
}

// FingerprintFromProto wraps a Tsunami FingerprintingReport proto. Returns nil if p is nil.
func FingerprintFromProto(p *rpb.FingerprintingReport) *Fingerprint {
	if p == nil {
		return nil
	}
	return &Fingerprint{
		services: servicesFromProto(p.GetNetworkServices()),
	}
}

// Services returns a copy of the fingerprinted network services slice.
func (r *Fingerprint) Services() []*netservice.NetworkService {
	if r == nil {
		return nil
	}
	return slices.Clone(r.services)
}

// ToProto converts the fingerprint into a Tsunami FingerprintingReport proto.
func (r *Fingerprint) ToProto() *rpb.FingerprintingReport {
	if r == nil {
		return nil
	}
	return rpb.FingerprintingReport_builder{
		NetworkServices: netservice.ToProtos(r.services),
	}.Build()
}
