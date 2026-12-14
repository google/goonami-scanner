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

package runner

import (
	"slices"
	"strings"

	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

// FindingKey uniquely identifies a vulnerability finding by target port and vulnerability ID.
type FindingKey struct {
	Port uint32
	ID   string
}

// SortFindings sorts findings in place by port ascending, then vulnerability ID ascending.
func SortFindings(findings []FindingKey) []FindingKey {
	slices.SortFunc(findings, func(a, b FindingKey) int {
		if a.Port != b.Port {
			if a.Port < b.Port {
				return -1
			}
			return 1
		}
		return strings.Compare(a.ID, b.ID)
	})
	return findings
}

// CollectFindings extracts and deterministically sorts all findings from results.
func CollectFindings(results *srpb.ScanResults) []FindingKey {
	var out []FindingKey
	for _, f := range results.GetScanFindings() {
		out = append(out, FindingKey{
			Port: f.GetNetworkService().GetNetworkEndpoint().GetPort().GetPortNumber(),
			ID:   f.GetVulnerability().GetMainId().GetValue(),
		})
	}
	return SortFindings(out)
}
