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

package servers

import (
	"testing"
)

func TestFleetProfiles(t *testing.T) {
	tests := []struct {
		name      string
		start     func(t *testing.T) *Fleet
		wantPorts int
	}{
		{
			name: "low_responsive_starts_3_ports",
			start: func(t *testing.T) *Fleet {
				return StartLowResponsiveProfile(t).Fleet
			},
			wantPorts: 3,
		},
		{
			name: "low_slow_starts_5_ports",
			start: func(t *testing.T) *Fleet {
				return StartLowSlowProfile(t).Fleet
			},
			wantPorts: 5,
		},
		{
			name: "adversarial_all_safeties_starts_14_ports",
			start: func(t *testing.T) *Fleet {
				return StartAdversarialAllSafetiesProfile(t).Fleet
			},
			wantPorts: 14,
		},
		{
			name: "http_qps_starts_3_ports",
			start: func(t *testing.T) *Fleet {
				p := StartHTTPQPSProfile(t)
				if got := len(p.PortRequests); got != 3 {
					t.Errorf("len(StartHTTPQPSProfile().PortRequests) = %d, want 3", got)
				}
				return p.Fleet
			},
			wantPorts: 3,
		},
		{
			name: "bruteforce_timeout_starts_13_ports",
			start: func(t *testing.T) *Fleet {
				return StartBruteForceTimeoutProfile(t).Fleet
			},
			wantPorts: 13,
		},
		{
			name: "mixed_enterprise_starts_28_ports",
			start: func(t *testing.T) *Fleet {
				return StartMixedEnterpriseProfile(t).Fleet
			},
			wantPorts: 28,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fleet := tc.start(t)
			defer fleet.Close()
			if got := len(fleet.Ports()); got != tc.wantPorts {
				t.Errorf("len(fleet.Ports()) = %d, want %d", got, tc.wantPorts)
			}
		})
	}
}
