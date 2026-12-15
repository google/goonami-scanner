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

package scale_test

import (
	"slices"
	"testing"

	"github.com/google/goonami-scanner/e2e/limits"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"

	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestLowSlowPorts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_scanning_low_number_of_slow_ports_with_all_plugins_detects_findings_with_low_cpu", func(t *testing.T) {
		p := servers.StartLowSlowProfile(t)
		out := runProfile(t, "low_slow_ports", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           5,
			TimeoutPerRequestSeconds: 3,
		}, limits.LowSlowPorts)

		if out.status != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED", out.status)
		}
		wantFindings := []runner.FindingKey{{Port: p.PinotPort, ID: "ApachePinot_ExposedUI"}}
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		limits.CheckBudget(t, "low_slow_ports", out.usage, &out.telemetry, limits.LowSlowPorts)
	})
}

func TestHundredSlowAndTarpitPorts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_scanning_100_slow_and_tarpit_ports_with_all_plugins_enforces_timeouts_and_resource_bounds", func(t *testing.T) {
		p := servers.StartHundredSlowAndTarpitProfile(t)
		out := runProfile(t, "hundred_slow_tarpit_ports", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           25,
			TimeoutPerRequestSeconds: 1,
			ProtocolTimeoutSeconds:   1,
			CrawlMaxRequests:         15,
		}, limits.HundredSlowAndTarpitPorts)

		if out.status != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED", out.status)
		}
		if out.servicesFound != 100 {
			t.Errorf("services/discovered = %d, want 100", out.servicesFound)
		}
		wantFindings := []runner.FindingKey{{Port: p.PinotPort, ID: "ApachePinot_ExposedUI"}}
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		limits.CheckBudget(t, "hundred_slow_tarpit_ports", out.usage, &out.telemetry, limits.HundredSlowAndTarpitPorts)
	})
}
