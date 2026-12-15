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

func TestLowResponsivePorts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_scanning_low_number_of_responsive_ports_with_all_plugins_detects_findings_within_resource_and_duration_bounds", func(t *testing.T) {
		p := servers.StartLowResponsiveProfile(t)
		out := runProfile(t, "low_responsive_ports", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           4,
			TimeoutPerRequestSeconds: 5,
		}, limits.LowResponsivePorts)

		if out.status != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED (module_errors=%d)", out.status, out.moduleErrors)
		}
		if out.servicesFound != 3 {
			t.Errorf("services/discovered = %d, want 3", out.servicesFound)
		}
		if out.moduleErrors != 0 {
			t.Errorf("module/errors = %d, want 0", out.moduleErrors)
		}
		wantFindings := runner.SortFindings([]runner.FindingKey{
			{Port: p.PinotPort, ID: "ApachePinot_ExposedUI"},
			{Port: p.GrafanaPort, ID: "WEAK_CREDENTIALS_FOR_GRAFANA"},
		})
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		limits.CheckBudget(t, "low_responsive_ports", out.usage, &out.telemetry, limits.LowResponsivePorts)
	})
}

func TestHundredResponsivePorts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_scanning_100_responsive_ports_with_all_plugins_scales_within_duration_and_resource_bounds", func(t *testing.T) {
		p := servers.StartHundredResponsiveProfile(t)
		out := runProfile(t, "hundred_responsive_ports", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           20,
			TimeoutPerRequestSeconds: 5,
			ProtocolTimeoutSeconds:   2,
		}, limits.HundredResponsivePorts)

		if out.status != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED (module_errors=%d)", out.status, out.moduleErrors)
		}
		if out.servicesFound != 100 {
			t.Errorf("services/discovered = %d, want 100", out.servicesFound)
		}
		if !p.NodeREDCleanup.Load() {
			t.Errorf("Node-RED cleanup action was not executed under 100-port concurrency")
		}
		wantFindings := runner.SortFindings([]runner.FindingKey{
			{Port: p.PinotPort, ID: "ApachePinot_ExposedUI"},
			{Port: p.GrafanaPort, ID: "WEAK_CREDENTIALS_FOR_GRAFANA"},
			{Port: p.NodeREDPort, ID: "NODERED_EXPOSED_UI"},
		})
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		limits.CheckBudget(t, "hundred_responsive_ports", out.usage, &out.telemetry, limits.HundredResponsivePorts)
	})
}

func TestThousandOpenPorts(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_scanning_1000_open_ports_with_all_plugins_scales_without_resource_or_module_explosion", func(t *testing.T) {
		p := servers.StartThousandOpenProfile(t)
		out := runProfile(t, "thousand_open_ports", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           32,
			TimeoutPerRequestSeconds: 5,
			ProtocolTimeoutSeconds:   2,
		}, limits.ThousandOpenPorts)

		if out.status != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED (module_errors=%d)", out.status, out.moduleErrors)
		}
		if out.servicesFound != 1000 {
			t.Errorf("services/discovered = %d, want 1000", out.servicesFound)
		}
		if !p.NodeREDCleanup.Load() {
			t.Errorf("Node-RED cleanup action was not executed under 1,000-port scan")
		}
		wantFindings := runner.SortFindings([]runner.FindingKey{
			{Port: p.HTTPPinotPort, ID: "ApachePinot_ExposedUI"},
			{Port: p.HTTPSPinotPort, ID: "ApachePinot_ExposedUI"},
			{Port: p.GrafanaPort, ID: "WEAK_CREDENTIALS_FOR_GRAFANA"},
			{Port: p.NodeREDPort, ID: "NODERED_EXPOSED_UI"},
		})
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		limits.CheckBudget(t, "thousand_open_ports", out.usage, &out.telemetry, limits.ThousandOpenPorts)
	})
}
