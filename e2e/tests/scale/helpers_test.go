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
	"testing"

	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/e2e/limits"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"

	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

type profileRun struct {
	status           srpb.ScanStatus
	servicesFound    int64
	moduleErrors     int64
	httpRequests     int64
	redirectBudget   int64
	bruteForceBudget int64
	workDir          string
	findings         []runner.FindingKey
	telemetry        limits.ScanTelemetry
	usage            limits.ResourceUsage
}

func runProfile(t *testing.T, label string, fleet *servers.Fleet, opts runner.FullCatalogOptions, budget limits.Budget) profileRun {
	t.Helper()
	ports := fleet.Ports()
	cfgProto := runner.FullCatalogConfig(t, ports, opts)

	var out profileRun
	out.usage = limits.MeasureResources(func() {
		res := runner.RunWatched(t, cfgProto, "127.0.0.1", budget.Watchdog(fleet.Close))
		out.status = res.Results.GetScanStatus()
		out.servicesFound = runner.MetricSum(res.Collector, metrics.ServicesDiscovered, nil)
		out.moduleErrors = runner.MetricSum(res.Collector, metrics.ModuleErrors, nil)
		out.httpRequests = runner.MetricSum(res.Collector, metrics.HTTPRequests, nil)
		out.redirectBudget = runner.MetricSum(res.Collector, metrics.BudgetExhausted, map[metrics.LabelKey]string{
			metrics.LabelLimitName: string(metrics.LimitMaxHTTPRedirects),
		})
		out.bruteForceBudget = runner.MetricSum(res.Collector, metrics.BudgetExhausted, map[metrics.LabelKey]string{
			metrics.LabelLimitName: string(metrics.LimitMaxAttemptsPerService),
		})
		out.workDir = res.WorkDir
		out.findings = runner.CollectFindings(res.Results)
		out.telemetry = limits.CollectScanTelemetry(res.Collector)
		fleet.Close()
		res.Close()
	})
	t.Logf("%s (%d ports, %d HTTP reqs): %s", label, len(ports), out.httpRequests, out.usage)
	return out
}
