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
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/google/goonami-scanner/e2e/limits"
	"github.com/google/goonami-scanner/e2e/runner"
	"github.com/google/goonami-scanner/e2e/servers"

	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

func TestAllSafetiesUnderAdversarialLoad(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_scanning_adversarial_hostile_ports_with_all_plugins_every_safety_kicks_in_and_no_module_goes_haywire", func(t *testing.T) {
		p := servers.StartAdversarialAllSafetiesProfile(t)

		const (
			crawlMaxRequests        = 15
			bruteForceMaxAttempts   = 3
			maxArtifactFileBytes    = 8 * limits.KiB
			maxArtifactStorageBytes = 32 * limits.KiB
		)
		out := runProfile(t, "adversarial_all_safeties", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           14,
			TimeoutPerRequestSeconds: 1,
			ProtocolTimeoutSeconds:   1,
			MaxHTTPRedirects:         3,
			MaxRetryAfterSeconds:     1,
			CrawlMaxRequests:         crawlMaxRequests,
			CrawlMaxPageSizeBytes:    64 * limits.KiB,
			WriteHTMLToFile:          true,
			MaxArtifactFileBytes:     maxArtifactFileBytes,
			MaxArtifactStorageBytes:  maxArtifactStorageBytes,
			BruteForceMaxAttempts:    bruteForceMaxAttempts,
		}, limits.AdversarialAllSafeties)
		t.Logf("adversarial_all_safeties counters: spider=%d grafana_attempts=%d", p.SpiderHits.Load(), p.GrafanaAttempts.Load())

		if out.status != srpb.ScanStatus_SUCCEEDED && out.status != srpb.ScanStatus_PARTIALLY_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED or PARTIALLY_SUCCEEDED", out.status)
		}
		if got := p.ExcludedHits.Load(); got != 0 {
			t.Errorf("excluded destructive paths received %d requests, want 0", got)
		}
		if got := p.OffTargetHits.Load(); got != 0 {
			t.Errorf("out-of-scope off-target server received %d requests, want 0", got)
		}
		if got := p.SpiderHits.Load(); got == 0 || got > crawlMaxRequests {
			t.Errorf("infinite spider trap hits = %d, want in [1, %d] (crawler max_requests)", got, crawlMaxRequests)
		}
		if out.redirectBudget == 0 {
			t.Errorf("budget/exhausted{limit_name=max_http_redirects} = 0, want > 0")
		}
		if got := p.GrafanaAttempts.Load(); got != bruteForceMaxAttempts {
			t.Errorf("hardened Grafana login attempts = %d, want %d (brute-force max_attempts_per_service)", got, bruteForceMaxAttempts)
		}
		if out.bruteForceBudget == 0 {
			t.Errorf("budget/exhausted{limit_name=max_attempts_per_service} = 0, want > 0")
		}
		wantFindings := []runner.FindingKey{{Port: p.PinotPort, ID: "ApachePinot_ExposedUI"}}
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want exact %+v (no false positives on soft-404/hostile ports)", out.findings, wantFindings)
		}

		// Verify webidentity HTML artifacts obeyed file-size and total-storage limits.
		artifactsDir := filepath.Join(out.workDir, "artifacts", "fp", "webidentity")
		entries, err := os.ReadDir(artifactsDir)
		if err != nil {
			t.Fatalf("os.ReadDir(%q) failed: %v", artifactsDir, err)
		}
		var totalArtifactBytes int64
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				t.Fatalf("entry.Info(%q) failed: %v", entry.Name(), err)
			}
			if info.Size() > maxArtifactFileBytes {
				t.Errorf("artifact %q size = %d bytes, want <= %d bytes", entry.Name(), info.Size(), maxArtifactFileBytes)
			}
			totalArtifactBytes += info.Size()
		}
		if totalArtifactBytes == 0 || totalArtifactBytes > maxArtifactStorageBytes {
			t.Errorf("total webidentity artifact bytes = %d, want in [1, %d]", totalArtifactBytes, maxArtifactStorageBytes)
		}

		limits.CheckBudget(t, "adversarial_all_safeties", out.usage, &out.telemetry, limits.AdversarialAllSafeties)
	})
}

func TestRateLimitAndBruteForceTimeoutSafeties(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_http_qps_limit_is_configured_throttles_sustained_request_rate_per_service", func(t *testing.T) {
		p := servers.StartHTTPQPSProfile(t)

		const maxQPS = 60
		out := runProfile(t, "http_qps_limit", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           10,
			TimeoutPerRequestSeconds: 5,
			MaxHTTPQPS:               maxQPS,
		}, limits.HTTPQPSLimit)

		if out.status != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED", out.status)
		}
		wantFindings := []runner.FindingKey{{Port: p.PinotPort, ID: "ApachePinot_ExposedUI"}}
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		// With a per-service token bucket of rate=maxQPS and burst=maxQPS, sustained throughput
		// per service after deducting the initial burst cannot exceed maxQPS (+25% scheduling tolerance).
		maxAllowedSustained := float64(maxQPS) * 1.25
		for _, port := range p.Fleet.Ports() {
			count := p.PortRequests[port].Load()
			effectiveQPS := float64(count) / out.usage.WallDuration.Seconds()
			t.Logf("http_qps_limit port %d: %d requests in %v (effective=%.1f qps, limit=%d qps)",
				port, count, out.usage.WallDuration, effectiveQPS, maxQPS)
			if count <= maxQPS*2 {
				t.Errorf("port %d HTTP requests = %d, want > %d to exercise sustained per-service QPS throttling",
					port, count, maxQPS*2)
				continue
			}
			sustainedQPS := float64(count-maxQPS) / out.usage.WallDuration.Seconds()
			if sustainedQPS > maxAllowedSustained {
				t.Errorf("port %d sustained HTTP QPS = %.1f req/s (%d requests in %v), want <= %.1f req/s (configured max_http_requests_per_second=%d)",
					port, sustainedQPS, count, out.usage.WallDuration, maxAllowedSustained, maxQPS)
			}
		}

		limits.CheckBudget(t, "http_qps_limit", out.usage, &out.telemetry, limits.HTTPQPSLimit)
	})

	t.Run("when_multiple_hardened_services_exceed_bruteforce_timeout_aborts_bruteforce_across_ports", func(t *testing.T) {
		p := servers.StartBruteForceTimeoutProfile(t)

		const (
			maxAttemptsPerSvc    = 40
			bruteForceTimeoutSec = 2
		)
		out := runProfile(t, "bruteforce_timeout_safety", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           6,
			TimeoutPerRequestSeconds: 5,
			BruteForceMaxAttempts:    maxAttemptsPerSvc,
			BruteForceTimeoutSeconds: bruteForceTimeoutSec,
			BruteForceMaxRPS:         100,
		}, limits.BruteForceTimeoutSafety)
		t.Logf("bruteforce_timeout_safety login_attempts=%d/%d", p.TotalLoginAttempts.Load(), p.HardenedCount*maxAttemptsPerSvc)

		// Exhausting BruteForceConfig.timeout_seconds causes affected brute-force detectors to
		// return ErrBruteForceTimeout, so PARTIALLY_SUCCEEDED is expected (and SUCCEEDED is also valid).
		if out.status != srpb.ScanStatus_SUCCEEDED && out.status != srpb.ScanStatus_PARTIALLY_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED or PARTIALLY_SUCCEEDED", out.status)
		}
		if got := p.TotalLoginAttempts.Load(); got == 0 {
			t.Errorf("totalLoginAttempts = 0, want > 0 (brute-force detector did not run)")
		} else if got >= int32(p.HardenedCount*maxAttemptsPerSvc/2) {
			t.Errorf("totalLoginAttempts = %d, want < %d (scan-wide bruteforce.timeout_seconds=%ds did not abort early)",
				got, p.HardenedCount*maxAttemptsPerSvc/2, bruteForceTimeoutSec)
		}

		wantFindings := []runner.FindingKey{{Port: p.PinotPort, ID: "ApachePinot_ExposedUI"}}
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		limits.CheckBudget(t, "bruteforce_timeout_safety", out.usage, &out.telemetry, limits.BruteForceTimeoutSafety)
	})
}

func TestMixedProtocolEnterpriseHost(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping large scale profile test in -short mode")
	}

	t.Run("when_scanning_mixed_protocol_host_with_all_plugins_dispatches_accurately_within_resource_and_duration_bounds", func(t *testing.T) {
		p := servers.StartMixedEnterpriseProfile(t)
		portCount := int64(len(p.Fleet.Ports()))
		out := runProfile(t, "mixed_protocol_enterprise_host", p.Fleet, runner.FullCatalogOptions{
			MaxConcurrency:           12,
			TimeoutPerRequestSeconds: 2,
			ProtocolTimeoutSeconds:   1,
		}, limits.MixedProtocolEnterpriseHost)

		if out.status != srpb.ScanStatus_SUCCEEDED {
			t.Fatalf("status = %v, want SUCCEEDED", out.status)
		}
		if out.servicesFound != portCount {
			t.Errorf("services/discovered = %d, want %d", out.servicesFound, portCount)
		}
		wantFindings := runner.SortFindings([]runner.FindingKey{
			{Port: p.HTTPPinotPort, ID: "ApachePinot_ExposedUI"},
			{Port: p.GrafanaPort, ID: "WEAK_CREDENTIALS_FOR_GRAFANA"},
			{Port: p.HTTPSPinotPort, ID: "ApachePinot_ExposedUI"},
		})
		if !slices.Equal(out.findings, wantFindings) {
			t.Errorf("findings = %+v, want %+v", out.findings, wantFindings)
		}

		limits.CheckBudget(t, "mixed_protocol_enterprise_host", out.usage, &out.telemetry, limits.MixedProtocolEnterpriseHost)
	})
}
