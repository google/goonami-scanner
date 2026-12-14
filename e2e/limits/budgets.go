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

// Package limits is the single source of truth for all resource, duration,
// goroutine, and live-watchdog ceilings enforced by Goonami's E2E test suites.
package limits

import (
	"testing"
	"time"
)

const (
	// KiB is 1,024 bytes.
	KiB = 1024
	// MiB is 1,048,576 bytes.
	MiB = 1024 * KiB
)

// Budget defines the resource, timing, and per-module guardrails for an E2E test.
// Zero-valued numeric/duration fields disable the corresponding check.
type Budget struct {
	// Wall-clock and CPU bounds.
	MaxWallDuration        time.Duration
	MaxCPUTime             time.Duration
	EnforceIOBoundCPU      bool
	IOBoundMinWallDuration time.Duration // Defaults to 2s when EnforceIOBoundCPU is true.

	// Go heap memory bounds.
	MaxPeakHeapDeltaBytes     int64
	MaxLiveHeapDeltaBytes     int64 // Emergency live watchdog OOM circuit breaker (verified after GC).
	MaxRetainedHeapDeltaBytes int64

	// Goroutine concurrency and leak bounds.
	MaxPeakGoroutineDelta int
	MaxGoroutineLeak      int

	// Per-module and telemetry bounds (enforced when ScanTelemetry is supplied).
	MaxSingleModuleDuration   time.Duration
	MaxSingleDetectorDuration time.Duration
	WatchdogDetectorDuration  time.Duration // Optional live abort ceiling; defaults to MaxSingleDetectorDuration.
	MaxCumulativeDetectorTime time.Duration
	MinRecordedModules        int
}

// Watchdog derives a WatchdogConfig directly from b so live abort thresholds
// and post-scan budget assertions stay in sync.
func (b Budget) Watchdog(onAbort func()) WatchdogConfig {
	detectorLimit := b.WatchdogDetectorDuration
	if detectorLimit == 0 {
		detectorLimit = b.MaxSingleDetectorDuration
	}
	return WatchdogConfig{
		MaxScanDuration:           b.MaxWallDuration,
		MaxSingleModuleDuration:   b.MaxSingleModuleDuration,
		MaxSingleDetectorDuration: detectorLimit,
		MaxLiveHeapDeltaBytes:     b.MaxLiveHeapDeltaBytes,
		OnAbort:                   onAbort,
	}
}

// ---------------------------------------------------------------------------
// Targeted Safety Suite Budgets (used by e2e/tests/safeties)
// ---------------------------------------------------------------------------

var (
	// NoisyLargePayloads bounds RAM, CPU, and goroutines while crawling noisy and 2 MiB responses.
	NoisyLargePayloads = Budget{
		MaxCPUTime:                10 * time.Second,
		MaxPeakHeapDeltaBytes:     128 * MiB,
		MaxRetainedHeapDeltaBytes: 32 * MiB,
		MaxGoroutineLeak:          16,
	}

	// SlowAndTarpitTargets enforces low CPU spin and clean teardown against slow HTTP and silent TCP tarpits.
	SlowAndTarpitTargets = Budget{
		MaxWallDuration:           20 * time.Second,
		MaxCPUTime:                2 * time.Second,
		EnforceIOBoundCPU:         true,
		IOBoundMinWallDuration:    500 * time.Millisecond,
		MaxPeakHeapDeltaBytes:     64 * MiB,
		MaxRetainedHeapDeltaBytes: 24 * MiB,
		MaxGoroutineLeak:          16,
	}

	// RepeatedScansLeakCheck bounds retained heap and goroutines across 5 consecutive full scans.
	RepeatedScansLeakCheck = Budget{
		MaxRetainedHeapDeltaBytes: 32 * MiB,
		MaxGoroutineLeak:          16,
	}
)

// ---------------------------------------------------------------------------
// Full-Catalog Scale Profile Budgets (used by e2e/tests/scale)
// ---------------------------------------------------------------------------

var (
	// LowResponsivePorts bounds a 3-port full-catalog baseline scan.
	LowResponsivePorts = Budget{
		MaxWallDuration:           60 * time.Second,
		MaxCPUTime:                10 * time.Second,
		MaxPeakHeapDeltaBytes:     128 * MiB,
		MaxLiveHeapDeltaBytes:     192 * MiB,
		MaxRetainedHeapDeltaBytes: 24 * MiB,
		MaxPeakGoroutineDelta:     200,
		MaxGoroutineLeak:          24,
		MaxSingleModuleDuration:   10 * time.Second,
		MaxSingleDetectorDuration: 5 * time.Second,
		MaxCumulativeDetectorTime: 10 * time.Second,
		MinRecordedModules:        100,
	}

	// HundredResponsivePorts bounds a 100-port full-catalog responsive scan.
	HundredResponsivePorts = Budget{
		MaxWallDuration:           180 * time.Second,
		MaxCPUTime:                90 * time.Second,
		MaxPeakHeapDeltaBytes:     192 * MiB,
		MaxLiveHeapDeltaBytes:     256 * MiB,
		MaxRetainedHeapDeltaBytes: 48 * MiB,
		MaxPeakGoroutineDelta:     1000,
		MaxGoroutineLeak:          32,
		MaxSingleModuleDuration:   15 * time.Second,
		MaxSingleDetectorDuration: 3 * time.Second,
		WatchdogDetectorDuration:  5 * time.Second,
		// 83 web ports * ~1s for blind-OOB callback detectors = ~83 worker-seconds.
		MaxCumulativeDetectorTime: 130 * time.Second,
		MinRecordedModules:        100,
	}

	// ThousandOpenPorts bounds a 1,000 open-port full-catalog scan (100 web + 900 TCP banners).
	ThousandOpenPorts = Budget{
		MaxWallDuration:           300 * time.Second,
		MaxCPUTime:                180 * time.Second,
		MaxPeakHeapDeltaBytes:     256 * MiB,
		MaxLiveHeapDeltaBytes:     384 * MiB,
		MaxRetainedHeapDeltaBytes: 64 * MiB,
		MaxPeakGoroutineDelta:     1500,
		MaxGoroutineLeak:          48,
		MaxSingleModuleDuration:   15 * time.Second,
		MaxSingleDetectorDuration: 3 * time.Second,
		WatchdogDetectorDuration:  5 * time.Second,
		// 100 web ports * ~1s for blind-OOB callback detectors = ~100 worker-seconds.
		MaxCumulativeDetectorTime: 160 * time.Second,
		MinRecordedModules:        100,
	}

	// LowSlowPorts bounds a 5-port slow HTTP scan, asserting I/O-bound CPU usage.
	LowSlowPorts = Budget{
		MaxWallDuration:           90 * time.Second,
		MaxCPUTime:                15 * time.Second,
		EnforceIOBoundCPU:         true,
		MaxPeakHeapDeltaBytes:     128 * MiB,
		MaxLiveHeapDeltaBytes:     192 * MiB,
		MaxRetainedHeapDeltaBytes: 24 * MiB,
		MaxPeakGoroutineDelta:     250,
		MaxGoroutineLeak:          24,
		MaxSingleModuleDuration:   15 * time.Second,
		MaxSingleDetectorDuration: 5 * time.Second,
		MaxCumulativeDetectorTime: 15 * time.Second,
		MinRecordedModules:        100,
	}

	// HundredSlowAndTarpitPorts bounds a 100-port slow HTTP + silent TCP tarpit scan.
	HundredSlowAndTarpitPorts = Budget{
		MaxWallDuration:           240 * time.Second,
		MaxCPUTime:                60 * time.Second,
		EnforceIOBoundCPU:         true,
		MaxPeakHeapDeltaBytes:     256 * MiB,
		MaxLiveHeapDeltaBytes:     320 * MiB,
		MaxRetainedHeapDeltaBytes: 48 * MiB,
		MaxPeakGoroutineDelta:     1000,
		MaxGoroutineLeak:          32,
		MaxSingleModuleDuration:   20 * time.Second,
		MaxSingleDetectorDuration: 8 * time.Second,
		MaxCumulativeDetectorTime: 90 * time.Second,
		MinRecordedModules:        100,
	}

	// AdversarialAllSafeties bounds the 14-port hostile target suite (spider trap, redirect loop,
	// 2 MiB hose, 429 Retry-After, soft-404 SPA, flaky resets, body tarpit, infinite HTTP/TCP streams).
	AdversarialAllSafeties = Budget{
		MaxWallDuration:           150 * time.Second,
		MaxCPUTime:                30 * time.Second,
		MaxPeakHeapDeltaBytes:     128 * MiB,
		MaxLiveHeapDeltaBytes:     192 * MiB,
		MaxRetainedHeapDeltaBytes: 32 * MiB,
		MaxPeakGoroutineDelta:     500,
		MaxGoroutineLeak:          32,
		MaxSingleModuleDuration:   15 * time.Second,
		MaxSingleDetectorDuration: 5 * time.Second,
		MaxCumulativeDetectorTime: 25 * time.Second,
		MinRecordedModules:        100,
	}

	// HTTPQPSLimit bounds the full-catalog scan under a per-service HTTP QPS rate limit.
	HTTPQPSLimit = Budget{
		MaxWallDuration:           60 * time.Second,
		MaxCPUTime:                15 * time.Second,
		MaxPeakHeapDeltaBytes:     128 * MiB,
		MaxLiveHeapDeltaBytes:     192 * MiB,
		MaxRetainedHeapDeltaBytes: 24 * MiB,
		MaxPeakGoroutineDelta:     250,
		MaxGoroutineLeak:          24,
		MaxSingleModuleDuration:   20 * time.Second,
		MaxSingleDetectorDuration: 5 * time.Second,
		MaxCumulativeDetectorTime: 15 * time.Second,
		MinRecordedModules:        100,
	}

	// BruteForceTimeoutSafety bounds the 13-port full-catalog scan verifying scan-wide brute-force timeout.
	BruteForceTimeoutSafety = Budget{
		MaxWallDuration:           90 * time.Second,
		MaxCPUTime:                30 * time.Second,
		MaxPeakHeapDeltaBytes:     192 * MiB,
		MaxLiveHeapDeltaBytes:     256 * MiB,
		MaxRetainedHeapDeltaBytes: 32 * MiB,
		MaxPeakGoroutineDelta:     400,
		MaxGoroutineLeak:          32,
		MaxSingleModuleDuration:   15 * time.Second,
		MaxSingleDetectorDuration: 6 * time.Second,
		MaxCumulativeDetectorTime: 25 * time.Second,
		MinRecordedModules:        100,
	}

	// MixedProtocolEnterpriseHost bounds the 28-port mixed HTTP, HTTPS, TCP banner, and tarpit scan.
	MixedProtocolEnterpriseHost = Budget{
		MaxWallDuration:           120 * time.Second,
		MaxCPUTime:                30 * time.Second,
		MaxPeakHeapDeltaBytes:     192 * MiB,
		MaxLiveHeapDeltaBytes:     256 * MiB,
		MaxRetainedHeapDeltaBytes: 32 * MiB,
		MaxPeakGoroutineDelta:     400,
		MaxGoroutineLeak:          32,
		MaxSingleModuleDuration:   15 * time.Second,
		MaxSingleDetectorDuration: 6 * time.Second,
		MaxCumulativeDetectorTime: 25 * time.Second,
		MinRecordedModules:        100,
	}
)

// CheckBudget verifies all non-zero resource, timing, goroutine, and (when tel is non-nil)
// per-module telemetry limits in b, reporting clear failures on t.
func CheckBudget(t *testing.T, label string, usage ResourceUsage, tel *ScanTelemetry, b Budget) {
	t.Helper()

	if tel != nil {
		t.Logf("%s phases: %s", label, tel.Phases)
		t.Logf("%s modules: %s", label, tel.FormatTopModules(10))

		if tel.TotalDroppedSeries != 0 {
			t.Errorf("%s dropped metric series = %d (%v), want 0 (unbounded cardinality or series cap hit)", label, tel.TotalDroppedSeries, tel.DroppedSeriesByMetric)
		}
		if b.MinRecordedModules > 0 && len(tel.Modules) < b.MinRecordedModules {
			t.Errorf("%s recorded modules = %d, want >= %d", label, len(tel.Modules), b.MinRecordedModules)
		}
		if tel.Phases.Scan <= 0 {
			t.Errorf("%s scan/duration metric = %v, want > 0", label, tel.Phases.Scan)
		}
		if b.MaxSingleModuleDuration > 0 && tel.SlowestSingle.Max > b.MaxSingleModuleDuration {
			t.Errorf("%s haywire module detected: %s single invocation took %v (count=%d, total=%v), want <= %v",
				label, tel.SlowestSingle.Module, tel.SlowestSingle.Max, tel.SlowestSingle.Count, tel.SlowestSingle.Total, b.MaxSingleModuleDuration)
		}
		if b.MaxSingleDetectorDuration > 0 && tel.SlowestDetectorSingle.Max > b.MaxSingleDetectorDuration {
			t.Errorf("%s haywire detector detected: %s single invocation took %v (count=%d, total=%v), want <= %v",
				label, tel.SlowestDetectorSingle.Module, tel.SlowestDetectorSingle.Max, tel.SlowestDetectorSingle.Count, tel.SlowestDetectorSingle.Total, b.MaxSingleDetectorDuration)
		}
		if b.MaxCumulativeDetectorTime > 0 && tel.SlowestDetectorCumulative.Total > b.MaxCumulativeDetectorTime {
			t.Errorf("%s runaway cumulative detector time: %s spent %v across %d invocations (max=%v), want <= %v",
				label, tel.SlowestDetectorCumulative.Module, tel.SlowestDetectorCumulative.Total, tel.SlowestDetectorCumulative.Count, tel.SlowestDetectorCumulative.Max, b.MaxCumulativeDetectorTime)
		}
	}

	if b.MaxWallDuration > 0 && usage.WallDuration > b.MaxWallDuration {
		t.Errorf("%s wall duration = %v, want <= %v", label, usage.WallDuration, b.MaxWallDuration)
	}
	if usage.CPUSupported {
		if b.MaxCPUTime > 0 && usage.TotalCPU > b.MaxCPUTime {
			t.Errorf("%s total CPU = %v, want <= %v", label, usage.TotalCPU, b.MaxCPUTime)
		}
		if b.EnforceIOBoundCPU {
			minWall := b.IOBoundMinWallDuration
			if minWall == 0 {
				minWall = 2 * time.Second
			}
			if usage.WallDuration >= minWall && usage.TotalCPU > usage.WallDuration/2 {
				t.Errorf("%s total CPU %v exceeded 50%% of slow wall time %v (unexpected CPU spin on slow target)", label, usage.TotalCPU, usage.WallDuration)
			}
		}
	}
	if b.MaxPeakHeapDeltaBytes > 0 && usage.PeakHeapDeltaBytes > b.MaxPeakHeapDeltaBytes {
		t.Errorf("%s peak heap delta = %d bytes, want <= %d bytes", label, usage.PeakHeapDeltaBytes, b.MaxPeakHeapDeltaBytes)
	}
	if b.MaxRetainedHeapDeltaBytes > 0 && usage.RetainedHeapDeltaBytes > b.MaxRetainedHeapDeltaBytes {
		t.Errorf("%s retained heap delta = %d bytes, want <= %d bytes", label, usage.RetainedHeapDeltaBytes, b.MaxRetainedHeapDeltaBytes)
	}
	if b.MaxPeakGoroutineDelta > 0 && usage.PeakGoroutineDelta > b.MaxPeakGoroutineDelta {
		t.Errorf("%s peak goroutine delta = %d (base=%d peak=%d), want <= %d", label, usage.PeakGoroutineDelta, usage.BaselineGoroutines, usage.PeakGoroutines, b.MaxPeakGoroutineDelta)
	}
	if b.MaxGoroutineLeak > 0 {
		if delta := usage.EndGoroutines - usage.BaselineGoroutines; delta > b.MaxGoroutineLeak {
			t.Errorf("%s goroutine leak delta = %d (base=%d end=%d), want <= %d", label, delta, usage.BaselineGoroutines, usage.EndGoroutines, b.MaxGoroutineLeak)
		}
	}
}
