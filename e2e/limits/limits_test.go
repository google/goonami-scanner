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

package limits

import (
	"strings"
	"testing"
	"time"
)

func TestBudgetWatchdog(t *testing.T) {
	tests := []struct {
		name              string
		budget            Budget
		wantDetectorLimit time.Duration
		wantModuleLimit   time.Duration
		wantScanLimit     time.Duration
		wantLiveHeapLimit int64
	}{
		{
			name: "defaults_detector_limit_to_max_single_detector_duration",
			budget: Budget{
				MaxWallDuration:           60 * time.Second,
				MaxSingleModuleDuration:   10 * time.Second,
				MaxSingleDetectorDuration: 5 * time.Second,
				MaxLiveHeapDeltaBytes:     128 * MiB,
			},
			wantDetectorLimit: 5 * time.Second,
			wantModuleLimit:   10 * time.Second,
			wantScanLimit:     60 * time.Second,
			wantLiveHeapLimit: 128 * MiB,
		},
		{
			name: "uses_explicit_watchdog_detector_duration_override",
			budget: Budget{
				MaxWallDuration:           180 * time.Second,
				MaxSingleModuleDuration:   15 * time.Second,
				MaxSingleDetectorDuration: 3 * time.Second,
				WatchdogDetectorDuration:  5 * time.Second,
				MaxLiveHeapDeltaBytes:     256 * MiB,
			},
			wantDetectorLimit: 5 * time.Second,
			wantModuleLimit:   15 * time.Second,
			wantScanLimit:     180 * time.Second,
			wantLiveHeapLimit: 256 * MiB,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			called := false
			wd := tc.budget.Watchdog(func() { called = true })
			if wd.MaxSingleDetectorDuration != tc.wantDetectorLimit {
				t.Errorf("MaxSingleDetectorDuration = %v, want %v", wd.MaxSingleDetectorDuration, tc.wantDetectorLimit)
			}
			if wd.MaxSingleModuleDuration != tc.wantModuleLimit {
				t.Errorf("MaxSingleModuleDuration = %v, want %v", wd.MaxSingleModuleDuration, tc.wantModuleLimit)
			}
			if wd.MaxScanDuration != tc.wantScanLimit {
				t.Errorf("MaxScanDuration = %v, want %v", wd.MaxScanDuration, tc.wantScanLimit)
			}
			if wd.MaxLiveHeapDeltaBytes != tc.wantLiveHeapLimit {
				t.Errorf("MaxLiveHeapDeltaBytes = %d, want %d", wd.MaxLiveHeapDeltaBytes, tc.wantLiveHeapLimit)
			}
			if wd.OnAbort == nil {
				t.Fatal("OnAbort = nil, want callback")
			}
			wd.OnAbort()
			if !called {
				t.Error("OnAbort callback was not invoked")
			}
		})
	}
}

func TestEvaluateWatchdog(t *testing.T) {
	tests := []struct {
		name        string
		wd          WatchdogConfig
		inFlight    []inFlightEntry
		scanElapsed time.Duration
		wantKind    WatchdogViolationKind
		wantModule  string
	}{
		{
			name: "when_within_all_limits_returns_nil",
			wd: WatchdogConfig{
				MaxScanDuration:           10 * time.Second,
				MaxSingleModuleDuration:   5 * time.Second,
				MaxSingleDetectorDuration: 2 * time.Second,
			},
			inFlight: []inFlightEntry{
				{module: "dt/fast", target: "127.0.0.1:8080", startedAt: time.Now().Add(-100 * time.Millisecond)},
			},
			scanElapsed: 500 * time.Millisecond,
		},
		{
			name: "when_detector_exceeds_detector_limit_flags_hung_module",
			wd: WatchdogConfig{
				MaxScanDuration:           30 * time.Second,
				MaxSingleModuleDuration:   10 * time.Second,
				MaxSingleDetectorDuration: 2 * time.Second,
			},
			inFlight: []inFlightEntry{
				{module: "dt/slow_detector", target: "127.0.0.1:8080", startedAt: time.Now().Add(-3 * time.Second)},
			},
			scanElapsed: 4 * time.Second,
			wantKind:    WatchdogViolationHungModule,
			wantModule:  "dt/slow_detector",
		},
		{
			name: "when_non_detector_exceeds_module_limit_flags_hung_module",
			wd: WatchdogConfig{
				MaxScanDuration:           30 * time.Second,
				MaxSingleModuleDuration:   2 * time.Second,
				MaxSingleDetectorDuration: 1 * time.Second,
			},
			inFlight: []inFlightEntry{
				{module: "fp/slow_fp", target: "127.0.0.1:8080", startedAt: time.Now().Add(-3 * time.Second)},
			},
			scanElapsed: 4 * time.Second,
			wantKind:    WatchdogViolationHungModule,
			wantModule:  "fp/slow_fp",
		},
		{
			name: "when_scan_exceeds_max_duration_flags_scan_timeout",
			wd: WatchdogConfig{
				MaxScanDuration:         5 * time.Second,
				MaxSingleModuleDuration: 10 * time.Second,
			},
			inFlight: []inFlightEntry{
				{module: "fp/crawler", target: "127.0.0.1:8080", startedAt: time.Now().Add(-1 * time.Second)},
			},
			scanElapsed: 6 * time.Second,
			wantKind:    WatchdogViolationScanTimeout,
			wantModule:  "fp/crawler",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewTrackingRunner(nil)
			for i, entry := range tc.inFlight {
				tr.tracker.active[uint64(i+1)] = entry
			}
			got := EvaluateWatchdog(tc.wd, tr, time.Now().Add(-tc.scanElapsed), 0)
			if tc.wantKind == "" {
				if got != nil {
					t.Fatalf("EvaluateWatchdog() = %v, want nil", got)
				}
				return
			}
			if got == nil {
				t.Fatalf("EvaluateWatchdog() = nil, want violation %q", tc.wantKind)
			}
			if got.Kind != tc.wantKind {
				t.Errorf("Kind = %q, want %q", got.Kind, tc.wantKind)
			}
			if !got.MentionsModule(tc.wantModule) {
				t.Errorf("MentionsModule(%q) = false, error=%q", tc.wantModule, got.Error())
			}
			if !strings.Contains(got.Error(), tc.wantModule) {
				t.Errorf("Error() = %q, want substring %q", got.Error(), tc.wantModule)
			}
		})
	}
}
