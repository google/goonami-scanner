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
	"context"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/runner/simplerunner"

	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

// WatchdogViolationKind classifies why the live scan watchdog aborted a scan.
type WatchdogViolationKind string

const (
	// WatchdogViolationHungModule indicates a single module invocation stayed in flight
	// longer than MaxSingleModuleDuration or MaxSingleDetectorDuration.
	WatchdogViolationHungModule WatchdogViolationKind = "hung_module"
	// WatchdogViolationHeapSpike indicates live heap growth (still retained after GC)
	// exceeded MaxLiveHeapDeltaBytes while modules were executing.
	WatchdogViolationHeapSpike WatchdogViolationKind = "heap_spike"
	// WatchdogViolationScanTimeout indicates total scan wall duration exceeded MaxScanDuration.
	WatchdogViolationScanTimeout WatchdogViolationKind = "scan_timeout"
)

// InFlightModule describes a module invocation currently executing inside a scan.
type InFlightModule struct {
	Module    string
	Target    string
	StartedAt time.Time
	Elapsed   time.Duration
}

// WatchdogConfig configures live guardrails monitored while a scan is executing.
// Zero values disable the corresponding check, except PollInterval which defaults to 50ms.
type WatchdogConfig struct {
	MaxScanDuration           time.Duration
	MaxSingleModuleDuration   time.Duration
	MaxSingleDetectorDuration time.Duration
	MaxLiveHeapDeltaBytes     int64
	PollInterval              time.Duration
	// OnAbort is invoked immediately when the watchdog aborts a scan so callers can close
	// local test servers and unblock rogue modules stuck on network I/O.
	OnAbort func()
	// ExtraDetectors registers additional VulnDetector instances directly on the per-scan
	// runner without mutating global module registries.
	ExtraDetectors []module.VulnDetector
}

// WatchdogError describes a live safety violation detected by the scan watchdog.
type WatchdogError struct {
	Kind           WatchdogViolationKind
	Culprit        InFlightModule
	InFlight       []InFlightModule
	HeapDeltaBytes int64
	Limit          string
	ScanElapsed    time.Duration
}

// Error formats the watchdog violation with the offending module name, target endpoint,
// exceeded threshold, and all modules currently in flight.
func (e *WatchdogError) Error() string {
	if e == nil {
		return ""
	}
	inFlightStr := formatInFlightModules(e.InFlight, 8)
	switch e.Kind {
	case WatchdogViolationHungModule:
		return fmt.Sprintf(
			"watchdog aborted scan (%s): offending module %q on %s ran for %v (limit %s; scan elapsed %v); in-flight=[%s]",
			e.Kind,
			e.Culprit.Module,
			e.Culprit.Target,
			e.Culprit.Elapsed.Round(time.Millisecond),
			e.Limit,
			e.ScanElapsed.Round(time.Millisecond),
			inFlightStr,
		)
	case WatchdogViolationHeapSpike:
		return fmt.Sprintf(
			"watchdog aborted scan (%s): live heap delta %.2fMiB exceeded limit %s (scan elapsed %v); offending module %q on %s (running %v); in-flight=[%s]",
			e.Kind,
			float64(e.HeapDeltaBytes)/MiB,
			e.Limit,
			e.ScanElapsed.Round(time.Millisecond),
			e.Culprit.Module,
			e.Culprit.Target,
			e.Culprit.Elapsed.Round(time.Millisecond),
			inFlightStr,
		)
	default:
		return fmt.Sprintf(
			"watchdog aborted scan (%s): total scan duration %v exceeded limit %s; offending module %q on %s (running %v); in-flight=[%s]",
			e.Kind,
			e.ScanElapsed.Round(time.Millisecond),
			e.Limit,
			e.Culprit.Module,
			e.Culprit.Target,
			e.Culprit.Elapsed.Round(time.Millisecond),
			inFlightStr,
		)
	}
}

// MentionsModule reports whether name matches the primary culprit or any module
// that was in flight when the watchdog aborted the scan.
func (e *WatchdogError) MentionsModule(name string) bool {
	if e == nil {
		return false
	}
	if e.Culprit.Module == name {
		return true
	}
	for _, m := range e.InFlight {
		if m.Module == name {
			return true
		}
	}
	return false
}

// EvaluateWatchdog checks whether any guardrail in wd is currently breached given the
// in-flight modules tracked by tr, scanStart, and pre-scan baseHeapBytes.
func EvaluateWatchdog(wd WatchdogConfig, tr *TrackingRunner, scanStart time.Time, baseHeapBytes uint64) *WatchdogError {
	now := time.Now()
	scanElapsed := now.Sub(scanStart)
	inFlight := tr.Snapshot(now)

	if culprit, limit, violated := findHungModule(inFlight, wd); violated {
		return &WatchdogError{
			Kind:        WatchdogViolationHungModule,
			Culprit:     culprit,
			InFlight:    inFlight,
			Limit:       limit.String(),
			ScanElapsed: scanElapsed,
		}
	}

	if wd.MaxLiveHeapDeltaBytes > 0 {
		if delta := int64(readHeapObjectBytes()) - int64(baseHeapBytes); delta > wd.MaxLiveHeapDeltaBytes {
			// Confirm with a GC cycle so transient garbage before GOGC fires does not
			// trigger false positives, while retained/unbounded reads still trip.
			runtime.GC()
			var ms runtime.MemStats
			runtime.ReadMemStats(&ms)
			if delta = int64(ms.HeapAlloc) - int64(baseHeapBytes); delta > wd.MaxLiveHeapDeltaBytes {
				inFlight = tr.Snapshot(time.Now())
				var culprit InFlightModule
				if len(inFlight) > 0 {
					culprit = inFlight[0]
				}
				return &WatchdogError{
					Kind:           WatchdogViolationHeapSpike,
					Culprit:        culprit,
					InFlight:       inFlight,
					HeapDeltaBytes: delta,
					Limit:          fmt.Sprintf("%.2fMiB", float64(wd.MaxLiveHeapDeltaBytes)/MiB),
					ScanElapsed:    time.Since(scanStart),
				}
			}
		}
	}

	if wd.MaxScanDuration > 0 && scanElapsed > wd.MaxScanDuration {
		var culprit InFlightModule
		if len(inFlight) > 0 {
			culprit = inFlight[0]
		}
		return &WatchdogError{
			Kind:        WatchdogViolationScanTimeout,
			Culprit:     culprit,
			InFlight:    inFlight,
			Limit:       wd.MaxScanDuration.String(),
			ScanElapsed: scanElapsed,
		}
	}

	return nil
}

func findHungModule(inFlight []InFlightModule, wd WatchdogConfig) (InFlightModule, time.Duration, bool) {
	for _, m := range inFlight {
		limit := wd.MaxSingleModuleDuration
		if strings.HasPrefix(m.Module, "dt/") && wd.MaxSingleDetectorDuration > 0 {
			if limit == 0 || wd.MaxSingleDetectorDuration < limit {
				limit = wd.MaxSingleDetectorDuration
			}
		}
		if limit > 0 && m.Elapsed > limit {
			return m, limit, true
		}
	}
	return InFlightModule{}, 0, false
}

func formatInFlightModules(inFlight []InFlightModule, maxShown int) string {
	if len(inFlight) == 0 {
		return "none"
	}
	limit := min(maxShown, len(inFlight))
	var b strings.Builder
	for i := range limit {
		if i > 0 {
			b.WriteString(", ")
		}
		m := inFlight[i]
		fmt.Fprintf(&b, "%s@%s(%v)", m.Module, m.Target, m.Elapsed.Round(time.Millisecond))
	}
	if len(inFlight) > limit {
		fmt.Fprintf(&b, ", +%d more", len(inFlight)-limit)
	}
	return b.String()
}

type inFlightEntry struct {
	module    string
	target    string
	startedAt time.Time
}

type inFlightTracker struct {
	mu     sync.Mutex
	nextID uint64
	active map[uint64]inFlightEntry
}

func newInFlightTracker() *inFlightTracker {
	return &inFlightTracker{
		active: make(map[uint64]inFlightEntry),
	}
}

func (tr *inFlightTracker) start(moduleName, target string) uint64 {
	tr.mu.Lock()
	defer tr.mu.Unlock()
	tr.nextID++
	id := tr.nextID
	tr.active[id] = inFlightEntry{
		module:    moduleName,
		target:    target,
		startedAt: time.Now(),
	}
	return id
}

func (tr *inFlightTracker) stop(id uint64) {
	tr.mu.Lock()
	delete(tr.active, id)
	tr.mu.Unlock()
}

func (tr *inFlightTracker) snapshot(now time.Time) []InFlightModule {
	tr.mu.Lock()
	out := make([]InFlightModule, 0, len(tr.active))
	for _, entry := range tr.active {
		elapsed := max(now.Sub(entry.startedAt), 0)
		out = append(out, InFlightModule{
			Module:    entry.module,
			Target:    entry.target,
			StartedAt: entry.startedAt,
			Elapsed:   elapsed,
		})
	}
	tr.mu.Unlock()

	slices.SortFunc(out, func(a, b InFlightModule) int {
		if a.Elapsed != b.Elapsed {
			if a.Elapsed > b.Elapsed {
				return -1
			}
			return 1
		}
		if a.Module != b.Module {
			return strings.Compare(a.Module, b.Module)
		}
		return strings.Compare(a.Target, b.Target)
	})
	return out
}

// TrackingRunner wraps a SimpleRunner to record every in-flight module invocation
// so the live watchdog can immediately identify hung or OOM-spiking modules.
type TrackingRunner struct {
	base    *simplerunner.SimpleRunner
	tracker *inFlightTracker
}

// NewTrackingRunner returns a runner.Runner wrapping base with in-flight module tracking.
func NewTrackingRunner(base *simplerunner.SimpleRunner) *TrackingRunner {
	return &TrackingRunner{
		base:    base,
		tracker: newInFlightTracker(),
	}
}

// Snapshot returns all currently executing modules sorted longest-running first.
func (r *TrackingRunner) Snapshot(now time.Time) []InFlightModule {
	return r.tracker.snapshot(now)
}

// RegisterPortScanner wraps ps with in-flight tracking before registering it on base.
func (r *TrackingRunner) RegisterPortScanner(ctx context.Context, ps module.PortScanner) error {
	if ps == nil {
		return r.base.RegisterPortScanner(ctx, nil)
	}
	return r.base.RegisterPortScanner(ctx, &trackedPortScanner{
		PortScanner: ps,
		tracker:     r.tracker,
	})
}

// RegisterFingerprinter wraps fp with in-flight tracking before registering it on base.
func (r *TrackingRunner) RegisterFingerprinter(ctx context.Context, fp module.Fingerprinter) error {
	if fp == nil {
		return r.base.RegisterFingerprinter(ctx, nil)
	}
	return r.base.RegisterFingerprinter(ctx, &trackedFingerprinter{
		Fingerprinter: fp,
		tracker:       r.tracker,
	})
}

// RegisterDetector wraps dt with in-flight tracking before registering it on base.
func (r *TrackingRunner) RegisterDetector(ctx context.Context, dt module.VulnDetector) error {
	if dt == nil {
		return r.base.RegisterDetector(ctx, nil)
	}
	return r.base.RegisterDetector(ctx, &trackedDetector{
		VulnDetector: dt,
		tracker:      r.tracker,
	})
}

// Run executes the underlying SimpleRunner scan.
func (r *TrackingRunner) Run(ctx context.Context, target string) (*srpb.ScanResults, error) {
	return r.base.Run(ctx, target)
}

type trackedPortScanner struct {
	module.PortScanner
	tracker *inFlightTracker
}

func (p *trackedPortScanner) Scan(ctx context.Context, target string) (*rpb.PortScanningReport, error) {
	id := p.tracker.start(p.Name(), target)
	defer p.tracker.stop(id)
	return p.PortScanner.Scan(ctx, target)
}

type trackedFingerprinter struct {
	module.Fingerprinter
	tracker *inFlightTracker
}

func (f *trackedFingerprinter) Fingerprint(ctx context.Context, service *netservice.NetworkService) ([]*netservice.NetworkService, error) {
	id := f.tracker.start(f.Name(), formatServiceTarget(service))
	defer f.tracker.stop(id)
	return f.Fingerprinter.Fingerprint(ctx, service)
}

type trackedDetector struct {
	module.VulnDetector
	tracker *inFlightTracker
}

func (d *trackedDetector) Advisories() []*vulnpb.Vulnerability {
	return d.VulnDetector.Advisories()
}

func (d *trackedDetector) Detect(ctx context.Context, service *netservice.NetworkService) (*dpb.DetectionReportList, error) {
	id := d.tracker.start(d.Name(), formatServiceTarget(service))
	defer d.tracker.stop(id)
	return d.VulnDetector.Detect(ctx, service)
}

func formatServiceTarget(service *netservice.NetworkService) string {
	if service == nil {
		return "unknown"
	}
	if authority, err := netendpoint.ToURIAuthority(service.Proto().GetNetworkEndpoint()); err == nil && authority != "" {
		return authority
	}
	return "unknown"
}
