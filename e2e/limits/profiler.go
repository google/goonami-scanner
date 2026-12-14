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
	runtimemetrics "runtime/metrics"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/goonami-scanner/core/metrics"
)

// ResourceUsage captures RAM, CPU, wall-clock duration, and goroutine telemetry
// observed while executing a profiled workload.
type ResourceUsage struct {
	WallDuration           time.Duration
	UserCPU                time.Duration
	SysCPU                 time.Duration
	TotalCPU               time.Duration
	CPUSupported           bool
	BaselineHeapBytes      uint64
	PeakHeapBytes          uint64
	PeakHeapDeltaBytes     int64
	TotalAllocDeltaBytes   uint64
	PostGCHeapBytes        uint64
	RetainedHeapDeltaBytes int64
	BaselineGoroutines     int
	PeakGoroutines         int
	PeakGoroutineDelta     int
	EndGoroutines          int
}

// String formats ResourceUsage into a concise human-readable summary for test logs.
func (u ResourceUsage) String() string {
	cpuStr := "unsupported"
	if u.CPUSupported {
		cpuRatio := 0.0
		if u.WallDuration > 0 {
			cpuRatio = float64(u.TotalCPU) / float64(u.WallDuration)
		}
		cpuStr = fmt.Sprintf("total=%v (user=%v sys=%v, %.2fx cores)",
			u.TotalCPU.Round(time.Millisecond),
			u.UserCPU.Round(time.Millisecond),
			u.SysCPU.Round(time.Millisecond),
			cpuRatio,
		)
	}
	return fmt.Sprintf(
		"wall=%v cpu=[%s] heap=[baseline=%.2fMiB peak=%.2fMiB peak_delta=%+.2fMiB total_alloc=%.2fMiB retained_delta=%+.2fMiB] goroutines=[base=%d peak=%d peak_delta=%+d end=%d]",
		u.WallDuration.Round(time.Millisecond),
		cpuStr,
		float64(u.BaselineHeapBytes)/MiB,
		float64(u.PeakHeapBytes)/MiB,
		float64(u.PeakHeapDeltaBytes)/MiB,
		float64(u.TotalAllocDeltaBytes)/MiB,
		float64(u.RetainedHeapDeltaBytes)/MiB,
		u.BaselineGoroutines,
		u.PeakGoroutines,
		u.PeakGoroutineDelta,
		u.EndGoroutines,
	)
}

// MeasureResources executes fn while sampling Go heap allocation, process CPU time,
// and goroutine counts. Callers should close ephemeral servers inside fn if they want
// EndGoroutines and RetainedHeapDeltaBytes to reflect fully torn-down resources.
func MeasureResources(fn func()) ResourceUsage {
	runtime.GC()
	runtime.GC()

	var beforeMem runtime.MemStats
	runtime.ReadMemStats(&beforeMem)
	baseGoroutines := runtime.NumGoroutine()
	userBefore, sysBefore, cpuOK := processCPUTime()

	peakHeap := beforeMem.HeapAlloc
	peakGoroutines := baseGoroutines

	stopCh := make(chan struct{})
	var (
		samplerWG sync.WaitGroup
		stopOnce  sync.Once
	)
	stopSampler := func() {
		stopOnce.Do(func() {
			close(stopCh)
			samplerWG.Wait()
		})
	}
	samplerWG.Add(1)
	go func() {
		defer samplerWG.Done()
		ticker := time.NewTicker(15 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				if heapBytes := readHeapObjectBytes(); heapBytes > peakHeap {
					peakHeap = heapBytes
				}
				if g := runtime.NumGoroutine(); g > peakGoroutines {
					peakGoroutines = g
				}
			}
		}
	}()
	defer stopSampler()

	start := time.Now()
	fn()
	wall := time.Since(start)

	stopSampler()

	userAfter, sysAfter, cpuAfterOK := processCPUTime()
	var afterImmediate runtime.MemStats
	runtime.ReadMemStats(&afterImmediate)
	if afterImmediate.HeapAlloc > peakHeap {
		peakHeap = afterImmediate.HeapAlloc
	}
	if g := runtime.NumGoroutine(); g > peakGoroutines {
		peakGoroutines = g
	}

	endGoroutines := WaitForGoroutinesToSettle(baseGoroutines+2, 500*time.Millisecond)

	runtime.GC()
	runtime.GC()
	var afterGC runtime.MemStats
	runtime.ReadMemStats(&afterGC)

	var userCPU, sysCPU time.Duration
	supported := cpuOK && cpuAfterOK
	if supported {
		userCPU = max(userAfter-userBefore, 0)
		sysCPU = max(sysAfter-sysBefore, 0)
	}

	var totalAllocDelta uint64
	if afterImmediate.TotalAlloc >= beforeMem.TotalAlloc {
		totalAllocDelta = afterImmediate.TotalAlloc - beforeMem.TotalAlloc
	}

	return ResourceUsage{
		WallDuration:           wall,
		UserCPU:                userCPU,
		SysCPU:                 sysCPU,
		TotalCPU:               userCPU + sysCPU,
		CPUSupported:           supported,
		BaselineHeapBytes:      beforeMem.HeapAlloc,
		PeakHeapBytes:          peakHeap,
		PeakHeapDeltaBytes:     int64(peakHeap) - int64(beforeMem.HeapAlloc),
		TotalAllocDeltaBytes:   totalAllocDelta,
		PostGCHeapBytes:        afterGC.HeapAlloc,
		RetainedHeapDeltaBytes: int64(afterGC.HeapAlloc) - int64(beforeMem.HeapAlloc),
		BaselineGoroutines:     baseGoroutines,
		PeakGoroutines:         peakGoroutines,
		PeakGoroutineDelta:     peakGoroutines - baseGoroutines,
		EndGoroutines:          endGoroutines,
	}
}

// WaitForGoroutinesToSettle polls runtime.NumGoroutine until it drops to at most target
// or maxWait elapses, returning the final observed count.
func WaitForGoroutinesToSettle(target int, maxWait time.Duration) int {
	deadline := time.Now().Add(maxWait)
	for {
		cur := runtime.NumGoroutine()
		if cur <= target || time.Now().After(deadline) {
			return cur
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// PhaseDurations summarizes the scan phase timings recorded in Goonami's metrics collector.
type PhaseDurations struct {
	Scan        time.Duration
	PortScan    time.Duration
	Fingerprint time.Duration
	Detect      time.Duration
}

// String formats PhaseDurations into a concise summary for test logs.
func (p PhaseDurations) String() string {
	return fmt.Sprintf("scan=%v (portscan=%v fingerprint=%v detect=%v)",
		p.Scan.Round(time.Millisecond),
		p.PortScan.Round(time.Millisecond),
		p.Fingerprint.Round(time.Millisecond),
		p.Detect.Round(time.Millisecond),
	)
}

// ModuleDurationSummary summarizes all recorded invocations of a single scanner module.
type ModuleDurationSummary struct {
	Module string
	Count  int64
	Total  time.Duration
	Min    time.Duration
	Max    time.Duration
	Errors int64
}

// Avg returns the mean per-invocation duration for this module.
func (m ModuleDurationSummary) Avg() time.Duration {
	if m.Count <= 0 {
		return 0
	}
	return time.Duration(int64(m.Total) / m.Count)
}

// ScanTelemetry captures phase durations, per-module latency summaries, and metric
// cardinality health extracted from a scan's metrics.Collector.
type ScanTelemetry struct {
	Phases                    PhaseDurations
	Modules                   []ModuleDurationSummary
	SlowestSingle             ModuleDurationSummary
	SlowestDetectorSingle     ModuleDurationSummary
	SlowestDetectorCumulative ModuleDurationSummary
	DroppedSeriesByMetric     map[string]int64
	TotalDroppedSeries        int64
}

// CollectScanTelemetry extracts end-to-end phase timings, per-module duration
// statistics, error counts, and dropped-series counts from collector.
func CollectScanTelemetry(collector *metrics.Collector) ScanTelemetry {
	if collector == nil {
		return ScanTelemetry{}
	}
	ctx := context.Background()

	distSum := func(m *metrics.Distribution) time.Duration {
		stats, ok := collector.Stats(ctx, m)
		if !ok {
			return 0
		}
		return secondsToDuration(stats.Sum)
	}

	tel := ScanTelemetry{
		Phases: PhaseDurations{
			Scan:        distSum(metrics.ScanDuration),
			PortScan:    distSum(metrics.PortScanDuration),
			Fingerprint: distSum(metrics.FingerprintDuration),
			Detect:      distSum(metrics.DetectDuration),
		},
		DroppedSeriesByMetric: make(map[string]int64),
	}

	for _, m := range metrics.Declared() {
		if dropped := collector.DroppedObservations(m); dropped > 0 {
			tel.DroppedSeriesByMetric[m.Name()] = dropped
			tel.TotalDroppedSeries += dropped
		}
	}

	errorsByModule := make(map[string]int64)
	for _, s := range collector.Series() {
		if s.Metric.Name() != metrics.ModuleErrors.Name() {
			continue
		}
		if mod := labelValue(s.Labels, metrics.LabelModule); mod != "" {
			errorsByModule[mod] += s.Value()
		}
	}

	for _, s := range collector.Series() {
		if s.Metric.Name() != metrics.ModuleDuration.Name() {
			continue
		}
		mod := labelValue(s.Labels, metrics.LabelModule)
		if mod == "" {
			continue
		}
		st := s.Stats()
		summary := ModuleDurationSummary{
			Module: mod,
			Count:  st.Count,
			Total:  secondsToDuration(st.Sum),
			Min:    secondsToDuration(st.Min),
			Max:    secondsToDuration(st.Max),
			Errors: errorsByModule[mod],
		}
		tel.Modules = append(tel.Modules, summary)

		if summary.Max > tel.SlowestSingle.Max {
			tel.SlowestSingle = summary
		}
		if strings.HasPrefix(mod, "dt/") {
			if summary.Max > tel.SlowestDetectorSingle.Max {
				tel.SlowestDetectorSingle = summary
			}
			if summary.Total > tel.SlowestDetectorCumulative.Total {
				tel.SlowestDetectorCumulative = summary
			}
		}
	}

	slices.SortFunc(tel.Modules, func(a, b ModuleDurationSummary) int {
		if a.Total != b.Total {
			if a.Total > b.Total {
				return -1
			}
			return 1
		}
		if a.Max != b.Max {
			if a.Max > b.Max {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Module, b.Module)
	})

	return tel
}

// FormatTopModules formats the slowest topN modules (by cumulative duration) and
// highlights the single slowest invocation for diagnostic logging.
func (t ScanTelemetry) FormatTopModules(topN int) string {
	if len(t.Modules) == 0 {
		return "no module durations recorded"
	}
	limit := min(topN, len(t.Modules))
	var b strings.Builder
	fmt.Fprintf(&b, "modules=%d slowest_single=%s(max=%v,count=%d) slowest_dt_single=%s(max=%v,count=%d) top%d=[",
		len(t.Modules),
		t.SlowestSingle.Module, t.SlowestSingle.Max.Round(time.Millisecond), t.SlowestSingle.Count,
		t.SlowestDetectorSingle.Module, t.SlowestDetectorSingle.Max.Round(time.Millisecond), t.SlowestDetectorSingle.Count,
		limit,
	)
	for i := range limit {
		if i > 0 {
			b.WriteString(", ")
		}
		m := t.Modules[i]
		fmt.Fprintf(&b, "%s(total=%v,max=%v,avg=%v,n=%d,err=%d)",
			m.Module,
			m.Total.Round(time.Millisecond),
			m.Max.Round(time.Millisecond),
			m.Avg().Round(time.Millisecond),
			m.Count,
			m.Errors,
		)
	}
	b.WriteByte(']')
	return b.String()
}

func readHeapObjectBytes() uint64 {
	samples := [1]runtimemetrics.Sample{{Name: "/memory/classes/heap/objects:bytes"}}
	runtimemetrics.Read(samples[:])
	return samples[0].Value.Uint64()
}

func secondsToDuration(secs float64) time.Duration {
	if secs <= 0 {
		return 0
	}
	return time.Duration(secs * float64(time.Second))
}

func labelValue(labels []metrics.Label, key metrics.LabelKey) string {
	for _, l := range labels {
		if l.Key == key {
			return l.Value
		}
	}
	return ""
}
