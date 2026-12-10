//go:build unix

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

package metrics

import (
	"syscall"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestParseRusage(t *testing.T) {
	testCases := []struct {
		name     string
		self     syscall.Rusage
		children syscall.Rusage
		goos     string
		want     resourceUsage
	}{
		{
			name: "when_os_is_linux_converts_maxrss_from_kib_to_bytes_and_sums_utime_and_stime",
			self: syscall.Rusage{
				Utime:  syscall.Timeval{Sec: 1, Usec: 250000},
				Stime:  syscall.Timeval{Sec: 0, Usec: 500000},
				Maxrss: 2048,
			},
			children: syscall.Rusage{
				Utime:  syscall.Timeval{Sec: 2, Usec: 0},
				Stime:  syscall.Timeval{Sec: 0, Usec: 750000},
				Maxrss: 4096,
			},
			goos: "linux",
			want: resourceUsage{
				selfCPUSeconds:      1.75,
				childrenCPUSeconds:  2.75,
				selfMaxRSSBytes:     2048 * 1024,
				childrenMaxRSSBytes: 4096 * 1024,
			},
		},
		{
			name: "when_os_is_darwin_keeps_maxrss_in_bytes",
			self: syscall.Rusage{
				Utime:  syscall.Timeval{Sec: 0, Usec: 500000},
				Stime:  syscall.Timeval{Sec: 0, Usec: 250000},
				Maxrss: 8 * 1024 * 1024,
			},
			children: syscall.Rusage{
				Utime:  syscall.Timeval{Sec: 1, Usec: 0},
				Stime:  syscall.Timeval{Sec: 0, Usec: 500000},
				Maxrss: 16 * 1024 * 1024,
			},
			goos: "darwin",
			want: resourceUsage{
				selfCPUSeconds:      0.75,
				childrenCPUSeconds:  1.5,
				selfMaxRSSBytes:     8 * 1024 * 1024,
				childrenMaxRSSBytes: 16 * 1024 * 1024,
			},
		},
		{
			name: "when_rusage_values_are_zero_or_negative_clamps_to_zero",
			self: syscall.Rusage{
				Utime:  syscall.Timeval{Sec: -1, Usec: 0},
				Stime:  syscall.Timeval{Sec: 0, Usec: 0},
				Maxrss: -10,
			},
			children: syscall.Rusage{},
			goos:     "linux",
			want:     resourceUsage{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			got := parseRusage(tc.self, tc.children, tc.goos)
			if diff := cmp.Diff(tc.want, got, cmp.AllowUnexported(resourceUsage{})); diff != "" {
				t.Errorf("parseRusage(%s) diff (-want +got):\n%s", tc.name, diff)
			}
		})
	}
}

func TestRecordResourceUsageLive(t *testing.T) {
	collector := NewCollector()
	SetRecorder(collector)
	t.Cleanup(func() { SetRecorder(nil) })

	RecordResourceUsage(t.Context())

	distributions := []*Distribution{
		ScanCPU,
		ScanCPUSelf,
		ScanCPUChildren,
		ScanMemory,
		ScanMemorySelf,
		ScanMemoryChildren,
	}
	statsByMetric := make(map[*Distribution]Stats, len(distributions))
	for _, metric := range distributions {
		stats, ok := collector.Stats(t.Context(), metric)
		if !ok {
			t.Fatalf("RecordResourceUsage() did not record %s", metric.Name())
		}
		if stats.Count != 1 {
			t.Errorf("RecordResourceUsage() %s count = %d, want 1", metric.Name(), stats.Count)
		}
		if stats.Sum < 0 {
			t.Errorf("RecordResourceUsage() %s sum = %v, want >= 0", metric.Name(), stats.Sum)
		}
		statsByMetric[metric] = stats
	}

	if got := statsByMetric[ScanMemorySelf].Sum; got <= 0 {
		t.Errorf("RecordResourceUsage() %s sum = %v, want > 0", ScanMemorySelf.Name(), got)
	}
	wantCPUSum := statsByMetric[ScanCPUSelf].Sum + statsByMetric[ScanCPUChildren].Sum
	if got := statsByMetric[ScanCPU].Sum; got != wantCPUSum {
		t.Errorf("RecordResourceUsage() %s = %v, want %v (self + children)", ScanCPU.Name(), got, wantCPUSum)
	}
	wantMemorySum := statsByMetric[ScanMemorySelf].Sum + statsByMetric[ScanMemoryChildren].Sum
	if got := statsByMetric[ScanMemory].Sum; got != wantMemorySum {
		t.Errorf("RecordResourceUsage() %s = %v, want %v (self + children)", ScanMemory.Name(), got, wantMemorySum)
	}
}
