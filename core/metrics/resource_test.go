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
	"errors"
	"math"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestRecordResourceUsage(t *testing.T) {
	testCases := []struct {
		name     string
		read     func() (resourceUsage, error)
		wantNone bool
		want     map[*Distribution]float64
	}{
		{
			name: "when_self_and_children_usage_are_present_records_totals_and_parts",
			read: func() (resourceUsage, error) {
				return resourceUsage{
					selfCPUSeconds:      1.25,
					childrenCPUSeconds:  3.5,
					selfMaxRSSBytes:     64 * 1024 * 1024,
					childrenMaxRSSBytes: 128 * 1024 * 1024,
				}, nil
			},
			want: map[*Distribution]float64{
				ScanCPU:            4.75,
				ScanCPUSelf:        1.25,
				ScanCPUChildren:    3.5,
				ScanMemory:         192 * 1024 * 1024,
				ScanMemorySelf:     64 * 1024 * 1024,
				ScanMemoryChildren: 128 * 1024 * 1024,
			},
		},
		{
			name: "when_no_children_ran_records_zero_for_children_and_self_as_total",
			read: func() (resourceUsage, error) {
				return resourceUsage{
					selfCPUSeconds:  0.75,
					selfMaxRSSBytes: 32 * 1024 * 1024,
				}, nil
			},
			want: map[*Distribution]float64{
				ScanCPU:            0.75,
				ScanCPUSelf:        0.75,
				ScanCPUChildren:    0,
				ScanMemory:         32 * 1024 * 1024,
				ScanMemorySelf:     32 * 1024 * 1024,
				ScanMemoryChildren: 0,
			},
		},
		{
			name: "when_usage_contains_negative_or_non_finite_values_clamps_to_zero",
			read: func() (resourceUsage, error) {
				return resourceUsage{
					selfCPUSeconds:      -2.0,
					childrenCPUSeconds:  math.NaN(),
					selfMaxRSSBytes:     math.Inf(1),
					childrenMaxRSSBytes: math.Inf(-1),
				}, nil
			},
			want: map[*Distribution]float64{
				ScanCPU:            0,
				ScanCPUSelf:        0,
				ScanCPUChildren:    0,
				ScanMemory:         0,
				ScanMemorySelf:     0,
				ScanMemoryChildren: 0,
			},
		},
		{
			name: "when_reading_usage_fails_records_nothing",
			read: func() (resourceUsage, error) {
				return resourceUsage{}, errors.New("rusage unavailable")
			},
			wantNone: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			collector := NewCollector()
			SetRecorder(collector)
			t.Cleanup(func() { SetRecorder(nil) })

			recordResourceUsage(t.Context(), tc.read)

			if tc.wantNone {
				if got := collector.Series(); len(got) != 0 {
					t.Errorf("recordResourceUsage(%s) recorded %d series, want 0", tc.name, len(got))
				}
				return
			}

			for metric, wantVal := range tc.want {
				got, ok := collector.Stats(t.Context(), metric)
				if !ok {
					t.Errorf("recordResourceUsage(%s) %s missing, want sample %v", tc.name, metric.Name(), wantVal)
					continue
				}
				wantStats := Stats{
					Count: 1,
					Sum:   wantVal,
					Min:   wantVal,
					Max:   wantVal,
				}
				if diff := cmp.Diff(wantStats, got); diff != "" {
					t.Errorf("recordResourceUsage(%s) %s stats diff (-want +got):\n%s", tc.name, metric.Name(), diff)
				}
			}
		})
	}
}
