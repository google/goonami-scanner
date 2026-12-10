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
	"context"
	"math"

	"github.com/google/goonami-scanner/core/log"
)

type resourceUsage struct {
	selfCPUSeconds      float64
	childrenCPUSeconds  float64
	selfMaxRSSBytes     float64
	childrenMaxRSSBytes float64
}

// RecordResourceUsage observes CPU time and peak resident set size for the
// Goonami process and its waited-for subprocesses on supported platforms.
func RecordResourceUsage(ctx context.Context) {
	recordResourceUsage(ctx, readResourceUsage)
}

func recordResourceUsage(ctx context.Context, read func() (resourceUsage, error)) {
	ctx = log.ContextForModule(ctx, "core/metrics")

	usage, err := read()
	if err != nil {
		log.WarnContextf(ctx, "skipping resource usage metrics: %v", err)
		return
	}

	selfCPU := sanitizeNonNegative(usage.selfCPUSeconds)
	childrenCPU := sanitizeNonNegative(usage.childrenCPUSeconds)
	selfRSS := sanitizeNonNegative(usage.selfMaxRSSBytes)
	childrenRSS := sanitizeNonNegative(usage.childrenMaxRSSBytes)

	ScanCPU.Observe(ctx, selfCPU+childrenCPU)
	ScanCPUSelf.Observe(ctx, selfCPU)
	ScanCPUChildren.Observe(ctx, childrenCPU)
	ScanMemory.Observe(ctx, selfRSS+childrenRSS)
	ScanMemorySelf.Observe(ctx, selfRSS)
	ScanMemoryChildren.Observe(ctx, childrenRSS)
}

func sanitizeNonNegative(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}
