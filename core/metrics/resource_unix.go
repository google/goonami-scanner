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
	"fmt"
	"runtime"
	"syscall"
	"time"
)

func readResourceUsage() (resourceUsage, error) {
	var self syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &self); err != nil {
		return resourceUsage{}, fmt.Errorf("reading process rusage: %v", err)
	}

	var children syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_CHILDREN, &children); err != nil {
		return resourceUsage{}, fmt.Errorf("reading children rusage: %v", err)
	}

	return parseRusage(self, children, runtime.GOOS), nil
}

func parseRusage(self, children syscall.Rusage, goos string) resourceUsage {
	return resourceUsage{
		selfCPUSeconds:      cpuSeconds(self),
		childrenCPUSeconds:  cpuSeconds(children),
		selfMaxRSSBytes:     maxRSSBytes(int64(self.Maxrss), goos),
		childrenMaxRSSBytes: maxRSSBytes(int64(children.Maxrss), goos),
	}
}

func cpuSeconds(ru syscall.Rusage) float64 {
	return sanitizeNonNegative(float64(ru.Utime.Nano()+ru.Stime.Nano()) / float64(time.Second))
}

func maxRSSBytes(maxRSS int64, goos string) float64 {
	if maxRSS <= 0 {
		return 0
	}
	if goos == "darwin" {
		return float64(maxRSS)
	}
	return float64(maxRSS) * 1024
}
