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

package config

import (
	"context"
	"fmt"
	"time"
)

var errBruteForceDeadline = fmt.Errorf("%w: %w", ErrBruteForceTimeout, context.DeadlineExceeded)

// BruteForceTimeout returns the scan-wide active brute-force time limit from the
// configuration. A duration <= 0 indicates no limit.
func (c *Config) BruteForceTimeout() time.Duration {
	if c == nil {
		return 0
	}
	return secondsToDuration(c.PluginsConfig().GetBruteforce().GetTimeoutSeconds())
}

// ConfiguredBruteForceTimeout returns the scan-wide brute-force time limit when
// plugins.bruteforce.timeout_seconds is explicitly set in the config. A
// configured value <= 0 returns (0, true) so callers can disable default plugin
// timeouts without falling back.
func (c *Config) ConfiguredBruteForceTimeout() (time.Duration, bool) {
	if c == nil || !c.PluginsConfig().GetBruteforce().HasTimeoutSeconds() {
		return 0, false
	}
	return secondsToDuration(c.PluginsConfig().GetBruteforce().GetTimeoutSeconds()), true
}

func secondsToDuration(secs int32) time.Duration {
	if secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// RunBruteForce executes fn under this Config's shared active brute-force wall-clock
// time budget. Only wall-clock time while at least one RunBruteForce call is active
// counts toward the budget. If the budget is already exhausted, RunBruteForce returns
// an error wrapping ErrBruteForceTimeout and context.DeadlineExceeded without calling fn.
// If the budget expires while fn is running, the context passed to fn is canceled and
// RunBruteForce wraps ErrBruteForceTimeout and context.DeadlineExceeded on return.
func (c *Config) RunBruteForce(ctx context.Context, fn func(context.Context) error) error {
	if c == nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(ctx)
	}

	return c.bfBudget.run(ctx, c.BruteForceTimeout, ErrBruteForceTimeout, errBruteForceDeadline, fn)
}
