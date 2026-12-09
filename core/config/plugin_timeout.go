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

var errPluginDeadline = fmt.Errorf("%w: %w", ErrPluginTimeout, context.DeadlineExceeded)

// PluginTimeout returns the scan-wide active runtime limit configured for the
// given module name. A duration <= 0 indicates no limit.
func (c *Config) PluginTimeout(moduleName string) time.Duration {
	if c == nil {
		return 0
	}

	perf := c.GlobalConfig().GetPerformance()
	if secs, ok := perf.GetPluginTimeoutSeconds()[moduleName]; ok {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}

	secs := perf.GetDefaultPluginTimeoutSeconds()
	if secs <= 0 {
		return 0
	}
	return time.Duration(secs) * time.Second
}

// RunPlugin executes fn under this Config's shared active wall-clock runtime
// budget for moduleName. Only wall-clock time while at least one RunPlugin call
// for moduleName is active counts toward its budget. If the budget is already
// exhausted, RunPlugin returns an error wrapping ErrPluginTimeout and
// context.DeadlineExceeded without calling fn. If the budget expires while fn is
// running, the context passed to fn is canceled and RunPlugin wraps
// ErrPluginTimeout and context.DeadlineExceeded on return.
func (c *Config) RunPlugin(ctx context.Context, moduleName string, fn func(context.Context) error) error {
	if c == nil {
		if err := ctx.Err(); err != nil {
			return err
		}
		return fn(ctx)
	}

	budget := c.pluginBudget(moduleName)
	return budget.run(ctx, func() time.Duration {
		return c.PluginTimeout(moduleName)
	}, ErrPluginTimeout, errPluginDeadline, fn)
}

func (c *Config) pluginBudget(moduleName string) *activeBudget {
	c.pluginMu.Lock()
	defer c.pluginMu.Unlock()

	if c.pluginBudgets == nil {
		c.pluginBudgets = make(map[string]*activeBudget)
	}
	b, ok := c.pluginBudgets[moduleName]
	if !ok {
		b = &activeBudget{
			nowFn:     c.pluginNowFn,
			afterFunc: c.pluginAfterFunc,
		}
		c.pluginBudgets[moduleName] = b
	}
	return b
}

func (c *Config) stopPluginBudgets() {
	c.pluginMu.Lock()
	budgets := make([]*activeBudget, 0, len(c.pluginBudgets))
	for _, b := range c.pluginBudgets {
		budgets = append(budgets, b)
	}
	c.pluginMu.Unlock()

	for _, b := range budgets {
		b.stop()
	}
}
