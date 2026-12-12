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
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	bfpb "github.com/google/goonami-scanner/common/bruteforce/bruteforce_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
)

func newPluginBudgetConfig(defaultSeconds int32, perPlugin map[string]int32, clock *fakeClock) *Config {
	cfg := FromProto(cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			Performance: cpb.GlobalConfig_Performance_builder{
				DefaultPluginTimeoutSeconds: new(defaultSeconds),
				PluginTimeoutSeconds:        perPlugin,
			}.Build(),
		}.Build(),
	}.Build())
	cfg.pluginNowFn = clock.Now
	cfg.pluginAfterFunc = clock.AfterFunc
	return cfg
}

func TestPluginTimeout(t *testing.T) {
	tests := []struct {
		name       string
		cfg        func(t *testing.T) *Config
		overrides  []string
		moduleName string
		want       time.Duration
	}{
		{
			name: "when_default_config_returns_zero",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return Default()
			},
			moduleName: "fp/webidentity",
			want:       0,
		},
		{
			name: "when_config_is_nil_returns_zero",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return nil
			},
			moduleName: "fp/webidentity",
			want:       0,
		},
		{
			name: "when_default_plugin_timeout_is_positive_returns_default_duration",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Performance: cpb.GlobalConfig_Performance_builder{
							DefaultPluginTimeoutSeconds: new(int32(1200)),
						}.Build(),
					}.Build(),
				}.Build())
			},
			moduleName: "dt/example",
			want:       20 * time.Minute,
		},
		{
			name: "when_default_plugin_timeout_is_negative_returns_zero",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Performance: cpb.GlobalConfig_Performance_builder{
							DefaultPluginTimeoutSeconds: new(int32(-5)),
						}.Build(),
					}.Build(),
				}.Build())
			},
			moduleName: "dt/example",
			want:       0,
		},
		{
			name: "when_per_plugin_timeout_is_set_overrides_default",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Performance: cpb.GlobalConfig_Performance_builder{
							DefaultPluginTimeoutSeconds: new(int32(1200)),
							PluginTimeoutSeconds: map[string]int32{
								"fp/webidentity": 600,
							},
						}.Build(),
					}.Build(),
				}.Build())
			},
			moduleName: "fp/webidentity",
			want:       10 * time.Minute,
		},
		{
			name: "when_per_plugin_timeout_is_zero_disables_default_for_that_plugin",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Performance: cpb.GlobalConfig_Performance_builder{
							DefaultPluginTimeoutSeconds: new(int32(1200)),
							PluginTimeoutSeconds: map[string]int32{
								"fp/webidentity": 0,
							},
						}.Build(),
					}.Build(),
				}.Build())
			},
			moduleName: "fp/webidentity",
			want:       0,
		},
		{
			name: "when_per_plugin_timeout_is_negative_disables_default_for_that_plugin",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Performance: cpb.GlobalConfig_Performance_builder{
							DefaultPluginTimeoutSeconds: new(int32(1200)),
							PluginTimeoutSeconds: map[string]int32{
								"fp/webidentity": -1,
							},
						}.Build(),
					}.Build(),
				}.Build())
			},
			moduleName: "fp/webidentity",
			want:       0,
		},
		{
			name: "when_unmatched_plugin_falls_back_to_default",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Performance: cpb.GlobalConfig_Performance_builder{
							DefaultPluginTimeoutSeconds: new(int32(1200)),
							PluginTimeoutSeconds: map[string]int32{
								"fp/webidentity": 600,
							},
						}.Build(),
					}.Build(),
				}.Build())
			},
			moduleName: "ps/nmap",
			want:       20 * time.Minute,
		},
		{
			name: "when_overridden_via_apply_overrides_returns_overridden_durations",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				return Default()
			},
			overrides: []string{
				"globalcfg.performance.default_plugin_timeout_seconds=90",
				"globalcfg.performance.plugin_timeout_seconds.fp/webidentity=45",
			},
			moduleName: "fp/webidentity",
			want:       45 * time.Second,
		},
		{
			name: "when_loaded_from_textproto_file_parses_limits",
			cfg: func(t *testing.T) *Config {
				t.Helper()
				cfgPath := filepath.Join(t.TempDir(), "config.textproto")
				content := `
globalcfg: {
  performance: {
    default_plugin_timeout_seconds: 1200
    plugin_timeout_seconds: {
      key: "fp/webidentity"
      value: 600
    }
  }
}
`
				if err := os.WriteFile(cfgPath, []byte(content), 0644); err != nil {
					t.Fatalf("os.WriteFile(%q) unexpected error: %v", cfgPath, err)
				}
				cfg, err := FromFile(cfgPath)
				if err != nil {
					t.Fatalf("FromFile(%q) unexpected error: %v", cfgPath, err)
				}
				return cfg
			},
			moduleName: "fp/webidentity",
			want:       10 * time.Minute,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := tc.cfg(t)
			if len(tc.overrides) > 0 {
				if err := cfg.ApplyOverrides(t.Context(), tc.overrides); err != nil {
					t.Fatalf("ApplyOverrides(%v) unexpected error: %v", tc.overrides, err)
				}
			}

			if got := cfg.PluginTimeout(tc.moduleName); got != tc.want {
				t.Errorf("PluginTimeout(%q) = %v, want %v", tc.moduleName, got, tc.want)
			}
		})
	}
}

func TestRunPlugin(t *testing.T) {
	tests := []struct {
		name           string
		nilConfig      bool
		defaultSeconds int32
		perPlugin      map[string]int32
		moduleName     string
		steps          []budgetStep
	}{
		{
			name:           "when_timeout_disabled_allows_unlimited_execution",
			defaultSeconds: 0,
			moduleName:     "fp/webidentity",
			steps: []budgetStep{
				{
					activeAdvance: time.Hour,
					wantCalled:    true,
				},
				{
					activeAdvance: time.Hour,
					wantCalled:    true,
				},
			},
		},
		{
			name:       "when_config_is_nil_runs_without_budget",
			nilConfig:  true,
			moduleName: "fp/webidentity",
			steps: []budgetStep{
				{
					activeAdvance: time.Hour,
					wantCalled:    true,
				},
			},
		},
		{
			name:           "when_caller_context_already_canceled_returns_context_canceled",
			defaultSeconds: 10,
			moduleName:     "fp/webidentity",
			steps: []budgetStep{
				{
					preCancel:   true,
					wantCalled:  false,
					wantErrs:    []error{context.Canceled},
					wantNotErrs: []error{ErrPluginTimeout, context.DeadlineExceeded},
				},
			},
		},
		{
			name:           "when_caller_context_canceled_mid_run_returns_context_canceled_and_deducts_elapsed",
			defaultSeconds: 10,
			moduleName:     "fp/webidentity",
			steps: []budgetStep{
				{
					activeAdvance: 6 * time.Second,
					cancelDuring:  true,
					wantCalled:    true,
					wantErrs:      []error{context.Canceled},
					wantNotErrs:   []error{ErrPluginTimeout, context.DeadlineExceeded},
				},
				{
					activeAdvance: 4 * time.Second,
					wantCalled:    true,
					wantErrs:      []error{ErrPluginTimeout, context.DeadlineExceeded},
					wantNotErrs:   []error{context.Canceled},
				},
			},
		},
		{
			name:           "when_budget_expires_mid_run_cancels_context_and_returns_plugin_timeout",
			defaultSeconds: 20,
			perPlugin:      map[string]int32{"fp/webidentity": 10},
			moduleName:     "fp/webidentity",
			steps: []budgetStep{
				{
					activeAdvance: 10 * time.Second,
					wantCalled:    true,
					wantErrs:      []error{ErrPluginTimeout, context.DeadlineExceeded},
					wantNotErrs:   []error{context.Canceled},
				},
			},
		},
		{
			name:           "when_budget_already_exhausted_skips_fn_and_returns_plugin_timeout",
			defaultSeconds: 10,
			moduleName:     "fp/webidentity",
			steps: []budgetStep{
				{
					activeAdvance: 10 * time.Second,
					wantCalled:    true,
					wantErrs:      []error{ErrPluginTimeout, context.DeadlineExceeded},
					wantNotErrs:   []error{context.Canceled},
				},
				{
					wantCalled:  false,
					wantErrs:    []error{ErrPluginTimeout, context.DeadlineExceeded},
					wantNotErrs: []error{context.Canceled},
				},
			},
		},
		{
			name:           "when_idle_between_runs_pauses_timer_and_accumulates_only_active_time",
			defaultSeconds: 10,
			moduleName:     "fp/webidentity",
			steps: []budgetStep{
				{
					activeAdvance: 6 * time.Second,
					wantCalled:    true,
				},
				{
					idleBefore:    time.Hour,
					activeAdvance: 3 * time.Second,
					wantCalled:    true,
				},
				{
					idleBefore:    time.Hour,
					activeAdvance: 1 * time.Second,
					wantCalled:    true,
					wantErrs:      []error{ErrPluginTimeout, context.DeadlineExceeded},
					wantNotErrs:   []error{context.Canceled},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			var cfg *Config
			if !tc.nilConfig {
				cfg = newPluginBudgetConfig(tc.defaultSeconds, tc.perPlugin, clock)
			}

			for i, step := range tc.steps {
				if step.idleBefore > 0 {
					clock.Advance(step.idleBefore)
				}

				stepCtx, cancel := context.WithCancel(t.Context())
				if step.preCancel {
					cancel()
				}

				called := false
				err := cfg.RunPlugin(stepCtx, tc.moduleName, func(pluginCtx context.Context) error {
					called = true
					if _, hasDeadline := pluginCtx.Deadline(); hasDeadline {
						t.Errorf("step %d: pluginCtx has a deadline, want no synthetic deadline", i)
					}
					if step.activeAdvance > 0 {
						clock.Advance(step.activeAdvance)
					}
					if step.cancelDuring {
						cancel()
					}
					return pluginCtx.Err()
				})
				cancel()

				if called != step.wantCalled {
					t.Errorf("step %d: RunPlugin(%q) called = %t, want %t", i, tc.moduleName, called, step.wantCalled)
				}
				if len(step.wantErrs) == 0 && err != nil {
					t.Errorf("step %d: RunPlugin(%q) error = %v, want nil", i, tc.moduleName, err)
				}
				for _, wantErr := range step.wantErrs {
					if !errors.Is(err, wantErr) {
						t.Errorf("step %d: RunPlugin(%q) error = %v, want errors.Is(_, %v) = true", i, tc.moduleName, err, wantErr)
					}
				}
				for _, notErr := range step.wantNotErrs {
					if errors.Is(err, notErr) {
						t.Errorf("step %d: RunPlugin(%q) error = %v, want errors.Is(_, %v) = false", i, tc.moduleName, err, notErr)
					}
				}
			}

			if got := clock.ActiveTimerCount(); got != 0 {
				t.Errorf("ActiveTimerCount() = %d, want 0 after RunPlugin steps finish", got)
			}
		})
	}
}

func TestRunPlugin_IndependentBudgetsPerPlugin(t *testing.T) {
	clock := newFakeClock()
	cfg := newPluginBudgetConfig(20, map[string]int32{
		"fp/webidentity": 10,
	}, clock)

	err := cfg.RunPlugin(t.Context(), "fp/webidentity", func(pluginCtx context.Context) error {
		clock.Advance(10 * time.Second)
		return pluginCtx.Err()
	})
	if !errors.Is(err, ErrPluginTimeout) {
		t.Fatalf("RunPlugin(%q) error = %v, want %v", "fp/webidentity", err, ErrPluginTimeout)
	}

	otherErr := cfg.RunPlugin(t.Context(), "fp/other", func(pluginCtx context.Context) error {
		clock.Advance(15 * time.Second)
		return pluginCtx.Err()
	})
	if otherErr != nil {
		t.Errorf("RunPlugin(%q) after %q exhausted = %v, want nil", "fp/other", "fp/webidentity", otherErr)
	}
}

func TestRunPlugin_ConcurrentOverlap(t *testing.T) {
	tests := []struct {
		name              string
		timeoutSeconds    int32
		secondStartDelay  time.Duration
		firstFinishAfter  time.Duration
		secondFinishAfter time.Duration
		wantFirstErrs     []error
		wantSecondErrs    []error
		wantFollowUpErrs  []error
	}{
		{
			name:              "when_concurrent_runs_finish_within_budget_counts_shared_wall_clock",
			timeoutSeconds:    10,
			secondStartDelay:  2 * time.Second,
			firstFinishAfter:  3 * time.Second,
			secondFinishAfter: 2 * time.Second,
			wantFollowUpErrs:  nil,
		},
		{
			name:              "when_concurrent_runs_overlap_shares_wall_clock_budget_and_cancels_all_on_expiry",
			timeoutSeconds:    10,
			secondStartDelay:  4 * time.Second,
			firstFinishAfter:  6 * time.Second,
			secondFinishAfter: 0,
			wantFirstErrs:     []error{ErrPluginTimeout, context.DeadlineExceeded},
			wantSecondErrs:    []error{ErrPluginTimeout, context.DeadlineExceeded},
			wantFollowUpErrs:  []error{ErrPluginTimeout, context.DeadlineExceeded},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			cfg := newPluginBudgetConfig(tc.timeoutSeconds, nil, clock)

			firstEntered := make(chan struct{})
			proceedFirst := make(chan struct{})
			secondEntered := make(chan struct{})
			proceedSecond := make(chan struct{})

			var wg sync.WaitGroup
			var firstErr, secondErr error

			wg.Add(1)
			go func() {
				defer wg.Done()
				firstErr = cfg.RunPlugin(t.Context(), "fp/webidentity", func(pluginCtx context.Context) error {
					close(firstEntered)
					select {
					case <-proceedFirst:
					case <-pluginCtx.Done():
					}
					return pluginCtx.Err()
				})
			}()

			<-firstEntered
			clock.Advance(tc.secondStartDelay)

			wg.Add(1)
			go func() {
				defer wg.Done()
				secondErr = cfg.RunPlugin(t.Context(), "fp/webidentity", func(pluginCtx context.Context) error {
					close(secondEntered)
					select {
					case <-proceedSecond:
					case <-pluginCtx.Done():
					}
					return pluginCtx.Err()
				})
			}()

			<-secondEntered
			if tc.firstFinishAfter > 0 {
				clock.Advance(tc.firstFinishAfter)
			}
			close(proceedFirst)

			if tc.secondFinishAfter > 0 {
				clock.Advance(tc.secondFinishAfter)
			}
			close(proceedSecond)

			wg.Wait()

			if len(tc.wantFirstErrs) == 0 && firstErr != nil {
				t.Errorf("first RunPlugin() error = %v, want nil", firstErr)
			}
			for _, wantErr := range tc.wantFirstErrs {
				if !errors.Is(firstErr, wantErr) {
					t.Errorf("first RunPlugin() error = %v, want %v", firstErr, wantErr)
				}
			}

			if len(tc.wantSecondErrs) == 0 && secondErr != nil {
				t.Errorf("second RunPlugin() error = %v, want nil", secondErr)
			}
			for _, wantErr := range tc.wantSecondErrs {
				if !errors.Is(secondErr, wantErr) {
					t.Errorf("second RunPlugin() error = %v, want %v", secondErr, wantErr)
				}
			}

			followUpErr := cfg.RunPlugin(t.Context(), "fp/webidentity", func(pluginCtx context.Context) error {
				return pluginCtx.Err()
			})
			if len(tc.wantFollowUpErrs) == 0 && followUpErr != nil {
				t.Errorf("follow-up RunPlugin() error = %v, want nil", followUpErr)
			}
			for _, wantErr := range tc.wantFollowUpErrs {
				if !errors.Is(followUpErr, wantErr) {
					t.Errorf("follow-up RunPlugin() error = %v, want %v", followUpErr, wantErr)
				}
			}

			if got := clock.ActiveTimerCount(); got != 0 {
				t.Errorf("ActiveTimerCount() = %d, want 0", got)
			}
		})
	}
}

func TestRunPlugin_CloseStopsActiveTimers(t *testing.T) {
	clock := newFakeClock()
	cfg := newPluginBudgetConfig(600, nil, clock)
	if err := cfg.CreateDirectories(t.TempDir()); err != nil {
		t.Fatalf("CreateDirectories() unexpected error: %v", err)
	}

	modules := []string{"fp/webidentity", "dt/example"}
	entered := make(chan struct{}, len(modules))
	done := make(chan error, len(modules))

	for _, mod := range modules {
		go func(name string) {
			done <- cfg.RunPlugin(t.Context(), name, func(pluginCtx context.Context) error {
				entered <- struct{}{}
				<-pluginCtx.Done()
				return pluginCtx.Err()
			})
		}(mod)
	}

	for range modules {
		<-entered
	}
	if got := clock.ActiveTimerCount(); got != len(modules) {
		t.Fatalf("ActiveTimerCount() = %d, want %d while active", got, len(modules))
	}

	if err := cfg.Close(t.Context()); err != nil {
		t.Fatalf("Close() unexpected error: %v", err)
	}
	if got := clock.ActiveTimerCount(); got != 0 {
		t.Errorf("ActiveTimerCount() after Close() = %d, want 0", got)
	}

	for range modules {
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("RunPlugin() error after Close() = %v, want %v", err, context.Canceled)
		}
	}
}

func TestRunPlugin_WithNestedBruteForce(t *testing.T) {
	tests := []struct {
		name              string
		pluginSeconds     int32
		bruteForceSeconds int32
		advance           time.Duration
		wantErr           error
		wantNotErr        error
		wantFollowUpBFErr error
	}{
		{
			name:              "when_bruteforce_budget_expires_first_returns_bruteforce_timeout",
			pluginSeconds:     20,
			bruteForceSeconds: 10,
			advance:           10 * time.Second,
			wantErr:           ErrBruteForceTimeout,
			wantNotErr:        ErrPluginTimeout,
			wantFollowUpBFErr: ErrBruteForceTimeout,
		},
		{
			name:              "when_plugin_budget_expires_first_returns_plugin_timeout_and_preserves_bruteforce_remaining",
			pluginSeconds:     10,
			bruteForceSeconds: 20,
			advance:           10 * time.Second,
			wantErr:           ErrPluginTimeout,
			wantNotErr:        ErrBruteForceTimeout,
			wantFollowUpBFErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			cfg := FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						DefaultPluginTimeoutSeconds: new(tc.pluginSeconds),
					}.Build(),
				}.Build(),
				Plugins: cpb.PluginsConfig_builder{
					Bruteforce: bfpb.BruteForceConfig_builder{
						TimeoutSeconds: new(tc.bruteForceSeconds),
					}.Build(),
				}.Build(),
			}.Build())
			cfg.pluginNowFn = clock.Now
			cfg.pluginAfterFunc = clock.AfterFunc
			cfg.bfBudget.nowFn = clock.Now
			cfg.bfBudget.afterFunc = clock.AfterFunc

			err := cfg.RunPlugin(t.Context(), "dt/wk/ssh", func(pluginCtx context.Context) error {
				return cfg.RunBruteForce(pluginCtx, func(bfCtx context.Context) error {
					clock.Advance(tc.advance)
					return bfCtx.Err()
				})
			})
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("nested RunPlugin/RunBruteForce error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("nested RunPlugin/RunBruteForce error = %v, want context.DeadlineExceeded", err)
			}
			if errors.Is(err, tc.wantNotErr) {
				t.Errorf("nested RunPlugin/RunBruteForce error = %v, did not want %v", err, tc.wantNotErr)
			}

			followUpErr := cfg.RunBruteForce(t.Context(), func(bfCtx context.Context) error {
				return bfCtx.Err()
			})
			if tc.wantFollowUpBFErr == nil && followUpErr != nil {
				t.Errorf("follow-up RunBruteForce error = %v, want nil", followUpErr)
			}
			if tc.wantFollowUpBFErr != nil && !errors.Is(followUpErr, tc.wantFollowUpBFErr) {
				t.Errorf("follow-up RunBruteForce error = %v, want %v", followUpErr, tc.wantFollowUpBFErr)
			}

			if got := clock.ActiveTimerCount(); got != 0 {
				t.Errorf("ActiveTimerCount() = %d, want 0", got)
			}
		})
	}
}

func TestResolvePluginTimeout(t *testing.T) {
	tests := []struct {
		name          string
		cfg           *Config
		moduleName    string
		moduleTimeout func() (time.Duration, bool)
		want          time.Duration
	}{
		{
			name:       "when_config_is_nil_returns_zero",
			cfg:        nil,
			moduleName: "dt/wk/ssh",
			moduleTimeout: func() (time.Duration, bool) {
				return 20 * time.Minute, true
			},
			want: 0,
		},
		{
			name: "when_module_timeout_is_set_overrides_default",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						DefaultPluginTimeoutSeconds: new(int32(300)),
					}.Build(),
				}.Build(),
			}.Build()),
			moduleName: "dt/wk/ssh",
			moduleTimeout: func() (time.Duration, bool) {
				return 20 * time.Minute, true
			},
			want: 20 * time.Minute,
		},
		{
			name: "when_module_timeout_is_zero_disables_default",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						DefaultPluginTimeoutSeconds: new(int32(300)),
					}.Build(),
				}.Build(),
			}.Build()),
			moduleName: "dt/wk/ssh",
			moduleTimeout: func() (time.Duration, bool) {
				return 0, true
			},
			want: 0,
		},
		{
			name: "when_module_timeout_is_absent_falls_back_to_default",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						DefaultPluginTimeoutSeconds: new(int32(300)),
					}.Build(),
				}.Build(),
			}.Build()),
			moduleName: "dt/wk/ssh",
			moduleTimeout: func() (time.Duration, bool) {
				return 20 * time.Minute, false
			},
			want: 5 * time.Minute,
		},
		{
			name: "when_per_plugin_override_is_set_overrides_module_timeout",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						DefaultPluginTimeoutSeconds: new(int32(300)),
						PluginTimeoutSeconds: map[string]int32{
							"dt/adkweakcreds": 900,
						},
					}.Build(),
				}.Build(),
			}.Build()),
			moduleName: "dt/adkweakcreds",
			moduleTimeout: func() (time.Duration, bool) {
				return 20 * time.Minute, true
			},
			want: 15 * time.Minute,
		},
		{
			name: "when_per_plugin_override_is_zero_disables_module_timeout",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						DefaultPluginTimeoutSeconds: new(int32(300)),
						PluginTimeoutSeconds: map[string]int32{
							"dt/adkweakcreds": 0,
						},
					}.Build(),
				}.Build(),
			}.Build()),
			moduleName: "dt/adkweakcreds",
			moduleTimeout: func() (time.Duration, bool) {
				return 20 * time.Minute, true
			},
			want: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.ResolvePluginTimeout(tc.moduleName, tc.moduleTimeout); got != tc.want {
				t.Errorf("ResolvePluginTimeout(%q) = %v, want %v", tc.moduleName, got, tc.want)
			}
		})
	}
}

func TestRunPluginWithModuleTimeout(t *testing.T) {
	tests := []struct {
		name        string
		defaultSecs int32
		perPlugin   map[string]int32
		bfSecs      int32
		advance     time.Duration
		wantErr     error
	}{
		{
			name:        "when_bruteforce_timeout_configured_overrides_shorter_default",
			defaultSecs: 5,
			bfSecs:      20,
			advance:     10 * time.Second,
			wantErr:     nil,
		},
		{
			name:        "when_bruteforce_timeout_configured_expires_at_bruteforce_limit",
			defaultSecs: 5,
			bfSecs:      20,
			advance:     20 * time.Second,
			wantErr:     ErrPluginTimeout,
		},
		{
			name:        "when_explicit_plugin_timeout_overrides_longer_bruteforce_timeout",
			defaultSecs: 30,
			perPlugin:   map[string]int32{"dt/adkweakcreds": 10},
			bfSecs:      20,
			advance:     10 * time.Second,
			wantErr:     ErrPluginTimeout,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			clock := newFakeClock()
			cfg := FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						DefaultPluginTimeoutSeconds: new(tc.defaultSecs),
						PluginTimeoutSeconds:        tc.perPlugin,
					}.Build(),
				}.Build(),
				Plugins: cpb.PluginsConfig_builder{
					Bruteforce: bfpb.BruteForceConfig_builder{
						TimeoutSeconds: new(tc.bfSecs),
					}.Build(),
				}.Build(),
			}.Build())
			cfg.pluginNowFn = clock.Now
			cfg.pluginAfterFunc = clock.AfterFunc

			err := cfg.RunPluginWithModuleTimeout(t.Context(), "dt/adkweakcreds", cfg.ConfiguredBruteForceTimeout, func(pluginCtx context.Context) error {
				clock.Advance(tc.advance)
				return pluginCtx.Err()
			})
			if tc.wantErr == nil {
				if err != nil {
					t.Errorf("RunPluginWithModuleTimeout() error = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) || !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("RunPluginWithModuleTimeout() error = %v, want errors.Is(_, %v) and context.DeadlineExceeded", err, tc.wantErr)
			}
		})
	}
}
