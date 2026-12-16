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
	"errors"
	"os"
	"path"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
)

const (
	validConfig   = "testdata/valid.textproto"
	invalidConfig = "testdata/invalid.textproto"
)

func TestFromFile(t *testing.T) {
	tests := []struct {
		name    string
		path    string
		wantErr error
	}{
		{
			name:    "when_config_is_valid_returns_no_error",
			path:    validConfig,
			wantErr: nil,
		},
		{
			name:    "when_config_is_invalid_returns_error",
			path:    invalidConfig,
			wantErr: ErrConfigUnmarshal,
		},
		{
			name:    "when_file_not_found_returns_error",
			path:    "not/existing/path",
			wantErr: ErrConfigRead,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := FromFile(tt.path)
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("FromFile() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestCreateDirectories(t *testing.T) {
	tests := []struct {
		name string
		// setup is a function run before CreateDirectories() is called. It returns the working
		// directory that should be passed to CreateDirectories().
		setup   func(t *testing.T) string
		wantErr error
	}{
		{
			name: "when_workdir_is_valid_creates_all_directories",
			setup: func(t *testing.T) string {
				t.Helper()
				return t.TempDir()
			},
			wantErr: nil,
		},
		{
			name: "when_workdir_is_empty_returns_error",
			setup: func(t *testing.T) string {
				t.Helper()
				return ""
			},
			wantErr: ErrWorkDirEmpty,
		},
		{
			name: "when_tempdir_creation_fails_because_file_exists_returns_error",
			setup: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				if err := os.WriteFile(path.Join(dir, "tempfiles"), []byte(""), 0644); err != nil {
					t.Fatalf("cannot create tempfiles file: %v", err)
				}
				return dir
			},
			wantErr: ErrCreateDir,
		},
		{
			name: "when_workdir_does_not_exist_returns_error",
			setup: func(t *testing.T) string {
				t.Helper()
				return path.Join("path", "to", "a", "non-existing", "directory")
			},
			wantErr: ErrWorkDirAccess,
		},
		{
			name: "when_artifactsdir_creation_fails_because_file_exists_returns_error",
			setup: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				if err := os.WriteFile(path.Join(dir, "artifacts"), []byte(""), 0644); err != nil {
					t.Fatalf("cannot create artifacts file: %v", err)
				}
				return dir
			},
			wantErr: ErrCreateDir,
		},
		{
			name: "when_cachedir_creation_fails_because_file_exists_returns_error",
			setup: func(t *testing.T) string {
				t.Helper()
				dir := t.TempDir()
				if err := os.WriteFile(path.Join(dir, "cache"), []byte(""), 0644); err != nil {
					t.Fatalf("cannot create cache file: %v", err)
				}
				return dir
			},
			wantErr: ErrCreateDir,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := FromFile(validConfig)
			if err != nil {
				t.Fatalf("Failed to load config for test: %v", err)
			}

			workDir := tt.setup(t)

			if err = cfg.CreateDirectories(workDir); !errors.Is(err, tt.wantErr) {
				t.Errorf("CreateDirectories() error = %v, wantErr %v", err, tt.wantErr)
			}

			if tt.wantErr != nil {
				return
			}

			if _, err := os.Stat(cfg.WorkingDirectory()); err != nil {
				t.Errorf("Working directory %q not created: %v", cfg.WorkingDirectory(), err)
			}
			if _, err := os.Stat(cfg.TempDirectory()); err != nil {
				t.Errorf("Temp directory %q not created: %v", cfg.TempDirectory(), err)
			}
			if _, err := os.Stat(cfg.ArtifactsDirectory()); err != nil {
				t.Errorf("Artifacts directory %q not created: %v", cfg.ArtifactsDirectory(), err)
			}
			if _, err := os.Stat(cfg.CacheDirectory()); err != nil {
				t.Errorf("Cache directory %q not created: %v", cfg.CacheDirectory(), err)
			}
		})
	}
}

func TestClose(t *testing.T) {
	tests := []struct {
		name       string
		initialize bool
		wantErr    error
	}{
		{
			name:       "when_config_is_initialized_close_removes_tempdir",
			initialize: true,
			wantErr:    nil,
		},
		{
			name:       "when_config_is_uninitialized_close_returns_error",
			initialize: false,
			wantErr:    ErrUninitialized,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, err := FromFile(validConfig)
			if err != nil {
				t.Fatalf("Failed to load config for test: %v", err)
			}

			if tt.initialize {
				if err := cfg.CreateDirectories(t.TempDir()); err != nil {
					t.Fatalf("Failed to create directories: %v", err)
				}
			}

			tempDir := cfg.TempDirectory()
			if err = cfg.Close(t.Context()); !errors.Is(err, tt.wantErr) {
				t.Fatalf("Close() error = %v, wantErr = %v", err, tt.wantErr)
			}

			if tt.initialize && tt.wantErr == nil {
				if _, err := os.Stat(tempDir); err == nil || !errors.Is(err, os.ErrNotExist) {
					t.Errorf("Temp directory %s not removed after Close()", tempDir)
				}
			}
		})
	}
}

func TestWorkingDirectoryIsCorrect(t *testing.T) {
	workDir := t.TempDir()
	cfg, err := FromFile(validConfig)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("Failed to create directories: %v", err)
	}
	defer cfg.Close(t.Context())

	if got := cfg.WorkingDirectory(); got != workDir {
		t.Errorf("WorkingDirectory() = %v, want %v", got, workDir)
	}
}

func TestTempDirectoryIsCorrect(t *testing.T) {
	workDir := t.TempDir()
	cfg, err := FromFile(validConfig)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("Failed to create directories: %v", err)
	}
	defer cfg.Close(t.Context())

	want := path.Join(workDir, "tempfiles")
	if got := cfg.TempDirectory(); got != want {
		t.Errorf("TempDirectory() = %v, want %v", got, want)
	}
}

func TestArtifactsDirectoryIsCorrect(t *testing.T) {
	workDir := t.TempDir()
	cfg, err := FromFile(validConfig)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("Failed to create directories: %v", err)
	}
	defer cfg.Close(t.Context())

	want := path.Join(workDir, "artifacts")
	if got := cfg.ArtifactsDirectory(); got != want {
		t.Errorf("ArtifactsDirectory() = %v, want %v", got, want)
	}
}

func TestTimeoutPerRequest(t *testing.T) {
	cfg, err := FromFile(validConfig)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.CreateDirectories(t.TempDir()); err != nil {
		t.Fatalf("Failed to create directories: %v", err)
	}
	defer cfg.Close(t.Context())

	if got, want := cfg.TimeoutPerRequest(), 30*time.Second; got != want {
		t.Errorf("TimeoutPerRequest() = %v, want %v", got, want)
	}
}

func TestHTTPTimeoutPerRequest(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want time.Duration
	}{
		{
			name: "when_config_is_nil_returns_default",
			cfg:  nil,
			want: 10 * time.Second,
		},
		{
			name: "when_http_timeout_is_unset_falls_back_to_performance_timeout",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(25),
					}.Build(),
				}.Build(),
			}.Build()),
			want: 25 * time.Second,
		},
		{
			name: "when_http_timeout_is_zero_falls_back_to_performance_timeout",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(25),
					}.Build(),
					Http: cpb.GlobalConfig_Http_builder{
						TimeoutPerRequestSeconds: proto.Int32(0),
					}.Build(),
				}.Build(),
			}.Build()),
			want: 25 * time.Second,
		},
		{
			name: "when_http_timeout_is_set_overrides_performance_timeout",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						TimeoutPerRequestSeconds: proto.Int32(25),
					}.Build(),
					Http: cpb.GlobalConfig_Http_builder{
						TimeoutPerRequestSeconds: proto.Int32(5),
					}.Build(),
				}.Build(),
			}.Build()),
			want: 5 * time.Second,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.HTTPTimeoutPerRequest(); got != tc.want {
				t.Errorf("(%s).HTTPTimeoutPerRequest() = %v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

func TestMaxHTTPResponseBodySizeBytes(t *testing.T) {
	tests := []struct {
		name string
		cfg  *Config
		want int
	}{
		{
			name: "when_config_is_nil_returns_default",
			cfg:  nil,
			want: 1048576,
		},
		{
			name: "when_config_is_default_returns_default",
			cfg:  Default(),
			want: 1048576,
		},
		{
			name: "when_config_sets_custom_value_returns_configured_size",
			cfg: FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Http: cpb.GlobalConfig_Http_builder{
						MaxResponseBodySizeBytes: proto.Int32(4096),
					}.Build(),
				}.Build(),
			}.Build()),
			want: 4096,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.MaxHTTPResponseBodySizeBytes(); got != tc.want {
				t.Errorf("MaxHTTPResponseBodySizeBytes() = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestFromProto(t *testing.T) {
	input := cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			UserAgent: proto.String("test-agent"),
		}.Build(),
	}.Build()
	cfg := FromProto(input)

	if cfg.GlobalConfig().GetUserAgent() != "test-agent" {
		t.Errorf("FromProto() did not set UserAgent correctly: got %q, want %q", cfg.GlobalConfig().GetUserAgent(), "test-agent")
	}
	// Check that defaults are also present
	if cfg.GlobalConfig().GetPerformance().GetMaxConcurrency() != 5 {
		t.Errorf("FromProto() did not merge defaults: MaxConcurrency = %d, want 1", cfg.GlobalConfig().GetPerformance().GetMaxConcurrency())
	}
}

func TestGlobalConfig(t *testing.T) {
	want := cpb.GlobalConfig_builder{UserAgent: proto.String("test-agent")}.Build()
	cfg := FromProto(cpb.Config_builder{Globalcfg: want}.Build())

	if got := cfg.GlobalConfig().GetUserAgent(); got != "test-agent" {
		t.Errorf("GlobalConfig().GetUserAgent() = %v, want %v", got, "test-agent")
	}
}

func TestClientsConfig(t *testing.T) {
	want := cpb.ClientsConfig_builder{}.Build()
	cfg := FromProto(cpb.Config_builder{Clients: want}.Build())

	if got := cfg.ClientsConfig(); !proto.Equal(got, want) {
		t.Errorf("ClientsConfig() = %v, want %v", got, want)
	}
}

func TestPluginsConfig(t *testing.T) {
	want := cpb.PluginsConfig_builder{}.Build()
	cfg := FromProto(cpb.Config_builder{Plugins: want}.Build())

	if got := cfg.PluginsConfig(); !proto.Equal(got, want) {
		t.Errorf("PluginsConfig() = %v, want %v", got, want)
	}
}

func TestCacheDirectoryIsCorrect(t *testing.T) {
	workDir := t.TempDir()
	cfg, err := FromFile(validConfig)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("Failed to create directories: %v", err)
	}
	defer cfg.Close(t.Context())

	want := path.Join(workDir, "cache")
	if got := cfg.CacheDirectory(); got != want {
		t.Errorf("CacheDirectory() = %v, want %v", got, want)
	}
}

func TestGetCacheForModule(t *testing.T) {
	workDir := t.TempDir()
	cfg, err := FromFile(validConfig)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	// Test before initialization
	if _, err := cfg.GetCacheForModule("test_module"); !errors.Is(err, ErrUninitialized) {
		t.Errorf("GetCacheForModule() error = %v, want %v", err, ErrUninitialized)
	}

	// Initialize
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("Failed to create directories: %v", err)
	}
	defer cfg.Close(t.Context())

	// Test lazy creation: directory should not exist before we call GetCacheForModule
	wantPath := path.Join(cfg.CacheDirectory(), "test_module")
	if _, err := os.Stat(wantPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("Module cache directory %q already exists before GetCacheForModule call", wantPath)
	}

	// Get cache (should create the directory)
	gotPath, err := cfg.GetCacheForModule("test_module")
	if err != nil {
		t.Fatalf("GetCacheForModule() failed: %v", err)
	}

	if gotPath != wantPath {
		t.Errorf("GetCacheForModule() = %q, want %q", gotPath, wantPath)
	}

	// Verify it was created
	if _, err := os.Stat(gotPath); err != nil {
		t.Errorf("Module cache directory %q not created: %v", gotPath, err)
	}
}

func TestGetArtifactsForModule(t *testing.T) {
	tests := []struct {
		name       string
		moduleName string
		setup      func(t *testing.T, cfg *Config)
		wantErr    error
	}{
		{
			name:       "when_config_is_uninitialized_returns_error",
			moduleName: "test_module",
			setup:      func(t *testing.T, cfg *Config) {},
			wantErr:    ErrUninitialized,
		},
		{
			name:       "when_config_is_initialized_creates_and_returns_module_directory",
			moduleName: "clients/llm",
			setup: func(t *testing.T, cfg *Config) {
				t.Helper()
				if err := cfg.CreateDirectories(t.TempDir()); err != nil {
					t.Fatalf("Failed to create directories: %v", err)
				}
			},
			wantErr: nil,
		},
		{
			name:       "when_mkdir_fails_because_file_exists_returns_error",
			moduleName: "conflict/sub",
			setup: func(t *testing.T, cfg *Config) {
				t.Helper()
				if err := cfg.CreateDirectories(t.TempDir()); err != nil {
					t.Fatalf("Failed to create directories: %v", err)
				}
				conflictFile := path.Join(cfg.ArtifactsDirectory(), "conflict")
				if err := os.WriteFile(conflictFile, []byte(""), 0644); err != nil {
					t.Fatalf("Failed to create conflict file: %v", err)
				}
			},
			wantErr: ErrCreateDir,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := FromFile(validConfig)
			if err != nil {
				t.Fatalf("Failed to load config: %v", err)
			}
			tc.setup(t, cfg)

			gotPath, err := cfg.ArtifactsForModule(tc.moduleName)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("GetArtifactsForModule() error = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}

			wantPath := path.Join(cfg.ArtifactsDirectory(), tc.moduleName)
			if gotPath != wantPath {
				t.Errorf("GetArtifactsForModule() = %q, want %q", gotPath, wantPath)
			}
			if _, err := os.Stat(gotPath); err != nil {
				t.Errorf("Module artifacts directory %q not created: %v", gotPath, err)
			}
		})
	}
}
