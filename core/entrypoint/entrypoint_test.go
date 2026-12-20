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

package entrypoint

import (
	"context"
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/common/testfakes/fakehttp"
	"github.com/google/goonami-scanner/common/testfakes/fakemodule"
	"github.com/google/goonami-scanner/common/testfakes/fakerunner"
	"github.com/google/goonami-scanner/core/config"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/report"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

func init() {
	goohttp.Register("simpleclient", func(cfg *config.Config, options *goohttp.ClientOptions) (goohttp.Client, error) {
		return fakehttp.New(0, nil), nil
	})
}

func TestNewWhenDefaultRunner(t *testing.T) {
	module.ClearRegistry()
	module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))

	cfg := config.FromProto(cpb.Config_builder{
		Workflowcfg: cpb.WorkflowConfiguration_builder{
			Portscan: proto.String("ps1"),
		}.Build(),
	}.Build())
	cfg.CreateDirectories(t.TempDir())
	defer cfg.Close(t.Context())

	opts := &Options{
		Config: cfg,
	}

	e, err := New(t.Context(), opts)
	if err != nil {
		t.Fatalf("New(%v) returned unexpected error: %v", opts, err)
	}

	if e.runner == nil {
		t.Errorf("New(%v) did not create a default runner", opts)
	}
}

func TestNewWhenPluginRegistration(t *testing.T) {
	cfgProto := cpb.Config_builder{
		Workflowcfg: cpb.WorkflowConfiguration_builder{
			Portscan: proto.String("ps1"),
			Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
				Require: []string{"fp1"},
			}.Build(),
			Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
				Require: []string{"d1"},
			}.Build(),
		}.Build(),
	}.Build()

	genericErr := errors.New("generic error")

	tests := []struct {
		name     string
		setupReg func()
		wantErr  error
	}{
		{
			name: "when_modules_are_successfully_initialized_they_are_registered",
			setupReg: func() {
				module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))
				module.RegisterFingerprinter("fp1", fakemodule.InitFakeFingerprinter("fp1", nil, fakemodule.FakeFingerprintFnDoNothing))
				module.RegisterDetector("d1", fakemodule.InitFakeVulnDetector("d1", nil, fakemodule.FakeDetectFnNoFindings))
			},
			wantErr: nil,
		},
		{
			name: "when_port_scanner_init_fails_returns_error",
			setupReg: func() {
				module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", genericErr, fakemodule.FakePortScanFnDoNothing))
				module.RegisterFingerprinter("fp1", fakemodule.InitFakeFingerprinter("fp1", nil, fakemodule.FakeFingerprintFnDoNothing))
				module.RegisterDetector("d1", fakemodule.InitFakeVulnDetector("d1", nil, fakemodule.FakeDetectFnNoFindings))
			},
			wantErr: genericErr,
		},
		{
			name: "when_fingerprinter_init_fails_returns_error",
			setupReg: func() {
				module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))
				module.RegisterFingerprinter("fp1", fakemodule.InitFakeFingerprinter("fp1", genericErr, fakemodule.FakeFingerprintFnDoNothing))
				module.RegisterDetector("d1", fakemodule.InitFakeVulnDetector("d1", nil, fakemodule.FakeDetectFnNoFindings))
			},
			wantErr: genericErr,
		},
		{
			name: "when_detector_init_fails_returns_error",
			setupReg: func() {
				module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))
				module.RegisterFingerprinter("fp1", fakemodule.InitFakeFingerprinter("fp1", nil, fakemodule.FakeFingerprintFnDoNothing))
				module.RegisterDetector("d1", fakemodule.InitFakeVulnDetector("d1", genericErr, fakemodule.FakeDetectFnNoFindings))
			},
			wantErr: genericErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			module.ClearRegistry()
			tc.setupReg()

			cfg := config.FromProto(cfgProto)
			cfg.CreateDirectories(t.TempDir())
			defer cfg.Close(t.Context())

			runner := fakerunner.New()
			opts := &Options{
				Config: cfg,
				Runner: runner,
			}
			_, err := New(t.Context(), opts)

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("New(%v) error = %v, wantErr %v", opts, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}

			if err != nil {
				t.Fatalf("New(%v) returned unexpected error: %v", opts, err)
			}

			if runner.PortScanner() == nil || runner.PortScanner().Name() != "ps1" {
				t.Errorf("New(%v) did not register port scanner correctly, got %+v", opts, runner.PortScanner())
			}

			if len(runner.Fingerprinters()) != 1 || runner.Fingerprinters()[0].Name() != "fp1" {
				t.Errorf("New(%v) did not register fingerprinters correctly, got %+v", opts, runner.Fingerprinters())
			}

			if len(runner.Detectors()) != 1 || runner.Detectors()[0].Name() != "d1" {
				t.Errorf("New(%v) did not register detectors correctly, got %+v", opts, runner.Detectors())
			}
		})
	}
}

func TestNew_ErrorCases(t *testing.T) {
	tests := []struct {
		name    string
		options *Options
	}{
		{
			name: "when_config_is_nil_simplerunner_init_fails_returns_error",
			options: &Options{
				Config: nil,
			},
		},
		{
			name: "when_http_client_is_unknown_returns_error",
			options: &Options{
				Config: config.FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Http: cpb.GlobalConfig_Http_builder{
							Client: proto.String("does_not_exist"),
						}.Build(),
					}.Build(),
				}.Build()),
			},
		},
		{
			name: "when_forbidden_path_regex_is_invalid_returns_error",
			options: &Options{
				Config: config.FromProto(cpb.Config_builder{
					Globalcfg: cpb.GlobalConfig_builder{
						Http: cpb.GlobalConfig_Http_builder{
							ForbiddenPaths: []string{"[invalid"},
						}.Build(),
					}.Build(),
				}.Build()),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(t.Context(), tc.options); err == nil {
				t.Errorf("New(%v) returned no error, want error", tc.options)
			}
		})
	}
}

func TestRun(t *testing.T) {
	tests := []struct {
		name      string
		runnerErr error
		report    *report.ScanResults
	}{
		{
			name: "when_runner_succeeds_returns_report",
			report: report.ScanResultsFromProto(srpb.ScanResults_builder{
				ScanStatus: srpb.ScanStatus_SUCCEEDED,
			}.Build()),
			runnerErr: nil,
		},
		{
			name:      "when_runner_fails_returns_error",
			report:    nil,
			runnerErr: errors.New("runner failure"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			module.ClearRegistry()
			module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))

			cfg := config.FromProto(cpb.Config_builder{
				Workflowcfg: cpb.WorkflowConfiguration_builder{
					Portscan: proto.String("ps1"),
				}.Build(),
			}.Build())
			cfg.CreateDirectories(t.TempDir())
			defer cfg.Close(t.Context())

			runner := fakerunner.New()
			runner.OverrideRun(func(ctx context.Context, target string) (*report.ScanResults, error) {
				return tc.report, tc.runnerErr
			})

			opts := &Options{
				Config: cfg,
				Runner: runner,
			}
			e, err := New(t.Context(), opts)
			if err != nil {
				t.Fatalf("New(%v) returned unexpected error: %v", opts, err)
			}

			got, err := e.Run(t.Context(), "fake-target")
			if !errors.Is(err, tc.runnerErr) {
				t.Errorf("Run() returned unexpected error: %v, want %v", err, tc.runnerErr)
			}

			if tc.runnerErr != nil {
				return
			}

			if diff := cmp.Diff(tc.report.ToProto(), got.ToProto(), protocmp.Transform()); diff != "" {
				t.Errorf("Run() returned unexpected diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestArtifacts(t *testing.T) {
	module.ClearRegistry()
	module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))

	cfg := config.FromProto(cpb.Config_builder{
		Workflowcfg: cpb.WorkflowConfiguration_builder{
			Portscan: proto.String("ps1"),
		}.Build(),
	}.Build())
	cfg.CreateDirectories(t.TempDir())
	defer cfg.Close(t.Context())

	artifactsDir := cfg.ArtifactsDirectory()
	opts := &Options{
		Config: cfg,
	}

	e, err := New(t.Context(), opts)
	if err != nil {
		t.Fatalf("New(%v) returned unexpected error: %v", opts, err)
	}

	if e.Artifacts() != artifactsDir {
		t.Errorf("Artifacts() = %s, want %s", e.Artifacts(), artifactsDir)
	}
}

func TestNewWithWorkflowConfiguration(t *testing.T) {
	tests := []struct {
		name        string
		setupReg    func()
		workflowcfg *cpb.WorkflowConfiguration
		wantErr     bool
	}{
		{
			name: "when_workflow_config_is_used_modules_are_loaded_from_registry",
			setupReg: func() {
				module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))
				module.RegisterFingerprinter("fp1", fakemodule.InitFakeFingerprinter("fp1", nil, fakemodule.FakeFingerprintFnDoNothing))
				module.RegisterDetector("d1", fakemodule.InitFakeVulnDetector("d1", nil, fakemodule.FakeDetectFnNoFindings))
			},
			workflowcfg: cpb.WorkflowConfiguration_builder{
				Portscan: proto.String("ps1"),
				Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
					Require: []string{"fp1"},
				}.Build(),
				Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
					Require: []string{"d1"},
				}.Build(),
			}.Build(),
			wantErr: false,
		},
		{
			name: "when_workflow_config_has_non_existent_module_it_fails",
			setupReg: func() {
				module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))
			},
			workflowcfg: cpb.WorkflowConfiguration_builder{
				Portscan: proto.String("ps1"),
				Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
					Require: []string{"non-existent"},
				}.Build(),
			}.Build(),
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			module.ClearRegistry()
			tc.setupReg()

			cfg := config.FromProto(cpb.Config_builder{
				Workflowcfg: tc.workflowcfg,
			}.Build())
			cfg.CreateDirectories(t.TempDir())
			defer cfg.Close(t.Context())

			runner := fakerunner.New()
			opts := &Options{
				Config: cfg,
				Runner: runner,
			}

			_, err := New(t.Context(), opts)
			if (err != nil) != tc.wantErr {
				t.Fatalf("New() error = %v, wantErr %v", err, tc.wantErr)
			}

			if tc.wantErr {
				return
			}

			if runner.PortScanner() == nil || runner.PortScanner().Name() != "ps1" {
				t.Errorf("expected ps1 port scanner, got %+v", runner.PortScanner())
			}
			if len(runner.Fingerprinters()) != 1 || runner.Fingerprinters()[0].Name() != "fp1" {
				t.Errorf("expected fp1 fingerprinter, got %+v", runner.Fingerprinters())
			}
			if len(runner.Detectors()) != 1 || runner.Detectors()[0].Name() != "d1" {
				t.Errorf("expected d1 detector, got %+v", runner.Detectors())
			}
		})
	}
}

func TestNewInstallsRecorder(t *testing.T) {
	testCases := []struct {
		name         string
		withRecorder bool
	}{
		{
			name:         "when_a_recorder_is_provided_it_receives_observations",
			withRecorder: true,
		},
		{
			name:         "when_no_recorder_is_provided_observations_are_discarded",
			withRecorder: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			metrics.SetRecorder(nil)
			t.Cleanup(func() { metrics.SetRecorder(nil) })

			module.ClearRegistry()
			module.RegisterPortScanner("ps1", fakemodule.InitFakePortScanner("ps1", nil, fakemodule.FakePortScanFnDoNothing))

			cfg := config.FromProto(cpb.Config_builder{
				Workflowcfg: cpb.WorkflowConfiguration_builder{
					Portscan: proto.String("ps1"),
				}.Build(),
			}.Build())
			cfg.CreateDirectories(t.TempDir())
			defer cfg.Close(t.Context())

			opts := &Options{Config: cfg}
			collector := metrics.NewCollector()
			if tc.withRecorder {
				opts.Recorder = collector
			}

			if _, err := New(t.Context(), opts); err != nil {
				t.Fatalf("New() returned unexpected error: %v", err)
			}

			if got, want := metrics.CurrentRecorder() == metrics.Recorder(collector), tc.withRecorder; got != want {
				t.Errorf("the collector is installed = %t, want %t", got, want)
			}
		})
	}
}

func TestAdvisories(t *testing.T) {
	initErr := errors.New("detector init failed")

	vuln1 := vulnpb.Vulnerability_builder{Title: "Vuln 1"}.Build()
	vuln2 := vulnpb.Vulnerability_builder{Title: "Vuln 2"}.Build()
	vuln3 := vulnpb.Vulnerability_builder{Title: "Vuln 3"}.Build()

	tests := []struct {
		name     string
		setupReg func()
		want     *vulnpb.VulnerabilityList
		wantErr  error
	}{
		{
			name:     "when_no_detectors_registered_returns_empty_list",
			setupReg: func() {},
			want:     &vulnpb.VulnerabilityList{},
			wantErr:  nil,
		},
		{
			name: "when_detectors_registered_flattens_advisories_in_registration_order",
			setupReg: func() {
				module.RegisterDetector("d1", fakemodule.InitFakeVulnDetectorWithAdvisories("d1", nil, []*vulnpb.Vulnerability{vuln1, vuln2}, fakemodule.FakeDetectFnNoFindings))
				module.RegisterDetector("d2", fakemodule.InitFakeVulnDetectorWithAdvisories("d2", nil, nil, fakemodule.FakeDetectFnNoFindings))
				module.RegisterDetector("d3", fakemodule.InitFakeVulnDetectorWithAdvisories("d3", nil, []*vulnpb.Vulnerability{vuln3}, fakemodule.FakeDetectFnNoFindings))
			},
			want: vulnpb.VulnerabilityList_builder{
				Vulnerabilities: []*vulnpb.Vulnerability{vuln1, vuln2, vuln3},
			}.Build(),
			wantErr: nil,
		},
		{
			name: "when_detector_init_fails_returns_error",
			setupReg: func() {
				module.RegisterDetector("d1", fakemodule.InitFakeVulnDetectorWithAdvisories("d1", initErr, nil, fakemodule.FakeDetectFnNoFindings))
			},
			want:    nil,
			wantErr: initErr,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			module.ClearRegistry()
			tc.setupReg()

			got, err := Advisories(t.Context(), nil)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Advisories() error = %v, want %v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}

			if diff := cmp.Diff(tc.want, got, protocmp.Transform()); diff != "" {
				t.Errorf("Advisories() diff (-want +got):\n%s", diff)
			}
		})
	}
}
