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

package simplerunner

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/goonami-scanner/common/testfakes/fakemodule"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/testing/protocmp"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

func TestNew(t *testing.T) {
	tests := []struct {
		name    string
		config  *config.Config
		wantErr error
	}{
		{
			name:    "when_config_is_valid_returns_no_error",
			config:  config.FromProto(cpb.Config_builder{}.Build()),
			wantErr: nil,
		},
		{
			name:    "when_config_is_nil_returns_error",
			config:  nil,
			wantErr: ErrConfigNil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.config)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("New() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestRegisterPortScanner(t *testing.T) {
	tests := []struct {
		name            string
		module          module.PortScanner
		existingScanner module.PortScanner
		wantErr         error
	}{
		{
			name:            "when_module_is_valid_returns_no_error",
			module:          fakemodule.NewFakePortScanner("ps1", nil),
			existingScanner: nil,
			wantErr:         nil,
		},
		{
			name:            "when_scanner_is_already_registered_returns_error",
			module:          fakemodule.NewFakePortScanner("ps1", nil),
			existingScanner: fakemodule.NewFakePortScanner("ps2", nil),
			wantErr:         ErrPortScannerAlreadyRegistered,
		},
		{
			name:            "when_module_is_nil_returns_error",
			module:          nil,
			existingScanner: nil,
			wantErr:         ErrRegistrationNil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			r.portScanner = tc.existingScanner

			if err := r.RegisterPortScanner(t.Context(), tc.module); !errors.Is(err, tc.wantErr) {
				t.Fatalf("RegisterPortScanner() returned error %v, want error %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if tc.module != nil && r.portScanner != tc.module {
				t.Errorf("RegisterPortScanner() did not register the port scanner")
			}
		})
	}
}

func TestRegisterFingerprinter(t *testing.T) {
	tests := []struct {
		name    string
		modules []module.Fingerprinter
		wantErr error
	}{
		{
			name: "when_modules_are_valid_returns_no_error",
			modules: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", nil),
				fakemodule.NewFakeFingerprinter("fp2", nil),
			},
			wantErr: nil,
		},
		{
			name:    "when_module_is_nil_returns_error",
			modules: []module.Fingerprinter{nil},
			wantErr: ErrRegistrationNil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			for _, m := range tc.modules {
				err = r.RegisterFingerprinter(t.Context(), m)
				if err != nil {
					break
				}
			}

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("RegisterFingerprinter() returned error %v, want error %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if len(r.fingerprinters) != len(tc.modules) {
				t.Fatalf("RegisterFingerprinter() registered %d modules, want %d", len(r.fingerprinters), len(tc.modules))
			}

			for i, m := range tc.modules {
				if r.fingerprinters[i] != m {
					t.Errorf("RegisterFingerprinter() wrong module at index %d: got %s, want %s", i, r.fingerprinters[i].Name(), m.Name())
				}
			}
		})
	}
}

func TestRegisterDetector(t *testing.T) {
	tests := []struct {
		name    string
		modules []module.VulnDetector
		wantErr error
	}{
		{
			name: "when_modules_are_valid_returns_no_error",
			modules: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("det1", fakemodule.FakeDetectFnNoFindings),
				fakemodule.NewFakeVulnDetector("det2", fakemodule.FakeDetectFnNoFindings),
			},
			wantErr: nil,
		},
		{
			name:    "when_module_is_nil_returns_error",
			modules: []module.VulnDetector{nil},
			wantErr: ErrRegistrationNil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			for _, m := range tc.modules {
				err = r.RegisterDetector(t.Context(), m)
				if err != nil {
					break
				}
			}

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("RegisterDetector() returned error %v, want error %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if len(r.detectors) != len(tc.modules) {
				t.Fatalf("RegisterDetector() registered %d modules, want %d", len(r.detectors), len(tc.modules))
			}

			for i, m := range tc.modules {
				if r.detectors[i] != m {
					t.Errorf("RegisterDetector() wrong module at index %d: got %s, want %s", i, r.detectors[i].Name(), m.Name())
				}
			}
		})
	}
}

func TestPortScanStep(t *testing.T) {
	testReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
		},
	}.Build())
	testReportFn := func(ctx context.Context, target string) (*report.PortScan, error) {
		return testReport, nil
	}

	tests := []struct {
		name          string
		portScanner   module.PortScanner
		target        string
		wantErr       error
		wantReport    *rpb.PortScanningReport
		wantScanCalls int
	}{
		{
			name:          "when_port_scanner_is_nil_returns_error",
			portScanner:   nil,
			target:        "1.1.1.1",
			wantErr:       ErrNoPortScanner,
			wantReport:    nil,
			wantScanCalls: 0,
		},
		{
			name:          "when_port_scanner_succeeds_returns_report",
			portScanner:   fakemodule.NewFakePortScanner("ps1", testReportFn),
			target:        "1.1.1.1",
			wantErr:       nil,
			wantReport:    testReport.ToProto(),
			wantScanCalls: 1,
		},
		{
			name:          "when_port_scanner_errors_returns_error",
			portScanner:   fakemodule.NewFakePortScanner("ps1", fakemodule.FakePortScanFnErrors),
			target:        "1.1.1.1",
			wantErr:       fakemodule.ErrFakePortScanGeneric,
			wantReport:    nil,
			wantScanCalls: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			r.portScanner = tc.portScanner
			got, err := r.PortScanStep(t.Context(), tc.target)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("PortScanStep() error = %v, wantErr %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if diff := cmp.Diff(tc.wantReport, got.ToProto(), protocmp.Transform()); diff != "" {
				t.Errorf("PortScanStep() returned diff (-want +got):\n%s", diff)
			}

			if ps, ok := tc.portScanner.(*fakemodule.FakePortScanner); ok {
				if ps.CountCalls() != tc.wantScanCalls {
					t.Errorf("PortScanStep() called %d times, want %d", ps.CountCalls(), tc.wantScanCalls)
				}
			}
		})
	}
}

func TestFingerprintStep(t *testing.T) {
	portScanReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
			nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
		},
	}.Build())
	fpAppendNameFn := func(val string) fakemodule.FakeFingerprintFn {
		return func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
			pb := svc.Proto()
			pb.SetServiceName(pb.GetServiceName() + val)
			return []*netservice.NetworkService{netservice.FromProto(pb)}, nil
		}
	}
	// fpFailForFn fails for one service only, and enriches every other one.
	fpFailForFn := func(failFor string, val string) fakemodule.FakeFingerprintFn {
		return func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
			if svc.ServiceName() == failFor {
				return nil, fakemodule.ErrFakeFingerprintGeneric
			}

			pb := svc.Proto()
			pb.SetServiceName(pb.GetServiceName() + val)
			return []*netservice.NetworkService{netservice.FromProto(pb)}, nil
		}
	}

	tests := []struct {
		name           string
		fingerprinters []module.Fingerprinter
		want           *rpb.FingerprintingReport
		wantErr        error
	}{
		{
			name:           "when_no_fingerprinter_is_registered_returns_no_service_change",
			fingerprinters: []module.Fingerprinter{},
			want: rpb.FingerprintingReport_builder{
				NetworkServices: []*nspb.NetworkService{
					nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
				},
			}.Build(),
		},
		{
			name: "when_fingerprinters_are_called_they_execute_in_order",
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fpAppendNameFn("_fp1")),
				fakemodule.NewFakeFingerprinter("fp2", fpAppendNameFn("_fp2")),
			},
			want: rpb.FingerprintingReport_builder{
				NetworkServices: []*nspb.NetworkService{
					nspb.NetworkService_builder{ServiceName: "svc1_fp1_fp2"}.Build(),
					nspb.NetworkService_builder{ServiceName: "svc2_fp1_fp2"}.Build(),
				},
			}.Build(),
		},
		{
			name: "when_fingerprinter_errors_service_is_passed_to_the_next_fingerprinter",
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnErrors),
				fakemodule.NewFakeFingerprinter("fp2", fpAppendNameFn("_fp2")),
			},
			want: rpb.FingerprintingReport_builder{
				NetworkServices: []*nspb.NetworkService{
					nspb.NetworkService_builder{ServiceName: "svc1_fp2"}.Build(),
					nspb.NetworkService_builder{ServiceName: "svc2_fp2"}.Build(),
				},
			}.Build(),
		},
		{
			name: "when_fingerprinter_errors_on_one_service_the_others_are_still_fingerprinted",
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fpFailForFn("svc1", "_fp1")),
			},
			want: rpb.FingerprintingReport_builder{
				NetworkServices: []*nspb.NetworkService{
					nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					nspb.NetworkService_builder{ServiceName: "svc2_fp1"}.Build(),
				},
			}.Build(),
		},
		{
			name: "when_service_has_no_usable_address_it_is_dropped",
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
					return nil, netendpoint.ErrEndpointMissingAddress
				}),
				fakemodule.NewFakeFingerprinter("fp2", fpAppendNameFn("_fp2")),
			},
			want: &rpb.FingerprintingReport{},
		},
		{
			name: "when_fingerprinter_returns_multiple_services_they_are_accumulated",
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
					return []*netservice.NetworkService{
						netservice.FromProto(nspb.NetworkService_builder{ServiceName: fmt.Sprintf("%s_fp1_1", svc.Proto().GetServiceName())}.Build()),
						netservice.FromProto(nspb.NetworkService_builder{ServiceName: fmt.Sprintf("%s_fp1_2", svc.Proto().GetServiceName())}.Build()),
					}, nil
				}),
				fakemodule.NewFakeFingerprinter("fp2", fpAppendNameFn("_fp2")),
			},
			want: rpb.FingerprintingReport_builder{
				NetworkServices: []*nspb.NetworkService{
					nspb.NetworkService_builder{ServiceName: "svc1_fp1_1_fp2"}.Build(),
					nspb.NetworkService_builder{ServiceName: "svc1_fp1_2_fp2"}.Build(),
					nspb.NetworkService_builder{ServiceName: "svc2_fp1_1_fp2"}.Build(),
					nspb.NetworkService_builder{ServiceName: "svc2_fp1_2_fp2"}.Build(),
				},
			}.Build(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			r.fingerprinters = tc.fingerprinters
			got, err := r.FingerprintStep(t.Context(), portScanReport)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("FingerprintStep() error = %v, wantErr %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			if diff := cmp.Diff(tc.want, got.ToProto(), protocmp.Transform(), protocmp.SortRepeatedFields(&rpb.FingerprintingReport{}, "network_services")); diff != "" {
				t.Errorf("FingerprintStep() returned diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDetectStep(t *testing.T) {
	fingerprintReport := report.FingerprintFromProto(rpb.FingerprintingReport_builder{
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
			nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
		},
	}.Build())
	fakeDetectFnWithFinding := func(ctx context.Context, svc *netservice.NetworkService) error {
		svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{}), finding.VulnTypeVerified)
		return nil
	}
	fakeDetectFnPartialOnError := func(ctx context.Context, svc *netservice.NetworkService) error {
		svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{}), finding.VulnTypeVerified)
		return fmt.Errorf("%w: %w", config.ErrBruteForceTimeout, context.DeadlineExceeded)
	}

	tests := []struct {
		name      string
		detectors []module.VulnDetector
		want      []*dpb.DetectionReport
		wantErr   error
	}{
		{
			name:      "when_no_detector_is_registered_returns_nil",
			detectors: []module.VulnDetector{},
			want:      nil,
			wantErr:   nil,
		},
		{
			name: "when_detector_has_no_findings_returns_nil",
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakemodule.FakeDetectFnNoFindings),
			},
			want:    nil,
			wantErr: nil,
		},
		{
			name: "when_detector_has_findings_returns_reports",
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakeDetectFnWithFinding),
			},
			want: []*dpb.DetectionReport{
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
			},
			wantErr: nil,
		},
		{
			name: "when_multiple_detectors_have_findings_reports_are_accumulated",
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakeDetectFnWithFinding),
				fakemodule.NewFakeVulnDetector("d2", fakeDetectFnWithFinding),
			},
			want: []*dpb.DetectionReport{
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
			},
			wantErr: nil,
		},
		{
			name: "when_detector_errors_the_other_detectors_still_run",
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakemodule.FakeDetectFnErrors),
				fakemodule.NewFakeVulnDetector("d2", fakeDetectFnWithFinding),
			},
			want: []*dpb.DetectionReport{
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
			},
			wantErr: nil,
		},
		{
			name: "when_detector_errors_with_partial_reports_preserves_reports_and_runs_remaining_detectors",
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakeDetectFnPartialOnError),
				fakemodule.NewFakeVulnDetector("d2", fakeDetectFnWithFinding),
			},
			want: []*dpb.DetectionReport{
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
				dpb.DetectionReport_builder{
					TargetInfo:      &rpb.TargetInfo{},
					DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
					NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					Vulnerability:   &vpb.Vulnerability{},
				}.Build(),
			},
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			r.detectors = tc.detectors
			got, err := r.DetectStep(t.Context(), fingerprintReport)
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("DetectStep() error = %v, wantErr %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			var gotProtos []*dpb.DetectionReport
			for _, dr := range got {
				gotProtos = append(gotProtos, dr.ToProto())
			}

			sortFn := func(a, b *dpb.DetectionReport) bool { return a.String() < b.String() }
			if diff := cmp.Diff(tc.want, gotProtos, protocmp.Transform(), protocmp.IgnoreFields(&dpb.DetectionReport{}, "detection_timestamp"), cmpopts.SortSlices(sortFn)); diff != "" {
				t.Errorf("DetectStep() returned diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestStepsStopWhenContextIsDone(t *testing.T) {
	portScanReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
		},
	}.Build())
	fingerprintReport := report.FingerprintFromProto(rpb.FingerprintingReport_builder{
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
		},
	}.Build())

	tests := []struct {
		name string
		step func(ctx context.Context, r *SimpleRunner) error
	}{
		{
			name: "when_context_is_done_fingerprinting_stops",
			step: func(ctx context.Context, r *SimpleRunner) error {
				_, err := r.FingerprintStep(ctx, portScanReport)
				return err
			},
		},
		{
			name: "when_context_is_done_detection_stops",
			step: func(ctx context.Context, r *SimpleRunner) error {
				_, err := r.DetectStep(ctx, fingerprintReport)
				return err
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			fp := fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnDoNothing)
			dt := fakemodule.NewFakeVulnDetector("d1", fakemodule.FakeDetectFnNoFindings)
			r.fingerprinters = []module.Fingerprinter{fp}
			r.detectors = []module.VulnDetector{dt}

			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			if err := tc.step(ctx, r); !errors.Is(err, context.Canceled) {
				t.Fatalf("step error = %v, want %v", err, context.Canceled)
			}

			if calls := fp.CountCalls() + dt.CountCalls(); calls != 0 {
				t.Errorf("modules were called %d times, want 0", calls)
			}
		})
	}
}

func TestFingerprintStepStopsWhenAModuleCancelsTheScan(t *testing.T) {
	portScanReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
		},
	}.Build())

	r, err := New(config.Default())
	if err != nil {
		t.Fatalf("New() returned error %v, want nil", err)
	}

	ctx, cancel := context.WithCancel(t.Context())

	// The first fingerprinter both fails and ends the scan. These are two
	// separate things: the failure alone would let the pipeline carry on, and
	// the cancellation alone would stop it just the same.
	canceling := fakemodule.NewFakeFingerprinter("fp1", func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
		cancel()
		return nil, fakemodule.ErrFakeFingerprintGeneric
	})
	next := fakemodule.NewFakeFingerprinter("fp2", fakemodule.FakeFingerprintFnDoNothing)
	r.fingerprinters = []module.Fingerprinter{canceling, next}

	if _, err := r.FingerprintStep(ctx, portScanReport); !errors.Is(err, context.Canceled) {
		t.Fatalf("FingerprintStep() error = %v, want %v", err, context.Canceled)
	}

	if next.CountCalls() != 0 {
		t.Errorf("fp2 was called %d times, want 0", next.CountCalls())
	}

	// The failure is still accounted for as what it is: a module failure.
	if !r.degraded.Load() {
		t.Errorf("degraded = false, want the fp1 failure to be recorded")
	}
}

func TestRun(t *testing.T) {
	testReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		TargetInfo: rpb.TargetInfo_builder{
			NetworkEndpoints: []*npb.NetworkEndpoint{
				npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP,
					IpAddress: npb.IpAddress_builder{
						AddressFamily: npb.AddressFamily_IPV4,
						Address:       "1.1.1.1",
					}.Build(),
				}.Build(),
			},
		}.Build(),
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
			nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
		},
	}.Build())
	testReportFn := func(ctx context.Context, target string) (*report.PortScan, error) {
		return testReport, nil
	}

	testEmptyReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		TargetInfo: rpb.TargetInfo_builder{
			NetworkEndpoints: []*npb.NetworkEndpoint{
				npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP,
					IpAddress: npb.IpAddress_builder{
						AddressFamily: npb.AddressFamily_IPV4,
						Address:       "1.1.1.1",
					}.Build(),
				}.Build(),
			},
		}.Build(),
	}.Build())
	testEmptyReportFn := func(ctx context.Context, target string) (*report.PortScan, error) {
		return testEmptyReport, nil
	}

	granularTestReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		TargetInfo: rpb.TargetInfo_builder{
			NetworkEndpoints: []*npb.NetworkEndpoint{
				npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP,
					IpAddress: npb.IpAddress_builder{
						AddressFamily: npb.AddressFamily_IPV4,
						Address:       "1.1.1.1",
					}.Build(),
				}.Build(),
			},
		}.Build(),
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
			nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
			nspb.NetworkService_builder{ServiceName: "svc3"}.Build(),
		},
	}.Build())
	granularTestReportFn := func(ctx context.Context, target string) (*report.PortScan, error) {
		return granularTestReport, nil
	}

	fakeDetectFnWithGranularFindings := func(ctx context.Context, svc *netservice.NetworkService) error {
		switch svc.ServiceName() {
		case "svc1":
			svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
				MainID: finding.ID{Publisher: "FAKE", Value: "Vuln1"},
				Title:  "Fake Vulnerability 1",
			}), finding.VulnTypeVerified)
		case "svc2":
			svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
				MainID: finding.ID{Publisher: "FAKE", Value: "Vuln2"},
				Title:  "Fake Vulnerability 2",
			}), finding.VulnTypePresent)
		case "svc3":
			svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
				MainID: finding.ID{Publisher: "FAKE", Value: "Vuln3"},
				Title:  "Fake Vulnerability 3",
			}), finding.VulnTypeSafe)
		}
		return nil
	}

	fakeDetectFnPartialTimeout := func(ctx context.Context, svc *netservice.NetworkService) error {
		if svc.ServiceName() != "svc1" {
			return nil
		}
		svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
			MainID: finding.ID{Publisher: "FAKE", Value: "Vuln1"},
			Title:  "Fake Vulnerability 1",
		}), finding.VulnTypeVerified)
		return fmt.Errorf("%w: %w", config.ErrBruteForceTimeout, context.DeadlineExceeded)
	}

	fakeDetectFnSecondDetector := func(ctx context.Context, svc *netservice.NetworkService) error {
		if svc.ServiceName() != "svc2" {
			return nil
		}
		svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
			MainID: finding.ID{Publisher: "FAKE", Value: "Vuln2"},
			Title:  "Fake Vulnerability 2",
		}), finding.VulnTypePresent)
		return nil
	}

	tests := []struct {
		name           string
		portScanner    module.PortScanner
		fingerprinters []module.Fingerprinter
		detectors      []module.VulnDetector
		target         string
		wantErr        error
		want           *srpb.ScanResults
	}{
		{
			name:        "when_no_port_scanner_is_registered_returns_error",
			portScanner: nil,
			wantErr:     ErrNoPortScanner,
		},
		{
			name:        "when_port_scan_fails_returns_error",
			portScanner: fakemodule.NewFakePortScanner("ps1", fakemodule.FakePortScanFnErrors),
			wantErr:     fakemodule.ErrFakePortScanGeneric,
		},
		{
			name:        "when_fingerprinting_fails_scan_is_partially_succeeded",
			portScanner: fakemodule.NewFakePortScanner("ps1", testReportFn),
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnErrors),
			},
			wantErr: nil,
			want: srpb.ScanResults_builder{
				ScanStatus:           srpb.ScanStatus_PARTIALLY_SUCCEEDED,
				TargetAlive:          true,
				FullDetectionReports: &srpb.FullDetectionReports{},
				ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
					TargetInfo: rpb.TargetInfo_builder{
						NetworkEndpoints: []*npb.NetworkEndpoint{
							npb.NetworkEndpoint_builder{
								Type: npb.NetworkEndpoint_IP,
								IpAddress: npb.IpAddress_builder{
									AddressFamily: npb.AddressFamily_IPV4,
									Address:       "1.1.1.1",
								}.Build(),
							}.Build(),
						},
					}.Build(),
					// The fingerprinter could not enrich them, but the services
					// themselves survive.
					NetworkServices: []*nspb.NetworkService{
						nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
						nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name:        "when_detector_fails_scan_is_partially_succeeded",
			portScanner: fakemodule.NewFakePortScanner("ps1", testReportFn),
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnDoNothing),
			},
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakemodule.FakeDetectFnErrors),
			},
			wantErr: nil,
			want: srpb.ScanResults_builder{
				ScanStatus:           srpb.ScanStatus_PARTIALLY_SUCCEEDED,
				TargetAlive:          true,
				FullDetectionReports: &srpb.FullDetectionReports{},
				ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
					TargetInfo: rpb.TargetInfo_builder{
						NetworkEndpoints: []*npb.NetworkEndpoint{
							npb.NetworkEndpoint_builder{
								Type: npb.NetworkEndpoint_IP,
								IpAddress: npb.IpAddress_builder{
									AddressFamily: npb.AddressFamily_IPV4,
									Address:       "1.1.1.1",
								}.Build(),
							}.Build(),
						},
					}.Build(),
					NetworkServices: []*nspb.NetworkService{
						nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
						nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name:        "when_scan_succeeds_returns_report",
			portScanner: fakemodule.NewFakePortScanner("ps1", testReportFn),
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnDoNothing),
			},
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakemodule.FakeDetectFnNoFindings),
			},
			wantErr: nil,
			want: srpb.ScanResults_builder{
				ScanStatus:           srpb.ScanStatus_SUCCEEDED,
				TargetAlive:          true,
				FullDetectionReports: &srpb.FullDetectionReports{},
				ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
					TargetInfo: rpb.TargetInfo_builder{
						NetworkEndpoints: []*npb.NetworkEndpoint{
							npb.NetworkEndpoint_builder{
								Type: npb.NetworkEndpoint_IP,
								IpAddress: npb.IpAddress_builder{
									AddressFamily: npb.AddressFamily_IPV4,
									Address:       "1.1.1.1",
								}.Build(),
							}.Build(),
						},
					}.Build(),
					NetworkServices: []*nspb.NetworkService{
						nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
						nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name:        "when_scan_succeeds_with_no_open_ports_returns_report",
			portScanner: fakemodule.NewFakePortScanner("ps1", testEmptyReportFn),
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnDoNothing),
			},
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakemodule.FakeDetectFnNoFindings),
			},
			wantErr: nil,
			want: srpb.ScanResults_builder{
				ScanStatus:           srpb.ScanStatus_SUCCEEDED,
				TargetAlive:          false,
				FullDetectionReports: &srpb.FullDetectionReports{},
				ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
					TargetInfo: rpb.TargetInfo_builder{
						NetworkEndpoints: []*npb.NetworkEndpoint{
							npb.NetworkEndpoint_builder{
								Type: npb.NetworkEndpoint_IP,
								IpAddress: npb.IpAddress_builder{
									AddressFamily: npb.AddressFamily_IPV4,
									Address:       "1.1.1.1",
								}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
		},
		{
			name:        "when_granular_vulnerabilities_are_detected_filters_properly",
			portScanner: fakemodule.NewFakePortScanner("ps1", granularTestReportFn),
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnDoNothing),
			},
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakeDetectFnWithGranularFindings),
			},
			wantErr: nil,
			want: srpb.ScanResults_builder{
				ScanStatus:  srpb.ScanStatus_SUCCEEDED,
				TargetAlive: true,
				ScanFindings: []*srpb.ScanFinding{
					srpb.ScanFinding_builder{
						TargetInfo: rpb.TargetInfo_builder{
							NetworkEndpoints: []*npb.NetworkEndpoint{
								npb.NetworkEndpoint_builder{
									Type: npb.NetworkEndpoint_IP,
									IpAddress: npb.IpAddress_builder{
										AddressFamily: npb.AddressFamily_IPV4,
										Address:       "1.1.1.1",
									}.Build(),
								}.Build(),
							},
						}.Build(),
						NetworkService: nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
						Vulnerability: vpb.Vulnerability_builder{
							MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln1"}.Build(),
							Title:  "Fake Vulnerability 1",
						}.Build(),
					}.Build(),
					srpb.ScanFinding_builder{
						TargetInfo: rpb.TargetInfo_builder{
							NetworkEndpoints: []*npb.NetworkEndpoint{
								npb.NetworkEndpoint_builder{
									Type: npb.NetworkEndpoint_IP,
									IpAddress: npb.IpAddress_builder{
										AddressFamily: npb.AddressFamily_IPV4,
										Address:       "1.1.1.1",
									}.Build(),
								}.Build(),
							},
						}.Build(),
						NetworkService: nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
						Vulnerability: vpb.Vulnerability_builder{
							MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln2"}.Build(),
							Title:  "Fake Vulnerability 2",
						}.Build(),
					}.Build(),
				},
				FullDetectionReports: srpb.FullDetectionReports_builder{
					DetectionReports: []*dpb.DetectionReport{
						dpb.DetectionReport_builder{
							DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
							NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
							Vulnerability: vpb.Vulnerability_builder{
								MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln1"}.Build(),
								Title:  "Fake Vulnerability 1",
							}.Build(),
						}.Build(),
						dpb.DetectionReport_builder{
							DetectionStatus: dpb.DetectionStatus_VULNERABILITY_PRESENT,
							NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
							Vulnerability: vpb.Vulnerability_builder{
								MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln2"}.Build(),
								Title:  "Fake Vulnerability 2",
							}.Build(),
						}.Build(),
						dpb.DetectionReport_builder{
							DetectionStatus: dpb.DetectionStatus_SAFE,
							NetworkService:  nspb.NetworkService_builder{ServiceName: "svc3"}.Build(),
							Vulnerability: vpb.Vulnerability_builder{
								MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln3"}.Build(),
								Title:  "Fake Vulnerability 3",
							}.Build(),
						}.Build(),
					},
				}.Build(),
				ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
					TargetInfo: rpb.TargetInfo_builder{
						NetworkEndpoints: []*npb.NetworkEndpoint{
							npb.NetworkEndpoint_builder{
								Type: npb.NetworkEndpoint_IP,
								IpAddress: npb.IpAddress_builder{
									AddressFamily: npb.AddressFamily_IPV4,
									Address:       "1.1.1.1",
								}.Build(),
							}.Build(),
						},
					}.Build(),
					NetworkServices: []*nspb.NetworkService{
						nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
						nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
						nspb.NetworkService_builder{ServiceName: "svc3"}.Build(),
					},
				}.Build(),
			}.Build(),
		},
		{
			name:        "when_detector_errors_with_partial_findings_scan_is_partially_succeeded_and_findings_preserved",
			portScanner: fakemodule.NewFakePortScanner("ps1", testReportFn),
			fingerprinters: []module.Fingerprinter{
				fakemodule.NewFakeFingerprinter("fp1", fakemodule.FakeFingerprintFnDoNothing),
			},
			detectors: []module.VulnDetector{
				fakemodule.NewFakeVulnDetector("d1", fakeDetectFnPartialTimeout),
				fakemodule.NewFakeVulnDetector("d2", fakeDetectFnSecondDetector),
			},
			wantErr: nil,
			want: srpb.ScanResults_builder{
				ScanStatus:  srpb.ScanStatus_PARTIALLY_SUCCEEDED,
				TargetAlive: true,
				ScanFindings: []*srpb.ScanFinding{
					srpb.ScanFinding_builder{
						TargetInfo: rpb.TargetInfo_builder{
							NetworkEndpoints: []*npb.NetworkEndpoint{
								npb.NetworkEndpoint_builder{
									Type: npb.NetworkEndpoint_IP,
									IpAddress: npb.IpAddress_builder{
										AddressFamily: npb.AddressFamily_IPV4,
										Address:       "1.1.1.1",
									}.Build(),
								}.Build(),
							},
						}.Build(),
						NetworkService: nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
						Vulnerability: vpb.Vulnerability_builder{
							MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln1"}.Build(),
							Title:  "Fake Vulnerability 1",
						}.Build(),
					}.Build(),
					srpb.ScanFinding_builder{
						TargetInfo: rpb.TargetInfo_builder{
							NetworkEndpoints: []*npb.NetworkEndpoint{
								npb.NetworkEndpoint_builder{
									Type: npb.NetworkEndpoint_IP,
									IpAddress: npb.IpAddress_builder{
										AddressFamily: npb.AddressFamily_IPV4,
										Address:       "1.1.1.1",
									}.Build(),
								}.Build(),
							},
						}.Build(),
						NetworkService: nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
						Vulnerability: vpb.Vulnerability_builder{
							MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln2"}.Build(),
							Title:  "Fake Vulnerability 2",
						}.Build(),
					}.Build(),
				},
				FullDetectionReports: srpb.FullDetectionReports_builder{
					DetectionReports: []*dpb.DetectionReport{
						dpb.DetectionReport_builder{
							DetectionStatus: dpb.DetectionStatus_VULNERABILITY_VERIFIED,
							NetworkService:  nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
							Vulnerability: vpb.Vulnerability_builder{
								MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln1"}.Build(),
								Title:  "Fake Vulnerability 1",
							}.Build(),
						}.Build(),
						dpb.DetectionReport_builder{
							DetectionStatus: dpb.DetectionStatus_VULNERABILITY_PRESENT,
							NetworkService:  nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
							Vulnerability: vpb.Vulnerability_builder{
								MainId: vpb.VulnerabilityId_builder{Publisher: "FAKE", Value: "Vuln2"}.Build(),
								Title:  "Fake Vulnerability 2",
							}.Build(),
						}.Build(),
					},
				}.Build(),
				ReconnaissanceReport: rpb.ReconnaissanceReport_builder{
					TargetInfo: rpb.TargetInfo_builder{
						NetworkEndpoints: []*npb.NetworkEndpoint{
							npb.NetworkEndpoint_builder{
								Type: npb.NetworkEndpoint_IP,
								IpAddress: npb.IpAddress_builder{
									AddressFamily: npb.AddressFamily_IPV4,
									Address:       "1.1.1.1",
								}.Build(),
							}.Build(),
						},
					}.Build(),
					NetworkServices: []*nspb.NetworkService{
						nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
						nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
					},
				}.Build(),
			}.Build(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := New(config.Default())
			if err != nil {
				t.Fatalf("New() returned error %v, want nil", err)
			}

			r.portScanner = tc.portScanner
			r.fingerprinters = tc.fingerprinters
			r.detectors = tc.detectors
			got, err := r.Run(t.Context(), "irrelevant")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Run() error = %v, wantErr %v", err, tc.wantErr)
			}

			if tc.wantErr != nil {
				return
			}

			gotProto := got.ToProto()
			if gotProto.GetScanStartTimestamp() == nil {
				t.Errorf("Run() ScanStartTimestamp is nil, want non-nil")
			}

			if gotProto.GetScanDuration() == nil {
				t.Errorf("Run() ScanDuration is nil, want non-nil")
			}

			opts := []cmp.Option{
				protocmp.Transform(),
				protocmp.SortRepeatedFields(&rpb.ReconnaissanceReport{}, "network_services"),
				protocmp.SortRepeatedFields(&srpb.ScanResults{}, "scan_findings"),
				protocmp.SortRepeatedFields(&srpb.FullDetectionReports{}, "detection_reports"),
				protocmp.IgnoreFields(&srpb.ScanResults{}, "scan_start_timestamp", "scan_duration"),
				protocmp.IgnoreFields(&dpb.DetectionReport{}, "target_info", "detection_timestamp"),
			}
			if diff := cmp.Diff(tc.want, gotProto, opts...); diff != "" {
				t.Errorf("Run() returned diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRun_PluginTimeout(t *testing.T) {
	portScanReport := report.PortScanFromProto(rpb.PortScanningReport_builder{
		TargetInfo: rpb.TargetInfo_builder{
			NetworkEndpoints: []*npb.NetworkEndpoint{
				npb.NetworkEndpoint_builder{
					Type: npb.NetworkEndpoint_IP,
					IpAddress: npb.IpAddress_builder{
						AddressFamily: npb.AddressFamily_IPV4,
						Address:       "1.1.1.1",
					}.Build(),
				}.Build(),
			},
		}.Build(),
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
			nspb.NetworkService_builder{ServiceName: "svc2"}.Build(),
		},
	}.Build())
	portScanReportFn := func(ctx context.Context, target string) (*report.PortScan, error) {
		return portScanReport, nil
	}

	t.Run("when_port_scanner_times_out_returns_plugin_timeout_error", func(t *testing.T) {
		cfg := config.FromProto(cpb.Config_builder{
			Globalcfg: cpb.GlobalConfig_builder{
				Performance: cpb.GlobalConfig_Performance_builder{
					DefaultPluginTimeoutSeconds: new(int32(1)),
				}.Build(),
			}.Build(),
		}.Build())
		r, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v, want nil", err)
		}

		ps := fakemodule.NewFakePortScanner("ps1", func(ctx context.Context, target string) (*report.PortScan, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		r.portScanner = ps

		_, err = r.Run(t.Context(), "1.1.1.1")
		if !errors.Is(err, config.ErrPluginTimeout) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Run() error = %v, want errors.Is(ErrPluginTimeout) and errors.Is(context.DeadlineExceeded)", err)
		}
	})

	t.Run("when_fingerprinter_times_out_skips_remaining_services_and_runs_next_fingerprinter", func(t *testing.T) {
		cfg := config.FromProto(cpb.Config_builder{
			Globalcfg: cpb.GlobalConfig_builder{
				Performance: cpb.GlobalConfig_Performance_builder{
					MaxConcurrency:       new(int32(1)),
					PluginTimeoutSeconds: map[string]int32{"fp1": 1},
				}.Build(),
			}.Build(),
		}.Build())
		r, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v, want nil", err)
		}

		fp1 := fakemodule.NewFakeFingerprinter("fp1", func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		})
		fp2 := fakemodule.NewFakeFingerprinter("fp2", func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
			pb := svc.Proto()
			pb.SetServiceName(pb.GetServiceName() + "_fp2")
			return []*netservice.NetworkService{netservice.FromProto(pb)}, nil
		})
		r.portScanner = fakemodule.NewFakePortScanner("ps1", portScanReportFn)
		r.fingerprinters = []module.Fingerprinter{fp1, fp2}

		got, err := r.Run(t.Context(), "1.1.1.1")
		if err != nil {
			t.Fatalf("Run() error = %v, want nil", err)
		}
		if got.Status() != report.ScanStatusPartiallySucceeded {
			t.Errorf("Run() Status = %v, want %v", got.Status(), report.ScanStatusPartiallySucceeded)
		}
		if fp1.CountCalls() != 1 {
			t.Errorf("fp1.CountCalls() = %d, want 1 (second service skipped after budget exhaustion)", fp1.CountCalls())
		}
		if fp2.CountCalls() != 2 {
			t.Errorf("fp2.CountCalls() = %d, want 2", fp2.CountCalls())
		}

		wantServices := []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1_fp2"}.Build(),
			nspb.NetworkService_builder{ServiceName: "svc2_fp2"}.Build(),
		}
		if diff := cmp.Diff(wantServices, got.ToProto().GetReconnaissanceReport().GetNetworkServices(),
			protocmp.Transform(),
			cmpopts.SortSlices(func(a, b *nspb.NetworkService) bool { return a.GetServiceName() < b.GetServiceName() }),
		); diff != "" {
			t.Errorf("Run() NetworkServices diff (-want +got):\n%s", diff)
		}
	})

	t.Run("when_detector_times_out_preserves_partial_findings_and_runs_remaining_detectors", func(t *testing.T) {
		cfg := config.FromProto(cpb.Config_builder{
			Globalcfg: cpb.GlobalConfig_builder{
				Performance: cpb.GlobalConfig_Performance_builder{
					MaxConcurrency:       new(int32(1)),
					PluginTimeoutSeconds: map[string]int32{"d1": 1},
				}.Build(),
			}.Build(),
		}.Build())
		r, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v, want nil", err)
		}

		d1 := fakemodule.NewFakeVulnDetector("d1", func(ctx context.Context, svc *netservice.NetworkService) error {
			<-ctx.Done()
			svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
				MainID: finding.ID{Publisher: "FAKE", Value: "Vuln1"},
				Title:  "Partial Vulnerability",
			}), finding.VulnTypeVerified)
			return ctx.Err()
		})
		d2 := fakemodule.NewFakeVulnDetector("d2", func(ctx context.Context, svc *netservice.NetworkService) error {
			if svc.ServiceName() != "svc2" {
				return nil
			}
			svc.AddVulnerability(ctx, finding.NewVulnerability(finding.VulnerabilityOptions{
				MainID: finding.ID{Publisher: "FAKE", Value: "Vuln2"},
				Title:  "Second Detector Vulnerability",
			}), finding.VulnTypePresent)
			return nil
		})

		r.portScanner = fakemodule.NewFakePortScanner("ps1", portScanReportFn)
		r.detectors = []module.VulnDetector{d1, d2}

		got, err := r.Run(t.Context(), "1.1.1.1")
		if err != nil {
			t.Fatalf("Run() error = %v, want nil", err)
		}
		if got.Status() != report.ScanStatusPartiallySucceeded {
			t.Errorf("Run() Status = %v, want %v", got.Status(), report.ScanStatusPartiallySucceeded)
		}
		if d1.CountCalls() != 1 {
			t.Errorf("d1.CountCalls() = %d, want 1 (second service skipped after budget exhaustion)", d1.CountCalls())
		}
		if d2.CountCalls() != 2 {
			t.Errorf("d2.CountCalls() = %d, want 2", d2.CountCalls())
		}
		if len(got.Findings()) != 2 {
			t.Errorf("len(Findings()) = %d, want 2 (partial finding from d1 + finding from d2)", len(got.Findings()))
		}
	})

	t.Run("when_per_plugin_override_is_zero_disables_default_timeout", func(t *testing.T) {
		cfg := config.FromProto(cpb.Config_builder{
			Globalcfg: cpb.GlobalConfig_builder{
				Performance: cpb.GlobalConfig_Performance_builder{
					DefaultPluginTimeoutSeconds: new(int32(1)),
					PluginTimeoutSeconds:        map[string]int32{"fp1": 0},
				}.Build(),
			}.Build(),
		}.Build())
		r, err := New(cfg)
		if err != nil {
			t.Fatalf("New() error = %v, want nil", err)
		}

		singlePortScan := report.PortScanFromProto(rpb.PortScanningReport_builder{
			NetworkServices: []*nspb.NetworkService{
				nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
			},
		}.Build())
		r.portScanner = fakemodule.NewFakePortScanner("ps1", func(ctx context.Context, target string) (*report.PortScan, error) {
			return singlePortScan, nil
		})
		r.fingerprinters = []module.Fingerprinter{
			fakemodule.NewFakeFingerprinter("fp1", func(ctx context.Context, svc *netservice.NetworkService) ([]*netservice.NetworkService, error) {
				timer := time.NewTimer(1100 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					return []*netservice.NetworkService{svc}, nil
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}),
		}

		got, err := r.Run(t.Context(), "1.1.1.1")
		if err != nil {
			t.Fatalf("Run() error = %v, want nil", err)
		}
		if got.Status() != report.ScanStatusSucceeded {
			t.Errorf("Run() Status = %v, want %v", got.Status(), report.ScanStatusSucceeded)
		}
	})
}

type fakeTimeoutDetector struct {
	*fakemodule.FakeVulnDetector
	timeoutFn func() (time.Duration, bool)
}

func (f *fakeTimeoutDetector) PluginTimeout() (time.Duration, bool) {
	return f.timeoutFn()
}

func TestRun_ModuleTimeoutProvider(t *testing.T) {
	singlePortScan := report.PortScanFromProto(rpb.PortScanningReport_builder{
		NetworkServices: []*nspb.NetworkService{
			nspb.NetworkService_builder{ServiceName: "svc1"}.Build(),
		},
	}.Build())

	tests := []struct {
		name          string
		defaultSecs   int32
		perPlugin     map[string]int32
		moduleTimeout func() (time.Duration, bool)
		wantStatus    srpb.ScanStatus
	}{
		{
			name:        "when_module_timeout_is_set_overrides_default_plugin_timeout",
			defaultSecs: 1,
			moduleTimeout: func() (time.Duration, bool) {
				return 5 * time.Second, true
			},
			wantStatus: srpb.ScanStatus_SUCCEEDED,
		},
		{
			name:        "when_module_timeout_is_zero_disables_default_plugin_timeout",
			defaultSecs: 1,
			moduleTimeout: func() (time.Duration, bool) {
				return 0, true
			},
			wantStatus: srpb.ScanStatus_SUCCEEDED,
		},
		{
			name:        "when_module_timeout_is_absent_falls_back_to_default_plugin_timeout",
			defaultSecs: 1,
			moduleTimeout: func() (time.Duration, bool) {
				return 5 * time.Second, false
			},
			wantStatus: srpb.ScanStatus_PARTIALLY_SUCCEEDED,
		},
		{
			name:        "when_per_plugin_timeout_is_set_overrides_module_timeout",
			defaultSecs: 10,
			perPlugin:   map[string]int32{"d1": 1},
			moduleTimeout: func() (time.Duration, bool) {
				return 10 * time.Second, true
			},
			wantStatus: srpb.ScanStatus_PARTIALLY_SUCCEEDED,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := config.FromProto(cpb.Config_builder{
				Globalcfg: cpb.GlobalConfig_builder{
					Performance: cpb.GlobalConfig_Performance_builder{
						MaxConcurrency:              new(int32(1)),
						DefaultPluginTimeoutSeconds: new(tc.defaultSecs),
						PluginTimeoutSeconds:        tc.perPlugin,
					}.Build(),
				}.Build(),
			}.Build())
			r, err := New(cfg)
			if err != nil {
				t.Fatalf("New() error = %v, want nil", err)
			}

			r.portScanner = fakemodule.NewFakePortScanner("ps1", func(ctx context.Context, target string) (*report.PortScan, error) {
				return singlePortScan, nil
			})
			base := fakemodule.NewFakeVulnDetector("d1", func(ctx context.Context, svc *netservice.NetworkService) error {
				if tc.wantStatus == srpb.ScanStatus_PARTIALLY_SUCCEEDED {
					<-ctx.Done()
					return ctx.Err()
				}
				timer := time.NewTimer(1100 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			})
			r.detectors = []module.VulnDetector{
				&fakeTimeoutDetector{
					FakeVulnDetector: base,
					timeoutFn:        tc.moduleTimeout,
				},
			}

			got, err := r.Run(t.Context(), "1.1.1.1")
			if err != nil {
				t.Fatalf("Run() error = %v, want nil", err)
			}
			if got.ToProto().GetScanStatus() != tc.wantStatus {
				t.Errorf("Run() ScanStatus = %v, want %v", got.ToProto().GetScanStatus(), tc.wantStatus)
			}
		})
	}
}
