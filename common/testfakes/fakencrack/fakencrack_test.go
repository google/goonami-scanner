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

package fakencrack

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/google/goonami-scanner/common/clients/ncrack"
)

func TestFakeNcrack(t *testing.T) {
	t.Run("when_created_with_new_returns_configured_output_and_error", func(t *testing.T) {
		wantOut := &ncrack.OutputNormal{
			DiscoveredCredentials: []ncrack.DiscoveredCredential{
				{Service: "ssh", Username: "root", Password: "toor"},
			},
		}
		wantErr := errors.New("boom")
		client := New(wantOut, wantErr)

		gotOut, gotErr := client.Run(t.Context(), &ncrack.Request{})
		if !errors.Is(gotErr, wantErr) {
			t.Errorf("Run() error = %v, want %v", gotErr, wantErr)
		}
		if gotOut != wantOut {
			t.Errorf("Run() output = %v, want %v", gotOut, wantOut)
		}
	})

	t.Run("when_created_with_func_invokes_callback", func(t *testing.T) {
		called := false
		client := NewWithFunc(func(ctx context.Context, req *ncrack.Request) (*ncrack.OutputNormal, error) {
			called = true
			return &ncrack.OutputNormal{}, nil
		})

		if _, err := client.Run(t.Context(), &ncrack.Request{}); err != nil {
			t.Fatalf("Run() unexpected error: %v", err)
		}
		if !called {
			t.Errorf("Run() did not invoke callback")
		}
	})

	t.Run("when_created_from_file_parses_report", func(t *testing.T) {
		client, err := FromFile(filepath.Join("testdata", "sample.report"))
		if err != nil {
			t.Fatalf("FromFile() unexpected error: %v", err)
		}
		out, err := client.Run(t.Context(), &ncrack.Request{})
		if err != nil {
			t.Fatalf("Run() unexpected error: %v", err)
		}
		if len(out.DiscoveredCredentials) != 1 || out.DiscoveredCredentials[0].Username != "root" {
			t.Errorf("Run() credentials = %+v, want 1 root credential", out.DiscoveredCredentials)
		}
	})

	t.Run("when_created_from_nonexistent_file_returns_error", func(t *testing.T) {
		if _, err := FromFile(filepath.Join("testdata", "missing.report")); err == nil {
			t.Errorf("FromFile() error = nil, want non-nil")
		}
	})

	t.Run("when_excluded_services_configured_matches_case_insensitively", func(t *testing.T) {
		client := New(nil, nil).WithExcludedServices("rdp")
		if !client.IsTargetServiceExcluded("RDP") {
			t.Errorf("IsTargetServiceExcluded(\"RDP\") = false, want true")
		}
		if client.IsTargetServiceExcluded("ssh") {
			t.Errorf("IsTargetServiceExcluded(\"ssh\") = true, want false")
		}
	})
}
