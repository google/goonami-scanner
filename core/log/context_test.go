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

package log

import (
	"context"
	"testing"
)

func buildTestContext(ctx context.Context, host string, module string, service ServiceEndpoint) context.Context {
	switch {
	case service != nil && module != "":
		return ContextForModuleAndService(ctx, module, service)
	case service != nil:
		return ContextForService(ctx, service)
	case host != "" && module != "":
		return ContextForModuleAndHost(ctx, module, host)
	case host != "":
		return ContextForHost(ctx, host)
	case module != "":
		return ContextForModule(ctx, module)
	default:
		return ctx
	}
}

func TestHostFromContext(t *testing.T) {
	testCases := []struct {
		name       string
		parentHost string
		host       string
		module     string
		service    ServiceEndpoint
		want       string
	}{
		{
			name: "when_no_host_returns_empty_string",
			want: "",
		},
		{
			name: "when_host_set_directly_returns_host",
			host: "10.0.0.1",
			want: "10.0.0.1",
		},
		{
			name:   "when_module_and_host_set_returns_host",
			host:   "10.0.0.1",
			module: "my-module",
			want:   "10.0.0.1",
		},
		{
			name:   "when_module_only_set_returns_empty_string",
			module: "my-module",
			want:   "",
		},
		{
			name:    "when_host_set_via_service_returns_host",
			service: testService("", "example.com", 80),
			want:    "example.com",
		},
		{
			name:    "when_ip_and_hostname_set_via_service_returns_combined_host",
			service: testService("1.2.3.4", "example.com", 80),
			want:    "1.2.3.4_example.com",
		},
		{
			name:    "when_module_and_service_set_returns_host",
			module:  "my-module",
			service: testService("1.2.3.4", "", 443),
			want:    "1.2.3.4",
		},
		{
			name:    "when_service_missing_host_returns_empty_string",
			service: testService("", "", 8080),
			want:    "",
		},
		{
			name:       "when_service_overrides_existing_host_returns_new_host",
			parentHost: "10.0.0.1",
			service:    testService("1.2.3.4", "", 443),
			want:       "1.2.3.4",
		},
		{
			name:       "when_service_missing_host_clears_existing_host",
			parentHost: "10.0.0.1",
			service:    testService("", "", 8080),
			want:       "",
		},
		{
			name:       "when_module_and_service_missing_host_clears_existing_host",
			parentHost: "10.0.0.1",
			module:     "my-module",
			service:    testService("", "", 8080),
			want:       "",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			if tc.parentHost != "" {
				ctx = ContextForHost(ctx, tc.parentHost)
			}
			ctx = buildTestContext(ctx, tc.host, tc.module, tc.service)
			if got := HostFromContext(ctx); got != tc.want {
				t.Errorf("HostFromContext() = %q, want %q", got, tc.want)
			}
		})
	}

	clearedCtx := ContextForService(ContextForHost(t.Context(), "10.0.0.1"), nil)
	if got := HostFromContext(clearedCtx); got != "" {
		t.Errorf("HostFromContext(nil service) = %q, want empty string", got)
	}
}

func TestModuleFromContext(t *testing.T) {
	testCases := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{
			name: "when_no_module_returns_empty_string",
			ctx:  t.Context(),
			want: "",
		},
		{
			name: "when_module_set_directly_returns_module",
			ctx:  ContextForModule(t.Context(), "my-module"),
			want: "my-module",
		},
		{
			name: "when_module_and_host_set_returns_module",
			ctx:  ContextForModuleAndHost(t.Context(), "host-module", "10.0.0.1"),
			want: "host-module",
		},
		{
			name: "when_module_and_service_set_returns_module",
			ctx:  ContextForModuleAndService(t.Context(), "svc-module", testService("1.2.3.4", "", 443)),
			want: "svc-module",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := ModuleFromContext(tc.ctx); got != tc.want {
				t.Errorf("ModuleFromContext() = %q, want %q", got, tc.want)
			}
		})
	}
}
