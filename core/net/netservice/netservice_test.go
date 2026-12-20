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

package netservice

import (
	"bytes"
	"errors"
	"fmt"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/testing/protocmp"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	spb "github.com/google/tsunami-security-scanner/proto/go/software_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
	wcpb "github.com/google/tsunami-security-scanner/proto/go/web_crawl_go_proto"
)

func TestHasTLS(t *testing.T) {
	tests := []struct {
		name    string
		service *nspb.NetworkService
		want    bool
	}{
		{
			name:    "when_no_ssl_versions_are_present_returns_false",
			service: nspb.NetworkService_builder{}.Build(),
			want:    false,
		},
		{
			name: "when_ssl_versions_are_present_returns_true",
			service: nspb.NetworkService_builder{
				SupportedSslVersions: []string{"TLSv1.2"},
			}.Build(),
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromProto(tc.service).HasTLS(); got != tc.want {
				t.Errorf("HasTLS(%v) = %v, want: %v", tc.service, got, tc.want)
			}
		})
	}
}

func TestIsWebService(t *testing.T) {
	tests := []struct {
		name    string
		service *nspb.NetworkService
		want    bool
	}{
		{
			name:    "when_no_http_methods_are_present_returns_false",
			service: nspb.NetworkService_builder{}.Build(),
			want:    false,
		},
		{
			name: "when_http_methods_are_present_returns_true",
			service: nspb.NetworkService_builder{
				SupportedHttpMethods: []string{"GET"},
			}.Build(),
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromProto(tc.service).IsWebService(); got != tc.want {
				t.Errorf("IsWebService(%v) = %v, want: %v", tc.service, got, tc.want)
			}
		})
	}
}

func TestBuildWebRoot(t *testing.T) {
	tests := []struct {
		name    string
		service *nspb.NetworkService
		want    string
		wantErr error
	}{
		{
			name: "when_no_tls_is_supported_returns_http_uri",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Hostname: npb.Hostname_builder{Name: "localhost.lan"}.Build(),
					Port:     npb.Port_builder{PortNumber: 80}.Build(),
				}.Build(),
			}.Build(),
			want:    "http://localhost.lan:80",
			wantErr: nil,
		},
		{
			name: "when_tls_is_supported_returns_https_uri",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Hostname: npb.Hostname_builder{Name: "localhost.lan"}.Build(),
					Port:     npb.Port_builder{PortNumber: 443}.Build(),
				}.Build(),
				SupportedSslVersions: []string{"TLSv1.2"},
			}.Build(),
			want:    "https://localhost.lan:443",
			wantErr: nil,
		},
		{
			name: "when_endpoint_is_missing_address_returns_error",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Port: npb.Port_builder{PortNumber: 80}.Build(),
				}.Build(),
			}.Build(),
			want:    "",
			wantErr: netendpoint.ErrEndpointMissingAddress,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromProto(tc.service).BuildWebRoot()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("BuildWebRoot(%v) got err %v, wantErr: %v", tc.service, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if got != tc.want {
				t.Errorf("BuildWebRoot(%v) = %v, want: %v", tc.service, got, tc.want)
			}
		})
	}
}

func TestBuildAllWebRoots(t *testing.T) {
	tests := []struct {
		name    string
		service *nspb.NetworkService
		want    []string
		wantErr error
	}{
		{
			name: "when_no_tls_is_supported_returns_http_uris",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Hostname: npb.Hostname_builder{Name: "localhost.lan"}.Build(),
					Port:     npb.Port_builder{PortNumber: 80}.Build(),
				}.Build(),
			}.Build(),
			want:    []string{"http://localhost.lan:80"},
			wantErr: nil,
		},
		{
			name: "when_tls_is_supported_returns_https_uris",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Hostname: npb.Hostname_builder{Name: "localhost.lan"}.Build(),
					Port:     npb.Port_builder{PortNumber: 443}.Build(),
				}.Build(),
				SupportedSslVersions: []string{"TLSv1.2"},
			}.Build(),
			want:    []string{"https://localhost.lan:443"},
			wantErr: nil,
		},
		{
			name: "when_endpoint_has_ip_and_hostname_returns_multiple_uris",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Hostname:  npb.Hostname_builder{Name: "localhost.lan"}.Build(),
					IpAddress: npb.IpAddress_builder{Address: "127.0.0.1", AddressFamily: npb.AddressFamily_IPV4}.Build(),
					Port:      npb.Port_builder{PortNumber: 443}.Build(),
				}.Build(),
				SupportedSslVersions: []string{"TLSv1.2"},
			}.Build(),
			want:    []string{"https://localhost.lan:443", "https://127.0.0.1:443"},
			wantErr: nil,
		},
		{
			name: "when_endpoint_is_missing_address_returns_error",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: npb.NetworkEndpoint_builder{
					Port: npb.Port_builder{PortNumber: 80}.Build(),
				}.Build(),
			}.Build(),
			want:    nil,
			wantErr: netendpoint.ErrEndpointMissingAddress,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromProto(tc.service).BuildAllWebRoots()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("BuildAllWebRoots(%v) got err %v, wantErr: %v", tc.service, err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("BuildAllWebRoots(%v) returned diff (-want +got):\n%s", tc.service, diff)
			}
		})
	}
}

func TestAddCrawlResults(t *testing.T) {
	tests := []struct {
		name         string
		service      *nspb.NetworkService
		crawlResults []*wcpb.CrawlResult
		want         *nspb.NetworkService
	}{
		{
			name:    "when_service_context_is_missing_it_is_created",
			service: nspb.NetworkService_builder{}.Build(),
			crawlResults: []*wcpb.CrawlResult{
				wcpb.CrawlResult_builder{
					CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
				}.Build(),
			},
			want: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
		},
		{
			name: "when_web_service_context_is_missing_it_is_created",
			service: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{}.Build(),
			}.Build(),
			crawlResults: []*wcpb.CrawlResult{
				wcpb.CrawlResult_builder{
					CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
				}.Build(),
			},
			want: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
		},
		{
			name: "when_crawl_results_are_missing_they_are_initialized_with_new_results",
			service: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{}.Build(),
				}.Build(),
			}.Build(),
			crawlResults: []*wcpb.CrawlResult{
				wcpb.CrawlResult_builder{
					CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
				}.Build(),
			},
			want: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
		},
		{
			name: "when_crawl_results_already_exist_new_results_are_appended",
			service: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			crawlResults: []*wcpb.CrawlResult{
				wcpb.CrawlResult_builder{
					CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/2"}.Build(),
				}.Build(),
			},
			want: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/2"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := FromProto(tc.service)
			svc.AddCrawlResults(tc.crawlResults)
			if diff := cmp.Diff(tc.want, svc.Proto(), protocmp.Transform()); diff != "" {
				t.Errorf("AddCrawlResults(%v, %v) returned diff (-want +got):\n%s", tc.service, tc.crawlResults, diff)
			}
		})
	}
}

func TestWasCrawled(t *testing.T) {
	endpoint := npb.NetworkEndpoint_builder{
		Hostname: npb.Hostname_builder{Name: "local.lan"}.Build(),
	}.Build()

	tests := []struct {
		name    string
		service *nspb.NetworkService
		uri     string
		want    bool
	}{
		{
			name:    "when_service_context_is_missing_returns_false",
			service: nspb.NetworkService_builder{NetworkEndpoint: endpoint}.Build(),
			uri:     "/1",
			want:    false,
		},
		{
			name: "when_web_service_context_is_missing_returns_false",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext:  nspb.ServiceContext_builder{}.Build(),
			}.Build(),
			uri:  "/1",
			want: false,
		},
		{
			name: "when_crawl_results_are_empty_returns_false",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{}.Build(),
				}.Build(),
			}.Build(),
			uri:  "/1",
			want: false,
		},
		{
			name: "when_relative_uri_is_not_in_crawl_results_returns_false",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/2"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:  "/1",
			want: false,
		},
		{
			name: "when_relative_uri_is_in_crawl_results_returns_true",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/2"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:  "/1",
			want: true,
		},
		{
			name: "when_relative_uri_without_slash_is_in_crawl_results_returns_true",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:  "1",
			want: true,
		},
		{
			name: "when_absolute_uri_is_in_crawl_results_returns_true",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:  "http://local.lan/1",
			want: true,
		},
		{
			name: "when_endpoint_is_invalid_returns_false",
			service: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:  "/1",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := FromProto(tc.service).WasCrawled(tc.uri); got != tc.want {
				t.Errorf("WasCrawled(%v, %q) = %v, want: %v", tc.service, tc.uri, got, tc.want)
			}
		})
	}
}

func TestGetCrawlContent(t *testing.T) {
	endpoint := npb.NetworkEndpoint_builder{
		Hostname: npb.Hostname_builder{Name: "local.lan"}.Build(),
	}.Build()

	tests := []struct {
		name            string
		service         *nspb.NetworkService
		uri             string
		wantContent     []byte
		wantContentType wcpb.CrawlContentType
		wantOk          bool
	}{
		{
			name:            "when_service_context_is_missing_returns_false",
			service:         nspb.NetworkService_builder{NetworkEndpoint: endpoint}.Build(),
			uri:             "/1",
			wantContent:     nil,
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED,
			wantOk:          false,
		},
		{
			name: "when_web_service_context_is_missing_returns_false",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext:  nspb.ServiceContext_builder{}.Build(),
			}.Build(),
			uri:             "/1",
			wantContent:     nil,
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED,
			wantOk:          false,
		},
		{
			name: "when_crawl_results_are_empty_returns_false",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{}.Build(),
				}.Build(),
			}.Build(),
			uri:             "/1",
			wantContent:     nil,
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED,
			wantOk:          false,
		},
		{
			name: "when_relative_uri_is_not_in_crawl_results_returns_false",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/2"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:             "/1",
			wantContent:     nil,
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED,
			wantOk:          false,
		},
		{
			name: "when_relative_uri_is_in_crawl_results_returns_content_and_true",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget:      wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
								Content:          []byte("some_content_data"),
								CrawlContentType: wcpb.CrawlContentType_CONTENT_TYPE_RAW,
							}.Build(),
							wcpb.CrawlResult_builder{
								CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://local.lan/2"}.Build(),
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:             "/1",
			wantContent:     []byte("some_content_data"),
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_RAW,
			wantOk:          true,
		},
		{
			name: "when_relative_uri_without_slash_is_in_crawl_results_returns_content_and_true",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget:      wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
								Content:          []byte("some_content_data_no_slash"),
								CrawlContentType: wcpb.CrawlContentType_CONTENT_TYPE_HASH,
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:             "1",
			wantContent:     []byte("some_content_data_no_slash"),
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_HASH,
			wantOk:          true,
		},
		{
			name: "when_absolute_uri_is_in_crawl_results_returns_content_and_true",
			service: nspb.NetworkService_builder{
				NetworkEndpoint: endpoint,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget:      wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
								Content:          []byte("some_absolute_data"),
								CrawlContentType: wcpb.CrawlContentType_CONTENT_TYPE_RAW,
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:             "http://local.lan/1",
			wantContent:     []byte("some_absolute_data"),
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_RAW,
			wantOk:          true,
		},
		{
			name: "when_endpoint_is_invalid_returns_false",
			service: nspb.NetworkService_builder{
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						CrawlResults: []*wcpb.CrawlResult{
							wcpb.CrawlResult_builder{
								CrawlTarget:      wcpb.CrawlTarget_builder{Url: "http://local.lan/1"}.Build(),
								Content:          []byte("some_data"),
								CrawlContentType: wcpb.CrawlContentType_CONTENT_TYPE_RAW,
							}.Build(),
						},
					}.Build(),
				}.Build(),
			}.Build(),
			uri:             "/1",
			wantContent:     nil,
			wantContentType: wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED,
			wantOk:          false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotContent, gotContentType, gotOk := FromProto(tc.service).GetCrawlContent(tc.uri)
			if !bytes.Equal(gotContent, tc.wantContent) || gotContentType != tc.wantContentType || gotOk != tc.wantOk {
				t.Errorf("GetCrawlContent(%v, %q) = (%q, %v, %v), want: (%q, %v, %v)",
					tc.service, tc.uri, gotContent, gotContentType, gotOk, tc.wantContent, tc.wantContentType, tc.wantOk)
			}
		})
	}
}

func TestFromProtoAndProto(t *testing.T) {
	pb := nspb.NetworkService_builder{
		ServiceName: "http",
	}.Build()

	tests := []struct {
		name string
		in   *nspb.NetworkService
		want *nspb.NetworkService
	}{
		{
			name: "when_nil_returns_nil_wrapper_and_nil_proto",
			in:   nil,
			want: nil,
		},
		{
			name: "when_non_nil_returns_underlying_proto",
			in:   pb,
			want: pb,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := FromProto(tc.in)
			if diff := cmp.Diff(tc.want, svc.Proto(), protocmp.Transform()); diff != "" {
				t.Errorf("FromProto(%v).Proto() returned diff (-want +got):\n%s", tc.in, diff)
			}
			if tc.in == nil && svc != nil {
				t.Errorf("FromProto(nil) = %v, want nil", svc)
			}
		})
	}
}

func TestFromProtosAndToProtos(t *testing.T) {
	s1 := nspb.NetworkService_builder{ServiceName: "http"}.Build()
	s2 := nspb.NetworkService_builder{ServiceName: "ssh"}.Build()

	if got := FromProtos(nil); got != nil {
		t.Errorf("FromProtos(nil) = %v, want nil", got)
	}
	if got := ToProtos(nil); got != nil {
		t.Errorf("ToProtos(nil) = %v, want nil", got)
	}

	wrapped := FromProtos([]*nspb.NetworkService{s1, nil, s2})
	if len(wrapped) != 3 || wrapped[1] != nil {
		t.Fatalf("FromProtos() = %v, want len 3 with nil at index 1", wrapped)
	}
	roundTrip := ToProtos(wrapped)
	if diff := cmp.Diff([]*nspb.NetworkService{s1, nil, s2}, roundTrip, protocmp.Transform()); diff != "" {
		t.Errorf("ToProtos(FromProtos(...)) returned diff (-want +got):\n%s", diff)
	}
}

func TestNilNetworkServiceHelpers(t *testing.T) {
	var svc *NetworkService
	if svc.HasTLS() {
		t.Errorf("(*NetworkService)(nil).HasTLS() = true, want false")
	}
	if svc.IsWebService() {
		t.Errorf("(*NetworkService)(nil).IsWebService() = true, want false")
	}
	if svc.IsTCP() {
		t.Errorf("(*NetworkService)(nil).IsTCP() = true, want false")
	}
	if svc.Endpoint() != nil {
		t.Errorf("(*NetworkService)(nil).Endpoint() = %v, want nil", svc.Endpoint())
	}
	if svc.HasEndpoint() {
		t.Errorf("(*NetworkService)(nil).HasEndpoint() = true, want false")
	}
	if svc.Hostname() != "" {
		t.Errorf("(*NetworkService)(nil).Hostname() = %q, want empty", svc.Hostname())
	}
	if svc.IPAddress() != "" {
		t.Errorf("(*NetworkService)(nil).IPAddress() = %q, want empty", svc.IPAddress())
	}
	if svc.Port() != 0 {
		t.Errorf("(*NetworkService)(nil).Port() = %d, want 0", svc.Port())
	}
	if _, err := svc.Host(); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
		t.Errorf("(*NetworkService)(nil).Host() error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
	}
	if _, err := svc.URIAuthority(); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
		t.Errorf("(*NetworkService)(nil).URIAuthority() error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
	}
	if _, err := svc.URIAuthorities(); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
		t.Errorf("(*NetworkService)(nil).URIAuthorities() error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
	}
	if diff := cmp.Diff(&rpb.TargetInfo{}, svc.TargetInfo(), protocmp.Transform()); diff != "" {
		t.Errorf("(*NetworkService)(nil).TargetInfo() mismatch (-want +got):\n%s", diff)
	}
	if svc.ServiceName() != "" {
		t.Errorf("(*NetworkService)(nil).ServiceName() = %q, want empty", svc.ServiceName())
	}
	if svc.TransportProtocol() != npb.TransportProtocol_TRANSPORT_PROTOCOL_UNSPECIFIED {
		t.Errorf("(*NetworkService)(nil).TransportProtocol() = %v, want UNSPECIFIED", svc.TransportProtocol())
	}
	if svc.ApplicationRoot() != "" {
		t.Errorf("(*NetworkService)(nil).ApplicationRoot() = %q, want empty", svc.ApplicationRoot())
	}
	if svc.SoftwareName() != "" {
		t.Errorf("(*NetworkService)(nil).SoftwareName() = %q, want empty", svc.SoftwareName())
	}
	if svc.WebSoftwareName() != "" {
		t.Errorf("(*NetworkService)(nil).WebSoftwareName() = %q, want empty", svc.WebSoftwareName())
	}
	if svc.CrawlResults() != nil {
		t.Errorf("(*NetworkService)(nil).CrawlResults() = %v, want nil", svc.CrawlResults())
	}
	if svc.Clone() != nil {
		t.Errorf("(*NetworkService)(nil).Clone() = %v, want nil", svc.Clone())
	}
	if _, err := svc.BuildWebRoot(); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
		t.Errorf("(*NetworkService)(nil).BuildWebRoot() error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
	}
	if _, err := svc.BuildAllWebRoots(); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
		t.Errorf("(*NetworkService)(nil).BuildAllWebRoots() error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
	}
	svc.AddCrawlResults([]*wcpb.CrawlResult{wcpb.CrawlResult_builder{}.Build()})
	svc.AddSupportedSSLVersion("TLSv1.3")
	svc.AddSupportedHTTPMethod("GET")
	svc.SetEndpoint(npb.NetworkEndpoint_builder{}.Build())
	svc.SetWebIdentity("app", []string{"1.0"}, "/app")
	if svc.WasCrawled("/index.html") {
		t.Errorf("(*NetworkService)(nil).WasCrawled(...) = true, want false")
	}
	svc.AddVulnerability(vulnpb.Vulnerability_builder{Title: "vuln"}.Build(), finding.VulnTypeVerified)
	if svc.Vulnerabilities() != nil {
		t.Errorf("(*NetworkService)(nil).Vulnerabilities() = %v, want nil", svc.Vulnerabilities())
	}
}

func TestCloneAndSetEndpoint(t *testing.T) {
	origEp := npb.NetworkEndpoint_builder{
		Type:      npb.NetworkEndpoint_IP_PORT,
		IpAddress: npb.IpAddress_builder{Address: "127.0.0.1", AddressFamily: npb.AddressFamily_IPV4}.Build(),
		Port:      npb.Port_builder{PortNumber: 8080}.Build(),
	}.Build()
	orig := FromProto(nspb.NetworkService_builder{
		ServiceName:     "http",
		NetworkEndpoint: origEp,
	}.Build())

	cloned := orig.Clone()
	newEp := npb.NetworkEndpoint_builder{
		Type:     npb.NetworkEndpoint_HOSTNAME_PORT,
		Hostname: npb.Hostname_builder{Name: "example.com"}.Build(),
		Port:     npb.Port_builder{PortNumber: 8443}.Build(),
	}.Build()
	cloned.SetEndpoint(newEp)
	newEp.GetPort().SetPortNumber(9999)

	if got := orig.Endpoint().GetPort().GetPortNumber(); got != 8080 {
		t.Errorf("orig port = %d, want 8080 (Clone must deep-copy)", got)
	}
	if got := cloned.Endpoint().GetPort().GetPortNumber(); got != 8443 {
		t.Errorf("cloned port = %d, want 8443 (SetEndpoint must clone argument)", got)
	}

	// Mutating the returned Endpoint copy must not mutate internal proto storage.
	epCopy := orig.Endpoint()
	epCopy.GetPort().SetPortNumber(7777)
	if got := orig.Endpoint().GetPort().GetPortNumber(); got != 8080 {
		t.Errorf("mutating Endpoint() copy modified internal service endpoint: got port %d, want 8080", got)
	}
}

func TestAccessorsAndMutators(t *testing.T) {
	tests := []struct {
		name     string
		proto    *nspb.NetworkService
		wantTCP  bool
		wantName string
		wantRoot string
	}{
		{
			name: "when_tcp_service_with_app_root",
			proto: nspb.NetworkService_builder{
				ServiceName:       "http",
				TransportProtocol: npb.TransportProtocol_TCP,
				ServiceContext: nspb.ServiceContext_builder{
					WebServiceContext: nspb.WebServiceContext_builder{
						ApplicationRoot: "/grafana",
					}.Build(),
				}.Build(),
			}.Build(),
			wantTCP:  true,
			wantName: "http",
			wantRoot: "/grafana",
		},
		{
			name: "when_unspecified_transport_is_treated_as_tcp",
			proto: nspb.NetworkService_builder{
				ServiceName: "unknown",
			}.Build(),
			wantTCP:  true,
			wantName: "unknown",
		},
		{
			name: "when_udp_service_is_not_tcp",
			proto: nspb.NetworkService_builder{
				ServiceName:       "dns",
				TransportProtocol: npb.TransportProtocol_UDP,
			}.Build(),
			wantTCP:  false,
			wantName: "dns",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := FromProto(tc.proto)
			if got := svc.IsTCP(); got != tc.wantTCP {
				t.Errorf("IsTCP() = %v, want %v", got, tc.wantTCP)
			}
			if got := svc.ServiceName(); got != tc.wantName {
				t.Errorf("ServiceName() = %q, want %q", got, tc.wantName)
			}
			if got := svc.ApplicationRoot(); got != tc.wantRoot {
				t.Errorf("ApplicationRoot() = %q, want %q", got, tc.wantRoot)
			}
			if got := svc.TransportProtocol(); got != tc.proto.GetTransportProtocol() {
				t.Errorf("TransportProtocol() = %v, want %v", got, tc.proto.GetTransportProtocol())
			}
			if got := svc.Endpoint(); got != nil {
				t.Errorf("Endpoint() = %v, want nil when unset", got)
			}
		})
	}

	svc := FromProto(nspb.NetworkService_builder{}.Build())
	svc.AddSupportedSSLVersion("")
	svc.AddSupportedSSLVersion("TLSv1.3")
	svc.AddSupportedSSLVersion("TLSv1.3")
	svc.AddSupportedHTTPMethod("")
	svc.AddSupportedHTTPMethod("GET")
	svc.AddSupportedHTTPMethod("GET")
	svc.AddCrawlResults([]*wcpb.CrawlResult{
		wcpb.CrawlResult_builder{CrawlTarget: wcpb.CrawlTarget_builder{Url: "http://example.com/a"}.Build()}.Build(),
	})
	svc.SetWebIdentity("Grafana", []string{"10.0.0"}, "/grafana")

	if diff := cmp.Diff([]string{"TLSv1.3"}, svc.Proto().GetSupportedSslVersions()); diff != "" {
		t.Errorf("SupportedSslVersions diff (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff([]string{"GET"}, svc.Proto().GetSupportedHttpMethods()); diff != "" {
		t.Errorf("SupportedHttpMethods diff (-want +got):\n%s", diff)
	}
	wsc := svc.Proto().GetServiceContext().GetWebServiceContext()
	if got := len(wsc.GetCrawlResults()); got != 1 {
		t.Errorf("len(CrawlResults) after SetWebIdentity = %d, want 1 preserved", got)
	}
	wantVS := spb.VersionSet_builder{
		Versions: []*spb.Version{
			spb.Version_builder{Type: spb.Version_NORMAL, FullVersionString: "10.0.0"}.Build(),
		},
	}.Build()
	if diff := cmp.Diff(wantVS, wsc.GetVersionSet(), protocmp.Transform()); diff != "" {
		t.Errorf("VersionSet diff (-want +got):\n%s", diff)
	}
	if svc.ApplicationRoot() != "/grafana" || wsc.GetSoftware().GetName() != "Grafana" || svc.WebSoftwareName() != "Grafana" {
		t.Errorf("SetWebIdentity() software=%q webSoftware=%q root=%q, want Grafana /grafana", wsc.GetSoftware().GetName(), svc.WebSoftwareName(), svc.ApplicationRoot())
	}

	swSvc := FromProto(nspb.NetworkService_builder{
		Software: spb.Software_builder{Name: "Redis"}.Build(),
	}.Build())
	if got := swSvc.SoftwareName(); got != "Redis" {
		t.Errorf("SoftwareName() = %q, want Redis", got)
	}
	if swSvc.HasEndpoint() {
		t.Errorf("HasEndpoint() = true on unset endpoint, want false")
	}
	if _, err := swSvc.Host(); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
		t.Errorf("Host() on unset endpoint error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
	}

	epSvc := FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type:      npb.NetworkEndpoint_IP_HOSTNAME_PORT,
			Hostname:  npb.Hostname_builder{Name: "app.example.com"}.Build(),
			IpAddress: npb.IpAddress_builder{Address: "10.0.0.2", AddressFamily: npb.AddressFamily_IPV4}.Build(),
			Port:      npb.Port_builder{PortNumber: 8443}.Build(),
		}.Build(),
	}.Build())
	if !epSvc.HasEndpoint() || epSvc.Hostname() != "app.example.com" || epSvc.IPAddress() != "10.0.0.2" || epSvc.Port() != 8443 {
		t.Errorf("endpoint helpers = (has=%t host=%q ip=%q port=%d), want (true app.example.com 10.0.0.2 8443)", epSvc.HasEndpoint(), epSvc.Hostname(), epSvc.IPAddress(), epSvc.Port())
	}
	if got, err := epSvc.Host(); err != nil || got != "10.0.0.2_app.example.com" {
		t.Errorf("Host() = (%q, %v), want (10.0.0.2_app.example.com, nil)", got, err)
	}
	if got, err := epSvc.URIAuthority(); err != nil || got != "app.example.com:8443" {
		t.Errorf("URIAuthority() = (%q, %v), want (app.example.com:8443, nil)", got, err)
	}
	if got, err := epSvc.URIAuthorities(); err != nil || cmp.Diff([]string{"app.example.com:8443", "10.0.0.2:8443"}, got) != "" {
		t.Errorf("URIAuthorities() = (%v, %v), want [app.example.com:8443 10.0.0.2:8443]", got, err)
	}
	wantTI := rpb.TargetInfo_builder{
		NetworkEndpoints: []*npb.NetworkEndpoint{epSvc.Endpoint()},
	}.Build()
	if diff := cmp.Diff(wantTI, epSvc.TargetInfo(), protocmp.Transform()); diff != "" {
		t.Errorf("TargetInfo() mismatch (-want +got):\n%s", diff)
	}
	ti := epSvc.TargetInfo()
	ti.GetNetworkEndpoints()[0].GetPort().SetPortNumber(1111)
	if got := epSvc.Port(); got != 8443 {
		t.Errorf("mutating TargetInfo() endpoint modified internal port: got %d, want 8443", got)
	}
	if diff := cmp.Diff(&rpb.TargetInfo{}, swSvc.TargetInfo(), protocmp.Transform()); diff != "" {
		t.Errorf("TargetInfo() on unset endpoint mismatch (-want +got):\n%s", diff)
	}

	svc.SetWebIdentity("Nginx", nil, "/")
	if len(svc.Proto().GetServiceContext().GetWebServiceContext().GetVersionSet().GetVersions()) != 0 {
		t.Errorf("SetWebIdentity(nil versions) left non-empty versions")
	}

	// Mutating the returned CrawlResults copy must not mutate internal proto storage.
	crawlsCopy := svc.CrawlResults()
	crawlsCopy[0] = nil
	if svc.CrawlResults()[0] == nil {
		t.Errorf("mutating CrawlResults() copy modified internal service crawl results")
	}

	// Mutating the returned Proto copy must not mutate internal proto storage.
	pbCopy := svc.Proto()
	pbCopy.SetServiceName("mutated")
	if svc.ServiceName() == "mutated" {
		t.Errorf("mutating Proto() copy modified internal service proto")
	}
}

func TestConcurrentAccess(t *testing.T) {
	svc := FromProto(nspb.NetworkService_builder{
		ServiceName: "http",
		NetworkEndpoint: npb.NetworkEndpoint_builder{
			Type:     npb.NetworkEndpoint_HOSTNAME_PORT,
			Hostname: npb.Hostname_builder{Name: "example.com"}.Build(),
			Port:     npb.Port_builder{PortNumber: 8080}.Build(),
		}.Build(),
	}.Build())

	const workers = 16
	const iters = 25
	var wg sync.WaitGroup
	for g := range workers {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range iters {
				if id%2 == 0 {
					svc.AddSupportedHTTPMethod("GET")
					svc.AddSupportedSSLVersion("TLSv1.3")
					svc.AddCrawlResults([]*wcpb.CrawlResult{
						wcpb.CrawlResult_builder{
							CrawlTarget:      wcpb.CrawlTarget_builder{Url: fmt.Sprintf("https://example.com:8080/%d/%d", id, i)}.Build(),
							Content:          []byte("ok"),
							CrawlContentType: wcpb.CrawlContentType_CONTENT_TYPE_RAW,
						}.Build(),
					})
					svc.SetEndpoint(npb.NetworkEndpoint_builder{
						Type:     npb.NetworkEndpoint_HOSTNAME_PORT,
						Hostname: npb.Hostname_builder{Name: "example.com"}.Build(),
						Port:     npb.Port_builder{PortNumber: 8080}.Build(),
					}.Build())
					svc.SetWebIdentity("app", []string{"1.0"}, "/app")
					svc.AddVulnerability(vulnpb.Vulnerability_builder{Title: fmt.Sprintf("v-%d-%d", id, i)}.Build(), finding.VulnTypeVerified)
					continue
				}
				_ = svc.Proto()
				_ = ToProtos([]*NetworkService{svc})
				_ = svc.HasTLS()
				_ = svc.IsWebService()
				_ = svc.IsTCP()
				_ = svc.ServiceName()
				_ = svc.SoftwareName()
				_ = svc.WebSoftwareName()
				_ = svc.ApplicationRoot()
				_ = svc.Endpoint()
				_ = svc.HasEndpoint()
				_ = svc.Hostname()
				_ = svc.IPAddress()
				_ = svc.Port()
				_, _ = svc.Host()
				_, _ = svc.URIAuthority()
				_, _ = svc.URIAuthorities()
				_ = svc.TargetInfo()
				_, _ = svc.BuildWebRoot()
				_, _ = svc.BuildAllWebRoots()
				_ = svc.CrawlResults()
				_ = svc.WasCrawled("/nonexistent")
				_ = svc.Vulnerabilities()
				_ = svc.Clone()
			}
		}(g)
	}
	wg.Wait()
}

func TestAddAndGetVulnerabilities(t *testing.T) {
	tests := []struct {
		name     string
		vuln     *vulnpb.Vulnerability
		vulnType finding.VulnType
		wantLen  int
	}{
		{
			name:     "when_nil_vulnerability_is_ignored",
			vuln:     nil,
			vulnType: finding.VulnTypeVerified,
			wantLen:  0,
		},
		{
			name:     "when_verified_vulnerability_added_records_finding",
			vuln:     vulnpb.Vulnerability_builder{Title: "RCE"}.Build(),
			vulnType: finding.VulnTypeVerified,
			wantLen:  1,
		},
		{
			name:     "when_present_vulnerability_added_preserves_type",
			vuln:     vulnpb.Vulnerability_builder{Title: "Outdated"}.Build(),
			vulnType: finding.VulnTypePresent,
			wantLen:  1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := FromProto(nspb.NetworkService_builder{ServiceName: "http"}.Build())
			svc.AddVulnerability(tc.vuln, tc.vulnType)

			got := svc.Vulnerabilities()
			if len(got) != tc.wantLen {
				t.Fatalf("len(Vulnerabilities()) = %d, want %d", len(got), tc.wantLen)
			}
			if tc.wantLen == 0 {
				return
			}

			if got[0].Type != tc.vulnType {
				t.Errorf("got[0].Type = %v, want %v", got[0].Type, tc.vulnType)
			}
			if diff := cmp.Diff(tc.vuln, got[0].Vulnerability, protocmp.Transform()); diff != "" {
				t.Errorf("got[0].Vulnerability mismatch (-want +got):\n%s", diff)
			}
			if got[0].Timestamp.IsZero() {
				t.Errorf("got[0].Timestamp is zero, want non-zero timestamp")
			}

			// Mutating caller input or returned copy must not alter stored findings.
			tc.vuln.SetTitle("mutated-caller")
			got[0].Vulnerability.SetTitle("mutated-returned")
			after := svc.Vulnerabilities()
			if after[0].Vulnerability.GetTitle() == "mutated-caller" || after[0].Vulnerability.GetTitle() == "mutated-returned" {
				t.Errorf("stored finding was mutated via external reference: %q", after[0].Vulnerability.GetTitle())
			}

			// Clone must deep-copy findings independently.
			cloned := svc.Clone()
			cloned.AddVulnerability(vulnpb.Vulnerability_builder{Title: "extra"}.Build(), finding.VulnTypeSafe)
			if len(svc.Vulnerabilities()) != 1 {
				t.Errorf("mutating clone findings altered original: got %d, want 1", len(svc.Vulnerabilities()))
			}
			if len(cloned.Vulnerabilities()) != 2 {
				t.Errorf("len(cloned.Vulnerabilities()) = %d, want 2", len(cloned.Vulnerabilities()))
			}
		})
	}
}
