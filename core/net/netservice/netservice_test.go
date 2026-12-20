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
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"google.golang.org/protobuf/testing/protocmp"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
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
			if got := HasTLS(FromProto(tc.service)); got != tc.want {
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
			if got := IsWebService(FromProto(tc.service)); got != tc.want {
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
			got, err := BuildWebRoot(FromProto(tc.service))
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
			got, err := BuildAllWebRoots(FromProto(tc.service))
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
			AddCrawlResults(svc, tc.crawlResults)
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
			if got := WasCrawled(FromProto(tc.service), tc.uri); got != tc.want {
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
			gotContent, gotContentType, gotOk := GetCrawlContent(FromProto(tc.service), tc.uri)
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
	if HasTLS(nil) {
		t.Errorf("HasTLS(nil) = true, want false")
	}
	if IsWebService(nil) {
		t.Errorf("IsWebService(nil) = true, want false")
	}
	if _, err := BuildWebRoot(nil); !errors.Is(err, netendpoint.ErrEndpointMissingAddress) {
		t.Errorf("BuildWebRoot(nil) error = %v, want %v", err, netendpoint.ErrEndpointMissingAddress)
	}
	AddCrawlResults(nil, []*wcpb.CrawlResult{wcpb.CrawlResult_builder{}.Build()})
	if WasCrawled(nil, "/index.html") {
		t.Errorf("WasCrawled(nil, ...) = true, want false")
	}
}
