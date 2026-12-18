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

// Package netservice provides the NetworkService wrapper and utilities for working with target services.
package netservice

import (
	"fmt"
	"net/url"

	"github.com/google/goonami-scanner/core/net/netendpoint"

	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	wcpb "github.com/google/tsunami-security-scanner/proto/go/web_crawl_go_proto"
)

// NetworkService wraps a Tsunami NetworkService proto for use across Goonami's pipeline.
type NetworkService struct {
	proto *nspb.NetworkService
}

// FromProto wraps a Tsunami NetworkService proto. It returns nil if service is nil.
func FromProto(service *nspb.NetworkService) *NetworkService {
	if service == nil {
		return nil
	}
	return &NetworkService{proto: service}
}

// FromProtos wraps a slice of Tsunami NetworkService protos.
func FromProtos(services []*nspb.NetworkService) []*NetworkService {
	if services == nil {
		return nil
	}
	wrapped := make([]*NetworkService, 0, len(services))
	for _, svc := range services {
		wrapped = append(wrapped, FromProto(svc))
	}
	return wrapped
}

// ToProtos unwraps a slice of NetworkService values into their underlying Tsunami protos.
func ToProtos(services []*NetworkService) []*nspb.NetworkService {
	if services == nil {
		return nil
	}
	protos := make([]*nspb.NetworkService, 0, len(services))
	for _, svc := range services {
		protos = append(protos, svc.Proto())
	}
	return protos
}

// Proto returns the underlying Tsunami NetworkService proto, or nil if the receiver is nil.
func (s *NetworkService) Proto() *nspb.NetworkService {
	if s == nil {
		return nil
	}
	return s.proto
}

// HasTLS returns whether the network service supports SSL/TLS.
func HasTLS(service *NetworkService) bool {
	return len(service.Proto().GetSupportedSslVersions()) > 0
}

// IsWebService returns whether the network service is a web service.
func IsWebService(service *NetworkService) bool {
	return len(service.Proto().GetSupportedHttpMethods()) > 0
}

// BuildWebRoot returns the HTTP(S) URL used to query the web root of the given endpoint.
// Note that it prioritizes the hostname to allow virtual-host matching of HTTP servers to succeed.
func BuildWebRoot(service *NetworkService) (string, error) {
	webRoots, err := BuildAllWebRoots(service)
	if err != nil {
		return "", err
	}

	return webRoots[0], nil
}

// BuildAllWebRoots returns all potential HTTP(S) URLs used to query the web roots of the given endpoint.
func BuildAllWebRoots(service *NetworkService) ([]string, error) {
	authorities, err := netendpoint.ToURIAuthorities(service.Proto().GetNetworkEndpoint())
	if err != nil {
		return nil, err
	}

	protocol := "http"
	if HasTLS(service) {
		protocol = "https"
	}

	var webRoots []string
	for _, authority := range authorities {
		webRoots = append(webRoots, fmt.Sprintf("%s://%s", protocol, authority))
	}

	return webRoots, nil
}

// AddCrawlResults adds the given set of crawl results to the service context.
func AddCrawlResults(service *NetworkService, crawlResults []*wcpb.CrawlResult) {
	pb := service.Proto()
	if pb == nil {
		return
	}

	if !pb.HasServiceContext() {
		pb.SetServiceContext(&nspb.ServiceContext{})
	}

	if !pb.GetServiceContext().HasWebServiceContext() {
		pb.SetServiceContext(nspb.ServiceContext_builder{
			WebServiceContext: &nspb.WebServiceContext{},
		}.Build())
	}

	results := pb.GetServiceContext().GetWebServiceContext().GetCrawlResults()
	results = append(results, crawlResults...)
	pb.GetServiceContext().GetWebServiceContext().SetCrawlResults(results)
}

// GetCrawlContent returns the content of the given URI from the service crawl results.
func GetCrawlContent(service *NetworkService, uri string) ([]byte, wcpb.CrawlContentType, bool) {
	targetURL, err := absoluteURI(service, uri)
	if err != nil {
		return nil, wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED, false
	}

	for _, result := range service.Proto().GetServiceContext().GetWebServiceContext().GetCrawlResults() {
		if result.GetCrawlTarget().GetUrl() == targetURL {
			return result.GetContent(), result.GetCrawlContentType(), true
		}
	}

	return nil, wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED, false
}

// WasCrawled returns whether the given URI was crawled on the given service.
func WasCrawled(service *NetworkService, uri string) bool {
	_, _, ok := GetCrawlContent(service, uri)
	return ok
}

func absoluteURI(service *NetworkService, uri string) (string, error) {
	webRoot, err := BuildWebRoot(service)
	if err != nil {
		return "", err
	}

	base, err := url.Parse(webRoot)
	if err != nil {
		return "", err
	}

	ref, err := url.Parse(uri)
	if err != nil {
		return "", err
	}

	return base.ResolveReference(ref).String(), nil
}
