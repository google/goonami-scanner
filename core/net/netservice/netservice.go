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
	"bytes"
	"context"
	"fmt"
	"net/url"
	"slices"
	"sync"

	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/net/crawl"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/report/finding"
	"google.golang.org/protobuf/proto"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	rpb "github.com/google/tsunami-security-scanner/proto/go/reconnaissance_go_proto"
	spb "github.com/google/tsunami-security-scanner/proto/go/software_go_proto"
	wcpb "github.com/google/tsunami-security-scanner/proto/go/web_crawl_go_proto"
)

// NetworkService wraps a Tsunami NetworkService proto for safe use across Goonami's pipeline.
type NetworkService struct {
	mu       sync.RWMutex
	proto    *nspb.NetworkService
	findings []finding.Finding
}

// Options configures a newly constructed NetworkService.
type Options struct {
	Endpoint             *netendpoint.Endpoint
	TransportProtocol    netendpoint.TransportProtocol
	ServiceName          string
	SoftwareName         string
	Versions             []string
	WebSoftwareName      string
	WebVersions          []string
	ApplicationRoot      string
	CPEs                 []string
	SupportedHTTPMethods []string
	SupportedSSLVersions []string
	CrawlResults         []*crawl.Result
}

// New constructs a NetworkService from opts with independent deep-copied state.
func New(opts Options) *NetworkService {
	var software *spb.Software
	if opts.SoftwareName != "" {
		software = spb.Software_builder{Name: opts.SoftwareName}.Build()
	}

	var serviceContext *nspb.ServiceContext
	if opts.WebSoftwareName != "" || len(opts.WebVersions) > 0 || opts.ApplicationRoot != "" {
		var webSoftware *spb.Software
		if opts.WebSoftwareName != "" {
			webSoftware = spb.Software_builder{Name: opts.WebSoftwareName}.Build()
		}
		serviceContext = nspb.ServiceContext_builder{
			WebServiceContext: nspb.WebServiceContext_builder{
				Software:        webSoftware,
				VersionSet:      buildVersionSet(opts.WebVersions),
				ApplicationRoot: opts.ApplicationRoot,
			}.Build(),
		}.Build()
	}

	svc := FromProto(nspb.NetworkService_builder{
		NetworkEndpoint:      opts.Endpoint.Proto(),
		TransportProtocol:    opts.TransportProtocol.ToProto(),
		ServiceName:          opts.ServiceName,
		Software:             software,
		VersionSet:           buildVersionSet(opts.Versions),
		ServiceContext:       serviceContext,
		Cpes:                 slices.Clone(opts.CPEs),
		SupportedHttpMethods: slices.Clone(opts.SupportedHTTPMethods),
		SupportedSslVersions: slices.Clone(opts.SupportedSSLVersions),
	}.Build())
	if len(opts.CrawlResults) > 0 {
		svc.AddCrawlResults(opts.CrawlResults)
	}
	return svc
}

func buildVersionSet(versions []string) *spb.VersionSet {
	if len(versions) == 0 {
		return nil
	}
	versionProtos := make([]*spb.Version, 0, len(versions))
	for _, v := range versions {
		versionProtos = append(versionProtos, spb.Version_builder{
			Type:              spb.Version_NORMAL,
			FullVersionString: v,
		}.Build())
	}
	return spb.VersionSet_builder{Versions: versionProtos}.Build()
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

// ToProtos converts a slice of NetworkService values into cloned Tsunami protos.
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

// Proto returns a deep copy of the underlying Tsunami NetworkService proto, or nil if the receiver is nil.
func (s *NetworkService) Proto() *nspb.NetworkService {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return proto.CloneOf(s.proto)
}

// Clone returns a deep copy of the network service with an independent mutex, or nil if the receiver is nil.
func (s *NetworkService) Clone() *NetworkService {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return &NetworkService{
		proto:    proto.CloneOf(s.proto),
		findings: cloneFindingsLocked(s.findings),
	}
}

// Endpoint returns an immutable Endpoint wrapper for the service's NetworkEndpoint, or nil if unset or if the receiver is nil.
func (s *NetworkService) Endpoint() *netendpoint.Endpoint {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.proto.HasNetworkEndpoint() {
		return nil
	}
	return netendpoint.FromProto(s.proto.GetNetworkEndpoint())
}

// TargetInfo returns a Tsunami TargetInfo proto populated with a clone of the service's
// endpoint, or an empty TargetInfo if the receiver is nil or has no endpoint.
func (s *NetworkService) TargetInfo() *rpb.TargetInfo {
	ep := s.Endpoint()
	if ep == nil {
		return &rpb.TargetInfo{}
	}
	return rpb.TargetInfo_builder{
		NetworkEndpoints: []*npb.NetworkEndpoint{ep.Proto()},
	}.Build()
}

// SetEndpoint replaces the service's NetworkEndpoint with a clone of endpoint.
func (s *NetworkService) SetEndpoint(endpoint *netendpoint.Endpoint) {
	if s == nil || s.proto == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proto.SetNetworkEndpoint(endpoint.Proto())
}

// HasEndpoint reports whether the service has a NetworkEndpoint set.
func (s *NetworkService) HasEndpoint() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.HasNetworkEndpoint()
}

// Hostname returns the service endpoint's hostname, or "" if unset or nil.
func (s *NetworkService) Hostname() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetNetworkEndpoint().GetHostname().GetName()
}

// IPAddress returns the service endpoint's IP address string, or "" if unset or nil.
func (s *NetworkService) IPAddress() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetNetworkEndpoint().GetIpAddress().GetAddress()
}

// Port returns the service endpoint's port number, or 0 if unset or nil.
func (s *NetworkService) Port() uint32 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetNetworkEndpoint().GetPort().GetPortNumber()
}

// Host returns the canonical host string for the service endpoint.
func (s *NetworkService) Host() (string, error) {
	if s == nil {
		return "", netendpoint.ErrEndpointMissingAddress
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.proto.HasNetworkEndpoint() {
		return "", netendpoint.ErrEndpointMissingAddress
	}
	return netendpoint.FromProto(s.proto.GetNetworkEndpoint()).Host()
}

// URIAuthority returns the primary URI authority for the service endpoint.
func (s *NetworkService) URIAuthority() (string, error) {
	if s == nil {
		return "", netendpoint.ErrEndpointMissingAddress
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return netendpoint.FromProto(s.proto.GetNetworkEndpoint()).URIAuthority()
}

// URIAuthorities returns all URI authorities for the service endpoint.
func (s *NetworkService) URIAuthorities() ([]string, error) {
	if s == nil {
		return nil, netendpoint.ErrEndpointMissingAddress
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return netendpoint.FromProto(s.proto.GetNetworkEndpoint()).URIAuthorities()
}

// ServiceName returns the discovered service name, or "" if the receiver is nil.
func (s *NetworkService) ServiceName() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetServiceName()
}

// TransportProtocol returns the service transport protocol, or TransportProtocolUnspecified if nil.
func (s *NetworkService) TransportProtocol() netendpoint.TransportProtocol {
	if s == nil {
		return netendpoint.TransportProtocolUnspecified
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return netendpoint.TransportProtocolFromProto(s.proto.GetTransportProtocol())
}

// IsTCP reports whether the service uses TCP or has an unspecified transport protocol.
func (s *NetworkService) IsTCP() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	tp := netendpoint.TransportProtocolFromProto(s.proto.GetTransportProtocol())
	return tp == netendpoint.TransportProtocolTCP || tp == netendpoint.TransportProtocolUnspecified
}

// CPEs returns a copy of the service's CPE strings, or nil if unset or nil.
func (s *NetworkService) CPEs() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.proto.GetCpes())
}

// SupportedHTTPMethods returns a copy of the service's supported HTTP methods, or nil if unset or nil.
func (s *NetworkService) SupportedHTTPMethods() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.proto.GetSupportedHttpMethods())
}

// SupportedSSLVersions returns a copy of the service's supported SSL/TLS versions, or nil if unset or nil.
func (s *NetworkService) SupportedSSLVersions() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.proto.GetSupportedSslVersions())
}

// ApplicationRoot returns the web application root path, or "" if unset or nil.
func (s *NetworkService) ApplicationRoot() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetServiceContext().GetWebServiceContext().GetApplicationRoot()
}

// SoftwareName returns the service's top-level software name, or "" if unset or nil.
func (s *NetworkService) SoftwareName() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetSoftware().GetName()
}

// Versions returns the top-level version strings recorded on the service, or nil if unset or nil.
func (s *NetworkService) Versions() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	versions := s.proto.GetVersionSet().GetVersions()
	if len(versions) == 0 {
		return nil
	}
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		out = append(out, v.GetFullVersionString())
	}
	return out
}

// WebSoftwareName returns the web service context's software name, or "" if unset or nil.
func (s *NetworkService) WebSoftwareName() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetServiceContext().GetWebServiceContext().GetSoftware().GetName()
}

// HasWebSoftware reports whether the service's web service context has a Software entry set.
func (s *NetworkService) HasWebSoftware() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.proto.GetServiceContext().GetWebServiceContext().HasSoftware()
}

// WebVersions returns the version strings recorded in the web service context, or nil if unset or nil.
func (s *NetworkService) WebVersions() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	versions := s.proto.GetServiceContext().GetWebServiceContext().GetVersionSet().GetVersions()
	if len(versions) == 0 {
		return nil
	}
	out := make([]string, 0, len(versions))
	for _, v := range versions {
		out = append(out, v.GetFullVersionString())
	}
	return out
}

// CrawlResults returns cloned crawl.Result wrappers for all crawl results recorded on the service.
func (s *NetworkService) CrawlResults() []*crawl.Result {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	protos := s.proto.GetServiceContext().GetWebServiceContext().GetCrawlResults()
	if len(protos) == 0 {
		return nil
	}
	out := make([]*crawl.Result, 0, len(protos))
	for _, cr := range protos {
		if wrapped := crawl.FromProto(cr); wrapped != nil {
			out = append(out, wrapped)
		}
	}
	return out
}

// HasTLS returns whether the network service supports SSL/TLS.
func (s *NetworkService) HasTLS() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.hasTLS()
}

func (s *NetworkService) hasTLS() bool {
	return len(s.proto.GetSupportedSslVersions()) > 0
}

// AddSupportedSSLVersion records an SSL/TLS version on the service if non-empty and not already present.
func (s *NetworkService) AddSupportedSSLVersion(version string) {
	if s == nil || s.proto == nil || version == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	versions := s.proto.GetSupportedSslVersions()
	if slices.Contains(versions, version) {
		return
	}
	s.proto.SetSupportedSslVersions(append(versions, version))
}

// IsWebService returns whether the network service is a web service.
func (s *NetworkService) IsWebService() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.proto.GetSupportedHttpMethods()) > 0
}

// AddSupportedHTTPMethod records an HTTP method on the service if non-empty and not already present.
func (s *NetworkService) AddSupportedHTTPMethod(method string) {
	if s == nil || s.proto == nil || method == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	methods := s.proto.GetSupportedHttpMethods()
	if slices.Contains(methods, method) {
		return
	}
	s.proto.SetSupportedHttpMethods(append(methods, method))
}

// BuildWebRoot returns the HTTP(S) URL used to query the web root of the given endpoint.
// Note that it prioritizes the hostname to allow virtual-host matching of HTTP servers to succeed.
func (s *NetworkService) BuildWebRoot() (string, error) {
	if s == nil {
		return "", netendpoint.ErrEndpointMissingAddress
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.buildWebRoot()
}

func (s *NetworkService) buildWebRoot() (string, error) {
	webRoots, err := s.buildAllWebRoots()
	if err != nil {
		return "", err
	}
	return webRoots[0], nil
}

// BuildAllWebRoots returns all potential HTTP(S) URLs used to query the web roots of the given endpoint.
func (s *NetworkService) BuildAllWebRoots() ([]string, error) {
	if s == nil {
		return nil, netendpoint.ErrEndpointMissingAddress
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.buildAllWebRoots()
}

func (s *NetworkService) buildAllWebRoots() ([]string, error) {
	authorities, err := netendpoint.FromProto(s.proto.GetNetworkEndpoint()).URIAuthorities()
	if err != nil {
		return nil, err
	}

	protocol := "http"
	if s.hasTLS() {
		protocol = "https"
	}

	var webRoots []string
	for _, authority := range authorities {
		webRoots = append(webRoots, fmt.Sprintf("%s://%s", protocol, authority))
	}

	return webRoots, nil
}

// AddCrawlResults clones and appends non-nil crawl results to the service context.
func (s *NetworkService) AddCrawlResults(crawlResults []*crawl.Result) {
	if s == nil || s.proto == nil {
		return
	}
	var protos []*wcpb.CrawlResult
	if len(crawlResults) > 0 {
		protos = make([]*wcpb.CrawlResult, 0, len(crawlResults))
		for _, cr := range crawlResults {
			if cr != nil {
				protos = append(protos, cr.Proto())
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wsc := s.ensureWebServiceContext()
	if len(protos) > 0 {
		results := append(wsc.GetCrawlResults(), protos...)
		wsc.SetCrawlResults(results)
	}
}

// SetWebIdentity sets the identified web software, versions, and application root in WebServiceContext.
func (s *NetworkService) SetWebIdentity(software string, versions []string, appRoot string) {
	if s == nil || s.proto == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	wsc := s.ensureWebServiceContext()
	wsc.SetSoftware(spb.Software_builder{Name: software}.Build())
	if versionSet := buildVersionSet(versions); versionSet != nil {
		wsc.SetVersionSet(versionSet)
	} else {
		wsc.SetVersionSet(&spb.VersionSet{})
	}
	wsc.SetApplicationRoot(appRoot)
}

func (s *NetworkService) ensureWebServiceContext() *nspb.WebServiceContext {
	if !s.proto.HasServiceContext() {
		s.proto.SetServiceContext(&nspb.ServiceContext{})
	}
	if !s.proto.GetServiceContext().HasWebServiceContext() {
		s.proto.SetServiceContext(nspb.ServiceContext_builder{
			WebServiceContext: &nspb.WebServiceContext{},
		}.Build())
	}
	return s.proto.GetServiceContext().GetWebServiceContext()
}

// GetCrawlContent returns a copy of the content bytes and content type of the given URI from the service crawl results.
func (s *NetworkService) GetCrawlContent(uri string) ([]byte, crawl.ContentType, bool) {
	if s == nil {
		return nil, crawl.ContentTypeUnspecified, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	targetURL, err := s.absoluteURI(uri)
	if err != nil {
		return nil, crawl.ContentTypeUnspecified, false
	}

	for _, result := range s.proto.GetServiceContext().GetWebServiceContext().GetCrawlResults() {
		if result.GetCrawlTarget().GetUrl() == targetURL {
			return bytes.Clone(result.GetContent()), crawl.ContentTypeFromProto(result.GetCrawlContentType()), true
		}
	}

	return nil, crawl.ContentTypeUnspecified, false
}

// WasCrawled returns whether the given URI was crawled on the service.
func (s *NetworkService) WasCrawled(uri string) bool {
	_, _, ok := s.GetCrawlContent(uri)
	return ok
}

func (s *NetworkService) absoluteURI(uri string) (string, error) {
	webRoot, err := s.buildWebRoot()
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

// AddVulnerability records a cloned vulnerability finding on the service with its type and
// current timestamp, and logs the report using module metadata from ctx when vulnType.IsFinding().
// Calling on a nil receiver or with a nil vulnerability is a no-op.
func (s *NetworkService) AddVulnerability(ctx context.Context, vuln *finding.Vulnerability, vulnType finding.VulnType) {
	if s == nil || vuln == nil {
		return
	}
	s.mu.Lock()
	s.findings = append(s.findings, finding.New(vuln, vulnType))
	s.mu.Unlock()

	if !vulnType.IsFinding() {
		return
	}
	if module := log.ModuleFromContext(ctx); module != "" {
		log.VulnContextf(ctx, "module %s reported a vulnerability", module)
	} else {
		log.VulnContext(ctx, "a vulnerability was reported")
	}
}

// Vulnerabilities returns deep copies of all vulnerability findings recorded on the service.
func (s *NetworkService) Vulnerabilities() []finding.Finding {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneFindingsLocked(s.findings)
}

func cloneFindingsLocked(findings []finding.Finding) []finding.Finding {
	if len(findings) == 0 {
		return nil
	}
	cloned := make([]finding.Finding, len(findings))
	for i, f := range findings {
		cloned[i] = f.Clone()
	}
	return cloned
}
