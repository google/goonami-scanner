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

package webidentity

import (
	"context"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/plugins/fingerprint/webidentity/engine"
	"google.golang.org/protobuf/proto"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	wcpb "github.com/google/tsunami-security-scanner/proto/go/web_crawl_go_proto"
)

type endpointResult struct {
	services       []*netservice.NetworkService
	apps           []*identifiedApp
	hasAnyResponse bool
}

type rootResult struct {
	fullRoots []string
	result    *engine.IdentificationResult
}

type identifiedApp struct {
	software string
	appRoot  string
	versions []string
	steps    []string
}

func mergeUniqueSorted(a, b []string) []string {
	merged := make([]string, 0, len(a)+len(b))
	merged = append(merged, a...)
	merged = append(merged, b...)
	slices.Sort(merged)
	return slices.Compact(merged)
}

func reconcileIdentifiedApps(apps []*identifiedApp) []*identifiedApp {
	var reconciled []*identifiedApp
	for _, app := range apps {
		idx := slices.IndexFunc(reconciled, func(existing *identifiedApp) bool {
			return existing.software == app.software &&
				existing.appRoot == app.appRoot &&
				slices.Equal(existing.versions, app.versions)
		})
		if idx >= 0 {
			reconciled[idx].steps = mergeUniqueSorted(reconciled[idx].steps, app.steps)
			continue
		}
		reconciled = append(reconciled, &identifiedApp{
			software: app.software,
			appRoot:  app.appRoot,
			versions: slices.Clone(app.versions),
			steps:    mergeUniqueSorted(app.steps, nil),
		})
	}
	return reconciled
}

func sameIdentification(a, b *engine.IdentificationResult) bool {
	return a.Software == b.Software &&
		a.ApplicationRoot == b.ApplicationRoot &&
		slices.Equal(a.Versions, b.Versions)
}

func buildIdentifiedServices(ctx context.Context, service *netservice.NetworkService, identifications []*rootResult, crawlResults []*wcpb.CrawlResult) []*netservice.NetworkService {
	if len(identifications) == 0 {
		log.DebugContextf(ctx, log.DebugLevelService, "no matches found for service")
		service.AddCrawlResults(crawlResults)
		return []*netservice.NetworkService{service}
	}

	var networkServices []*netservice.NetworkService
	var knownRoots []string
	for _, ir := range identifications {
		primaryRoot := ir.fullRoots[0]
		knownRoots = append(knownRoots, ir.fullRoots...)
		log.DebugContextf(ctx, log.DebugLevelService, "identified service: %s at %s (versions: %v)", ir.result.Software, primaryRoot, ir.result.Versions)
		networkServices = append(networkServices, identityToNewService(service, crawlResults, ir.result, ir.fullRoots))
	}

	if svc := serviceFromUnidentifiedCrawls(service, knownRoots, crawlResults); svc != nil {
		networkServices = append(networkServices, svc)
	}

	return networkServices
}

func serviceFromUnidentifiedCrawls(service *netservice.NetworkService, knownRoots []string, crawls []*wcpb.CrawlResult) *netservice.NetworkService {
	var unidentifiedCrawls []*wcpb.CrawlResult
	for _, result := range crawls {
		targetURL := result.GetCrawlTarget().GetUrl()
		if slices.ContainsFunc(knownRoots, func(root string) bool { return strings.HasPrefix(targetURL, root) }) {
			continue
		}
		unidentifiedCrawls = append(unidentifiedCrawls, result)
	}

	if len(unidentifiedCrawls) == 0 {
		return nil
	}

	newService := service.Clone()
	newService.AddCrawlResults(unidentifiedCrawls)
	return newService
}

// identityToNewService returns a copy of service populated with identification and crawl results.
func identityToNewService(service *netservice.NetworkService, crawls []*wcpb.CrawlResult, idResult *engine.IdentificationResult, fullRoots []string) *netservice.NetworkService {
	newService := service.Clone()

	var results []*wcpb.CrawlResult
	for _, r := range crawls {
		targetURL := r.GetCrawlTarget().GetUrl()
		if slices.ContainsFunc(fullRoots, func(root string) bool { return strings.HasPrefix(targetURL, root) }) {
			results = append(results, r)
		}
	}
	newService.AddCrawlResults(results)
	newService.SetWebIdentity(idResult.Software, idResult.Versions, applicationRootPath(fullRoots[0]))

	return newService
}

// If a network service is identified by distinct hostname and IP address, split it into two
// services, one for each endpoint, then reconcile results afterwards.
func splitServiceByEndpoint(service *netservice.NetworkService) []*netservice.NetworkService {
	endpoint := service.Endpoint()
	if !endpoint.HasHostname() || !endpoint.HasIpAddress() {
		return []*netservice.NetworkService{service}
	}

	hostEpType := npb.NetworkEndpoint_HOSTNAME
	ipEpType := npb.NetworkEndpoint_IP
	if endpoint.HasPort() {
		hostEpType = npb.NetworkEndpoint_HOSTNAME_PORT
		ipEpType = npb.NetworkEndpoint_IP_PORT
	}

	hostname := strings.TrimSpace(endpoint.GetHostname().GetName())
	ip := strings.TrimSpace(endpoint.GetIpAddress().GetAddress())
	if hostname == "" && ip == "" {
		return []*netservice.NetworkService{service}
	}

	// Narrow to the IP-only endpoint when Hostname is blank or repeats the IP so
	// URI construction does not pick whitespace or an unbracketed IPv6 literal.
	if ip != "" && (hostname == "" || sameHostAndIP(hostname, ip)) {
		return []*netservice.NetworkService{narrowEndpointService(service, ipEpType, nil, endpoint.GetIpAddress(), endpoint.GetPort())}
	}
	if ip == "" {
		return []*netservice.NetworkService{narrowEndpointService(service, hostEpType, endpoint.GetHostname(), nil, endpoint.GetPort())}
	}

	return []*netservice.NetworkService{
		narrowEndpointService(service, hostEpType, endpoint.GetHostname(), nil, endpoint.GetPort()),
		narrowEndpointService(service, ipEpType, nil, endpoint.GetIpAddress(), endpoint.GetPort()),
	}
}

func narrowEndpointService(service *netservice.NetworkService, epType npb.NetworkEndpoint_Type, hostname *npb.Hostname, ip *npb.IpAddress, port *npb.Port) *netservice.NetworkService {
	narrowed := service.Clone()
	narrowed.SetEndpoint(npb.NetworkEndpoint_builder{
		Type:      epType,
		Hostname:  proto.CloneOf(hostname),
		IpAddress: proto.CloneOf(ip),
		Port:      proto.CloneOf(port),
	}.Build())
	return narrowed
}

func sameHostAndIP(hostname, ip string) bool {
	h := strings.TrimSuffix(strings.TrimPrefix(hostname, "["), "]")
	a := strings.TrimSuffix(strings.TrimPrefix(ip, "["), "]")
	if strings.EqualFold(h, a) {
		return true
	}
	hAddr, err1 := netip.ParseAddr(h)
	aAddr, err2 := netip.ParseAddr(a)
	return err1 == nil && err2 == nil && hAddr.Unmap() == aAddr.Unmap()
}

func reconcileEndpointResults(baseService *netservice.NetworkService, results []*endpointResult) ([]*netservice.NetworkService, []*identifiedApp) {
	switch len(results) {
	case 0:
		return nil, nil
	case 1:
		return results[0].services, results[0].apps
	case 2:
		host, ip := results[0], results[1]
		// If only one split endpoint responded (e.g., an SNI-required server closing
		// bare-IP connections with EOF), drop the unresponsive sibling. Restore the base
		// endpoint on surviving hostname services so the resolved IP is preserved while
		// hostname remains prioritized for URI construction; do not restore the hostname
		// when only the bare IP responded.
		if host.hasAnyResponse && !ip.hasAnyResponse && len(ip.apps) == 0 {
			for _, svc := range host.services {
				svc.SetEndpoint(baseService.Endpoint())
			}
			return host.services, host.apps
		}
		if ip.hasAnyResponse && !host.hasAnyResponse && len(host.apps) == 0 {
			return ip.services, ip.apps
		}
	}

	var allServices []*netservice.NetworkService
	var allApps []*identifiedApp
	for _, res := range results {
		allServices = append(allServices, res.services...)
		allApps = append(allApps, res.apps...)
	}
	return reconcileServices(baseService, allServices), allApps
}

func reconcileServices(baseService *netservice.NetworkService, services []*netservice.NetworkService) []*netservice.NetworkService {
	var reconciled []*netservice.NetworkService
	for _, s := range services {
		i := slices.IndexFunc(reconciled, func(r *netservice.NetworkService) bool {
			return areServicesIdentical(r, s)
		})
		if i == -1 {
			reconciled = append(reconciled, s)
			continue
		}
		reconciled[i].SetEndpoint(baseService.Endpoint())
		reconciled[i].AddCrawlResults(s.CrawlResults())
	}
	return reconciled
}

func areServicesIdentical(s1, s2 *netservice.NetworkService) bool {
	wsc1 := s1.Proto().GetServiceContext().GetWebServiceContext()
	wsc2 := s2.Proto().GetServiceContext().GetWebServiceContext()

	if wsc1.HasSoftware() && wsc2.HasSoftware() {
		return wsc1.GetSoftware().GetName() == wsc2.GetSoftware().GetName() &&
			extractPath(wsc1.GetApplicationRoot()) == extractPath(wsc2.GetApplicationRoot()) &&
			proto.Equal(wsc1.GetVersionSet(), wsc2.GetVersionSet())
	}

	if wsc1.HasSoftware() != wsc2.HasSoftware() {
		return false
	}

	statuses1 := crawlStatuses(wsc1)
	statuses2 := crawlStatuses(wsc2)
	if len(statuses1) != len(statuses2) {
		return false
	}
	// Fall back to response hashes when at most one distinct path was observed,
	// since root query-string probes can add multiple entries for one path.
	paths := make(map[string]struct{}, len(statuses1))
	for target := range statuses1 {
		path, _, _ := strings.Cut(target, "?")
		paths[path] = struct{}{}
	}
	if len(paths) <= 1 {
		return maps.Equal(crawlHashes(wsc1), crawlHashes(wsc2))
	}
	return maps.Equal(statuses1, statuses2)
}

func crawlStatuses(wsc *nspb.WebServiceContext) map[string]int32 {
	statuses := make(map[string]int32, len(wsc.GetCrawlResults()))
	for _, r := range wsc.GetCrawlResults() {
		statuses[extractRequestTarget(r.GetCrawlTarget().GetUrl())] = r.GetResponseCode()
	}
	return statuses
}

func crawlHashes(wsc *nspb.WebServiceContext) map[string]string {
	hashes := make(map[string]string, len(wsc.GetCrawlResults()))
	for _, r := range wsc.GetCrawlResults() {
		hashes[extractRequestTarget(r.GetCrawlTarget().GetUrl())] = string(r.GetContent())
	}
	return hashes
}

func extractRequestTarget(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.RequestURI()
}

func extractPath(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	return u.Path
}

func applicationRootPath(rawURL string) string {
	path := strings.TrimRight(extractPath(rawURL), "/")
	if path == "" {
		return "/"
	}
	if !strings.HasPrefix(path, "/") {
		return "/" + path
	}
	return path
}
