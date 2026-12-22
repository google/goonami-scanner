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
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/crawl"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/plugins/fingerprint/webidentity/engine"
	"github.com/google/goonami-scanner/plugins/fingerprint/webidentity/hash"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	fpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/fingerprint_go_proto"
	wfpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
)

func newHostAwareTestServer(hostPages, ipPages map[string]string) *httptest.Server {
	handler := func(w http.ResponseWriter, r *http.Request) {
		pages := ipPages
		if strings.HasPrefix(r.Host, "localhost") {
			pages = hostPages
		}

		p, ok := pages[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}

		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintln(w, p)
	}

	return httptest.NewServer(http.HandlerFunc(handler))
}

func newTestServer(pages map[string]string) *httptest.Server {
	return newHostAwareTestServer(pages, pages)
}

func serverInfo(t *testing.T, server *httptest.Server) (string, uint32, *netservice.NetworkService) {
	t.Helper()

	hostname, portStr, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("net.SplitHostPort(%q) failed: %v", server.Listener.Addr().String(), err)
	}

	p, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("strconv.Atoi(%q) failed: %v", portStr, err)
	}

	port := uint32(p)
	service := netservice.New(netservice.Options{
		Endpoint:             buildTestEndpoint(netendpoint.EndpointTypeIPPort, hostname, port),
		SupportedHTTPMethods: []string{"GET"},
	})

	return hostname, port, service
}

func buildTestEndpoint(epType netendpoint.EndpointType, ip string, port uint32) *netendpoint.Endpoint {
	opts := netendpoint.Options{
		Type: epType,
		Port: port,
	}
	if epType == netendpoint.EndpointTypeHostnamePort || epType == netendpoint.EndpointTypeIPHostnamePort {
		opts.Hostname = "localhost"
	}
	if epType == netendpoint.EndpointTypeIPPort || epType == netendpoint.EndpointTypeIPHostnamePort {
		opts.AddressFamily = netendpoint.AddressFamilyIPv4
		opts.IPAddress = ip
	}
	return netendpoint.New(opts)
}

func buildTestService(epType netendpoint.EndpointType, appRoot, software string, crawls ...*crawl.Result) *netservice.NetworkService {
	return netservice.New(netservice.Options{
		Endpoint:             netendpoint.New(netendpoint.Options{Type: epType}),
		SupportedHTTPMethods: []string{"GET"},
		ApplicationRoot:      appRoot,
		WebSoftwareName:      software,
		CrawlResults:         crawls,
	})
}

func buildTestCrawl(rawURL string, depth int32, hexHash string) *crawl.Result {
	return crawl.New(crawl.Options{
		URL:          rawURL,
		Depth:        depth,
		ResponseCode: http.StatusOK,
		Content:      []byte(hexHash),
		ContentType:  crawl.ContentTypeHash,
	})
}

func pageHash(t *testing.T, page string) string {
	t.Helper()
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/html"}},
	}
	h, err := hash.FromResponse(resp, []byte(page+"\n"))
	if err != nil {
		t.Fatalf("hash.FromResponse(%q) failed: %v", page, err)
	}
	return h.Hex()
}

func buildConfig(t *testing.T, modConfig *wfpb.WebIdentityFpConfig, workdir string) *config.Config {
	t.Helper()

	cfg := config.FromProto(cpb.Config_builder{
		Plugins: cpb.PluginsConfig_builder{
			Webidentity: modConfig,
		}.Build(),
	}.Build())

	if workdir != "" {
		cfg.CreateDirectories(workdir)
	}

	return cfg
}

func newTestModuleWithFingerprints(t *testing.T, fps []*fpb.WebFingerprint, modConfig *wfpb.WebIdentityFpConfig, workdir string) module.Fingerprinter {
	t.Helper()

	var compiled []*engine.CompiledFingerprint
	for _, fp := range fps {
		c, err := engine.CompileFingerprint(fp)
		if err != nil {
			t.Fatalf("engine.CompileFingerprint() failed: %v", err)
		}
		compiled = append(compiled, c)
	}

	if modConfig == nil {
		modConfig = wfpb.WebIdentityFpConfig_builder{WriteHtmlToFile: proto.Bool(false)}.Build()
	}
	cfg := buildConfig(t, modConfig, workdir)

	mod, err := newWithEngine(t.Context(), modConfig, cfg, engine.New(compiled))
	if err != nil {
		t.Fatalf("newWithEngine() failed: %v", err)
	}
	return mod
}

type crawlSnapshot struct {
	URL             string
	Depth           int32
	ResponseCode    int32
	Content         []byte
	HTTPContentType string
	Headers         []crawl.HTTPHeader
	ContentType     crawl.ContentType
}

type webContextSnapshot struct {
	ApplicationRoot string
	HasWebSoftware  bool
	WebSoftware     string
	WebVersions     []string
	CrawlResults    []crawlSnapshot
}

type serviceSnapshot struct {
	EndpointType         netendpoint.EndpointType
	HasIPAddress         bool
	IPAddress            string
	AddressFamily        netendpoint.AddressFamily
	HasHostname          bool
	Hostname             string
	HasPort              bool
	Port                 uint32
	SupportedHTTPMethods []string
	WebContext           webContextSnapshot
}

func snapshotCrawlResults(results []*crawl.Result, replaceURL func(string) string) []crawlSnapshot {
	if len(results) == 0 {
		return nil
	}
	snaps := make([]crawlSnapshot, 0, len(results))
	for _, r := range results {
		u := r.URL()
		if replaceURL != nil {
			u = replaceURL(u)
		}
		snaps = append(snaps, crawlSnapshot{
			URL:             u,
			Depth:           r.Depth(),
			ResponseCode:    r.ResponseCode(),
			Content:         r.Content(),
			HTTPContentType: r.HTTPContentType(),
			Headers:         r.Headers(),
			ContentType:     r.ContentType(),
		})
	}
	slices.SortFunc(snaps, func(a, b crawlSnapshot) int {
		if a.URL != b.URL {
			return strings.Compare(a.URL, b.URL)
		}
		return int(a.Depth - b.Depth)
	})
	return snaps
}

func snapshotWebContext(svc *netservice.NetworkService, replaceFn func(string) string) webContextSnapshot {
	appRoot := svc.ApplicationRoot()
	if replaceFn != nil && appRoot != "" {
		appRoot = replaceFn(appRoot)
	}
	versions := svc.WebVersions()
	slices.Sort(versions)
	return webContextSnapshot{
		ApplicationRoot: appRoot,
		HasWebSoftware:  svc.HasWebSoftware(),
		WebSoftware:     svc.WebSoftwareName(),
		WebVersions:     versions,
		CrawlResults:    snapshotCrawlResults(svc.CrawlResults(), replaceFn),
	}
}

func snapshotWebContexts(services []*netservice.NetworkService, replaceFn func(string) string) []webContextSnapshot {
	out := make([]webContextSnapshot, 0, len(services))
	for _, svc := range services {
		out = append(out, snapshotWebContext(svc, replaceFn))
	}
	slices.SortFunc(out, func(a, b webContextSnapshot) int {
		return strings.Compare(a.ApplicationRoot, b.ApplicationRoot)
	})
	return out
}

func snapshotServices(services []*netservice.NetworkService, ip string, port uint32, resolveEP bool, replaceFn func(string) string) []serviceSnapshot {
	out := make([]serviceSnapshot, 0, len(services))
	for _, svc := range services {
		ep := svc.Endpoint()
		if resolveEP {
			ep = buildTestEndpoint(ep.Type(), ip, port)
		}
		out = append(out, serviceSnapshot{
			EndpointType:         ep.Type(),
			HasIPAddress:         ep.HasIPAddress(),
			IPAddress:            ep.IPAddress(),
			AddressFamily:        ep.AddressFamily(),
			HasHostname:          ep.HasHostname(),
			Hostname:             ep.Hostname(),
			HasPort:              ep.HasPort(),
			Port:                 ep.Port(),
			SupportedHTTPMethods: svc.SupportedHTTPMethods(),
			WebContext:           snapshotWebContext(svc, replaceFn),
		})
	}
	return out
}

func sortServiceSnapshots(snaps []serviceSnapshot) {
	slices.SortFunc(snaps, func(a, b serviceSnapshot) int {
		if a.WebContext.ApplicationRoot != b.WebContext.ApplicationRoot {
			return strings.Compare(a.WebContext.ApplicationRoot, b.WebContext.ApplicationRoot)
		}
		return int(a.EndpointType - b.EndpointType)
	})
}
