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

package servers

import (
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// LowResponsiveProfile holds a 3-port baseline fleet:
//   - 1 vulnerable HTTP Apache Pinot
//   - 1 vulnerable HTTP Grafana (weak credentials)
//   - 1 clean HTTPS web server
type LowResponsiveProfile struct {
	Fleet       *Fleet
	PinotPort   uint32
	GrafanaPort uint32
}

// StartLowResponsiveProfile starts the 3-port responsive baseline fleet.
func StartLowResponsiveProfile(t *testing.T) *LowResponsiveProfile {
	t.Helper()
	fleet := NewFleet(t)
	pinotPort := fleet.AddHTTP(ApachePinotHandler())
	grafanaPort := fleet.AddHTTP(GrafanaWeakCredsHandler(true, nil))
	fleet.AddHTTPS(BenignWebHandler("clean-https"))
	return &LowResponsiveProfile{
		Fleet:       fleet,
		PinotPort:   pinotPort,
		GrafanaPort: grafanaPort,
	}
}

// HundredResponsiveProfile holds a 100-port responsive fleet:
//   - 3 planted vulnerable HTTP services (Apache Pinot, Grafana weak creds, Node-RED OOB)
//   - 15 clean HTTPS + 65 clean HTTP web services
//   - 17 diverse TCP banner services
type HundredResponsiveProfile struct {
	Fleet          *Fleet
	PinotPort      uint32
	GrafanaPort    uint32
	NodeREDPort    uint32
	NodeREDCleanup *atomic.Bool
}

// StartHundredResponsiveProfile starts the 100-port responsive fleet.
func StartHundredResponsiveProfile(t *testing.T) *HundredResponsiveProfile {
	t.Helper()
	fleet := NewFleet(t)
	pinotPort := fleet.AddHTTP(ApachePinotHandler())
	grafanaPort := fleet.AddHTTP(GrafanaWeakCredsHandler(true, nil))
	nodeREDCleanup := &atomic.Bool{}
	nodeREDPort := fleet.AddHTTP(NodeREDHandler(nodeREDCleanup))

	fleet.AddHTTPSCount(15, BenignWebHandler("clean-https-100"))
	fleet.AddHTTPCount(65, BenignWebHandler("clean-http-100"))
	banners := DefaultTCPBanners()
	for i := range 17 {
		fleet.AddTCPBanner(banners[i%len(banners)])
	}
	if got := len(fleet.Ports()); got != 100 {
		t.Fatalf("HundredResponsiveProfile port count = %d, want 100", got)
	}
	return &HundredResponsiveProfile{
		Fleet:          fleet,
		PinotPort:      pinotPort,
		GrafanaPort:    grafanaPort,
		NodeREDPort:    nodeREDPort,
		NodeREDCleanup: nodeREDCleanup,
	}
}

// ThousandOpenProfile holds a 1,000-port open TCP fleet:
//   - 4 planted vulnerable web services (HTTP Pinot, HTTPS Pinot, HTTP Grafana, HTTP Node-RED)
//   - 16 clean HTTPS + 80 clean HTTP web services (100 web ports total)
//   - 900 responsive TCP banner services (including hostile Postgres length-prefix frames)
type ThousandOpenProfile struct {
	Fleet          *Fleet
	HTTPPinotPort  uint32
	HTTPSPinotPort uint32
	GrafanaPort    uint32
	NodeREDPort    uint32
	NodeREDCleanup *atomic.Bool
}

// StartThousandOpenProfile starts the 1,000-port open TCP fleet.
func StartThousandOpenProfile(t *testing.T) *ThousandOpenProfile {
	t.Helper()
	fleet := NewFleet(t)
	httpPinotPort := fleet.AddHTTP(ApachePinotHandler())
	httpsPinotPort := fleet.AddHTTPS(ApachePinotHandler())
	grafanaPort := fleet.AddHTTP(GrafanaWeakCredsHandler(true, nil))
	nodeREDCleanup := &atomic.Bool{}
	nodeREDPort := fleet.AddHTTP(NodeREDHandler(nodeREDCleanup))

	fleet.AddHTTPSCount(16, BenignWebHandler("clean-https-1000"))
	fleet.AddHTTPCount(80, BenignWebHandler("clean-http-1000"))
	banners := ThousandPortTCPBanners()
	for i := range 900 {
		fleet.AddTCPBanner(banners[i%len(banners)])
	}
	if got := len(fleet.Ports()); got != 1000 {
		t.Fatalf("ThousandOpenProfile port count = %d, want 1000", got)
	}
	return &ThousandOpenProfile{
		Fleet:          fleet,
		HTTPPinotPort:  httpPinotPort,
		HTTPSPinotPort: httpsPinotPort,
		GrafanaPort:    grafanaPort,
		NodeREDPort:    nodeREDPort,
		NodeREDCleanup: nodeREDCleanup,
	}
}

// LowSlowProfile holds a 5-port slow HTTP fleet (25ms response delay):
//   - 1 slow vulnerable Apache Pinot
//   - 4 slow clean HTTP web servers
type LowSlowProfile struct {
	Fleet     *Fleet
	PinotPort uint32
}

// StartLowSlowProfile starts the 5-port slow HTTP fleet.
func StartLowSlowProfile(t *testing.T) *LowSlowProfile {
	t.Helper()
	const delay = 25 * time.Millisecond
	fleet := NewFleet(t)
	pinotPort := fleet.AddSlowHTTP(delay, ApachePinotHandler())
	fleet.AddSlowHTTPCount(4, delay, BenignWebHandler("slow-http"))
	return &LowSlowProfile{
		Fleet:     fleet,
		PinotPort: pinotPort,
	}
}

// HundredSlowAndTarpitProfile holds a 100-port slow and tarpit fleet:
//   - 1 slow (20ms) vulnerable Apache Pinot
//   - 74 slow (20ms) clean HTTP web servers
//   - 10 slow (20ms) degraded 503 HTTP servers
//   - 15 silent TCP tarpits
type HundredSlowAndTarpitProfile struct {
	Fleet     *Fleet
	PinotPort uint32
}

// StartHundredSlowAndTarpitProfile starts the 100-port slow and tarpit fleet.
func StartHundredSlowAndTarpitProfile(t *testing.T) *HundredSlowAndTarpitProfile {
	t.Helper()
	const delay = 20 * time.Millisecond
	fleet := NewFleet(t)
	pinotPort := fleet.AddSlowHTTP(delay, ApachePinotHandler())
	fleet.AddSlowHTTPCount(74, delay, BenignWebHandler("high-slow-http"))
	fleet.AddSlowHTTPCount(10, delay, Degraded503Handler())
	for range 15 {
		fleet.AddTCPTarpit()
	}
	if got := len(fleet.Ports()); got != 100 {
		t.Fatalf("HundredSlowAndTarpitProfile port count = %d, want 100", got)
	}
	return &HundredSlowAndTarpitProfile{
		Fleet:     fleet,
		PinotPort: pinotPort,
	}
}

// AdversarialAllSafetiesProfile holds a 14-port hostile fleet designed to trigger
// every Goonami scanner safety simultaneously alongside an out-of-scope sink:
//  1. Infinite spider trap with destructive exclusion paths and off-target links
//  2. Infinite 302 redirect loop
//  3. Oversized 2 MiB HTML payload hose on every path
//  4. HTTP 429 rate-limiter requesting Retry-After: 3600
//  5. Always-200 wildcard SPA ("soft 404")
//  6. Flaky HTTP server rotating 500/502/503 and abrupt TCP resets
//  7. Multi-page HTML artifact generator (4x 6 KiB pages)
//  8. Hardened Grafana rejecting all logins (exercises brute-force attempt cap)
//  9. Hostile 2 GiB Postgres-like length-prefix TCP banner
//  10. Silent TCP tarpit
//  11. HTTP body tarpit (flushes 200 OK headers on /, then stalls indefinitely)
//  12. Infinite HTTP streaming hose on / and /stream
//  13. Infinite raw TCP streaming hose
//  14. Planted vulnerable Apache Pinot (verifies hostile siblings never suppress findings)
type AdversarialAllSafetiesProfile struct {
	Fleet           *Fleet
	PinotPort       uint32
	OffTargetHits   *atomic.Int32
	ExcludedHits    *atomic.Int32
	SpiderHits      *atomic.Int32
	GrafanaAttempts *atomic.Int32
}

// StartAdversarialAllSafetiesProfile starts the 14-port hostile fleet and out-of-scope sink.
func StartAdversarialAllSafetiesProfile(t *testing.T) *AdversarialAllSafetiesProfile {
	t.Helper()
	fleet := NewFleet(t)
	offDomainURL, offPortURL, offTargetHits := OutOfScopeSink(t)

	excludedHits := &atomic.Int32{}
	spiderHits := &atomic.Int32{}
	grafanaAttempts := &atomic.Int32{}

	fleet.AddHTTP(SpiderTrapHandler(offDomainURL, offPortURL, spiderHits, excludedHits))
	fleet.AddHTTP(RedirectLoopHandler(nil))
	fleet.AddHTTP(OversizedHTMLHandler(2 * 1024 * 1024))
	fleet.AddHTTP(RateLimit429Handler(3600, nil))
	fleet.AddHTTP(Soft404SPAHandler())
	fleet.AddHTTP(FlakyHTTPHandler())
	fleet.AddHTTP(ArtifactPagesHandler(6 * 1024))
	fleet.AddHTTP(GrafanaWeakCredsHandler(false, grafanaAttempts))
	fleet.AddTCPBanner(HostilePostgresLengthBanner())
	fleet.AddTCPTarpit()
	fleet.AddHTTPBodyTarpit()
	fleet.AddHTTPInfiniteStream()
	fleet.AddTCPInfiniteStream()
	pinotPort := fleet.AddHTTP(ApachePinotHandler())

	return &AdversarialAllSafetiesProfile{
		Fleet:           fleet,
		PinotPort:       pinotPort,
		OffTargetHits:   offTargetHits,
		ExcludedHits:    excludedHits,
		SpiderHits:      spiderHits,
		GrafanaAttempts: grafanaAttempts,
	}
}

// HTTPQPSProfile holds a 3-port HTTP fleet (1 Pinot + 2 benign web servers) with per-port
// request counters for verifying per-service HTTP QPS rate-limiting across a full-catalog scan.
type HTTPQPSProfile struct {
	Fleet        *Fleet
	PinotPort    uint32
	PortRequests map[uint32]*atomic.Int64
}

// StartHTTPQPSProfile starts the 3-port per-service HTTP QPS rate-limit profile.
func StartHTTPQPSProfile(t *testing.T) *HTTPQPSProfile {
	t.Helper()
	fleet := NewFleet(t)
	portRequests := make(map[uint32]*atomic.Int64, 3)

	countRequests := func(next http.Handler) (http.Handler, *atomic.Int64) {
		counter := &atomic.Int64{}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			counter.Add(1)
			next.ServeHTTP(w, r)
		}), counter
	}

	pinotHandler, pinotReqs := countRequests(ApachePinotHandler())
	pinotPort := fleet.AddHTTP(pinotHandler)
	portRequests[pinotPort] = pinotReqs

	for range 2 {
		benignHandler, benignReqs := countRequests(BenignWebHandler("qps-limited-web"))
		port := fleet.AddHTTP(benignHandler)
		portRequests[port] = benignReqs
	}

	return &HTTPQPSProfile{
		Fleet:        fleet,
		PinotPort:    pinotPort,
		PortRequests: portRequests,
	}
}

// BruteForceTimeoutProfile holds a 13-port fleet (12 slow-login hardened Grafana servers
// + 1 vulnerable Apache Pinot) for verifying scan-wide brute-force timeout enforcement.
type BruteForceTimeoutProfile struct {
	Fleet              *Fleet
	HardenedCount      int
	PinotPort          uint32
	TotalLoginAttempts *atomic.Int32
}

// StartBruteForceTimeoutProfile starts the 13-port brute-force timeout profile.
func StartBruteForceTimeoutProfile(t *testing.T) *BruteForceTimeoutProfile {
	t.Helper()
	const hardenedCount = 12
	fleet := NewFleet(t)
	totalLoginAttempts := &atomic.Int32{}
	fleet.AddHTTPCount(hardenedCount, SlowLoginGrafanaHandler(200*time.Millisecond, false, totalLoginAttempts))
	pinotPort := fleet.AddHTTP(ApachePinotHandler())
	return &BruteForceTimeoutProfile{
		Fleet:              fleet,
		HardenedCount:      hardenedCount,
		PinotPort:          pinotPort,
		TotalLoginAttempts: totalLoginAttempts,
	}
}

// MixedEnterpriseProfile holds a 28-port mixed-protocol enterprise host fleet:
//   - 3 planted vulnerable services (HTTP Pinot, HTTP Grafana, HTTPS Pinot)
//   - 10 clean HTTP + 10 clean HTTPS web services
//   - 3 TCP banner services (SSH, SMTP, FTP)
//   - 2 silent TCP tarpits
type MixedEnterpriseProfile struct {
	Fleet          *Fleet
	HTTPPinotPort  uint32
	GrafanaPort    uint32
	HTTPSPinotPort uint32
}

// StartMixedEnterpriseProfile starts the 28-port mixed-protocol enterprise fleet.
func StartMixedEnterpriseProfile(t *testing.T) *MixedEnterpriseProfile {
	t.Helper()
	fleet := NewFleet(t)
	httpPinotPort := fleet.AddHTTP(ApachePinotHandler())
	grafanaPort := fleet.AddHTTP(GrafanaWeakCredsHandler(true, nil))
	httpsPinotPort := fleet.AddHTTPS(ApachePinotHandler())

	fleet.AddHTTPCount(10, BenignWebHandler("enterprise-http"))
	fleet.AddHTTPSCount(10, BenignWebHandler("enterprise-https"))
	fleet.AddTCPBanner([]byte("SSH-2.0-OpenSSH_9.0\r\n"))
	fleet.AddTCPBanner([]byte("220 enterprise-mail ESMTP\r\n"))
	fleet.AddTCPBanner([]byte("220 enterprise-ftp FTP ready\r\n"))
	fleet.AddTCPTarpit()
	fleet.AddTCPTarpit()

	return &MixedEnterpriseProfile{
		Fleet:          fleet,
		HTTPPinotPort:  httpPinotPort,
		GrafanaPort:    grafanaPort,
		HTTPSPinotPort: httpsPinotPort,
	}
}
