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

// Package runner provides the shared scan execution harness, full-catalog
// configuration builder, and local test fixtures for Goonami E2E test suites.
package runner

import (
	"context"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/entrypoint"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/core/runner/simplerunner"
	"github.com/google/goonami-scanner/e2e/limits"
	cbhttp "github.com/google/goonami-scanner/tools/callbackserver/server/http"
	"github.com/google/goonami-scanner/tools/callbackserver/storage"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	// Register Goonami's HTTP client and all pure-Go public scanner plugins for end-to-end tests.
	// plugins/detectors/weakcreds/ncrack is intentionally omitted because it requires an external binary.
	_ "github.com/google/goonami-scanner/core/net/http/simpleclient"
	_ "github.com/google/goonami-scanner/plugins/detectors/adkweakcreds"
	_ "github.com/google/goonami-scanner/plugins/detectors/cve202241137"
	_ "github.com/google/goonami-scanner/plugins/detectors/cve2026110264"
	_ "github.com/google/goonami-scanner/plugins/detectors/cve2026111497"
	_ "github.com/google/goonami-scanner/plugins/detectors/cve2026119618"
	_ "github.com/google/goonami-scanner/plugins/detectors/cve2026123007"
	_ "github.com/google/goonami-scanner/plugins/detectors/cve202697229"
	_ "github.com/google/goonami-scanner/plugins/detectors/daskunauthrce"
	_ "github.com/google/goonami-scanner/plugins/detectors/opensshauthbypass"
	_ "github.com/google/goonami-scanner/plugins/detectors/php2shell"
	_ "github.com/google/goonami-scanner/plugins/detectors/rabbitmqoauthproxy"
	_ "github.com/google/goonami-scanner/plugins/detectors/sglangtensorrce"
	_ "github.com/google/goonami-scanner/plugins/detectors/templated"
	_ "github.com/google/goonami-scanner/plugins/detectors/templatedweakcredentials"
	_ "github.com/google/goonami-scanner/plugins/detectors/weakcreds/mysql"
	_ "github.com/google/goonami-scanner/plugins/detectors/weakcreds/postgres"
	_ "github.com/google/goonami-scanner/plugins/detectors/weakcreds/ssh"
	_ "github.com/google/goonami-scanner/plugins/fingerprint/iswebservice"
	_ "github.com/google/goonami-scanner/plugins/fingerprint/sslsupport"
	_ "github.com/google/goonami-scanner/plugins/fingerprint/webidentity"
	_ "github.com/google/goonami-scanner/plugins/portscan/httpscan"
	_ "github.com/google/goonami-scanner/plugins/portscan/nmap"
	_ "github.com/google/goonami-scanner/plugins/portscan/noop"

	bfpb "github.com/google/goonami-scanner/common/bruteforce/bruteforce_config_go_proto"
	hcpb "github.com/google/goonami-scanner/common/clients/httpcrawler/httpcrawler_client_config_go_proto"
	mcpb "github.com/google/goonami-scanner/common/clients/mysqlclient/mysql_client_config_go_proto"
	ncpb "github.com/google/goonami-scanner/common/clients/nmap/nmap_client_config_go_proto"
	pcpb "github.com/google/goonami-scanner/common/clients/postgresclient/postgres_client_config_go_proto"
	scpb "github.com/google/goonami-scanner/common/clients/sshclient/ssh_client_config_go_proto"
	cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
	fpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/fingerprint_go_proto"
	wfpb "github.com/google/goonami-scanner/plugins/fingerprint/webidentity/webidentity_fp_config_go_proto"
	cbpb "github.com/google/goonami-scanner/tools/callbackserver/callbackserver_config_go_proto"
	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
)

// Result holds the outputs of a complete end-to-end Goonami scan execution.
type Result struct {
	Results   *srpb.ScanResults
	Collector *metrics.Collector
	WorkDir   string
	Config    *config.Config
}

// Close releases per-scan temporary directories and clears the global metrics
// recorder immediately rather than waiting for t.Cleanup.
func (r *Result) Close() {
	if r == nil {
		return
	}
	if r.Config != nil {
		_ = r.Config.Close(context.Background())
	}
	metrics.SetRecorder(nil)
}

// Run initializes and executes a full Goonami scan via entrypoint.New and entrypoint.Run.
func Run(t *testing.T, cfgProto *cpb.Config, target string) *Result {
	t.Helper()

	cfg := config.FromProto(cfgProto)
	workDir := t.TempDir()
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("cfg.CreateDirectories(%q) failed: %v", workDir, err)
	}

	collector := metrics.NewCollector()
	t.Cleanup(func() {
		_ = cfg.Close(context.Background())
		metrics.SetRecorder(nil)
	})

	logger := &log.DefaultLogger{VerboseLevel: 0}
	ep, err := entrypoint.New(t.Context(), &entrypoint.Options{
		Config:   cfg,
		Logger:   logger,
		Recorder: collector,
	})
	if err != nil {
		t.Fatalf("entrypoint.New() failed: %v", err)
	}

	results, err := ep.Run(t.Context(), target)
	if err != nil {
		t.Fatalf("ep.Run(%q) failed: %v", target, err)
	}

	return &Result{
		Results:   results.ToProto(),
		Collector: collector,
		WorkDir:   workDir,
		Config:    cfg,
	}
}

// RunWatched executes a full Goonami scan while actively monitoring in-flight module
// durations and live heap growth, failing the test immediately with the offending
// module name if any guardrail in wd is breached.
func RunWatched(t *testing.T, cfgProto *cpb.Config, target string, wd limits.WatchdogConfig) *Result {
	t.Helper()
	res, wdErr := TryRunWatched(t, cfgProto, target, wd)
	if wdErr != nil {
		t.Fatalf("%v", wdErr)
	}
	return res
}

// TryRunWatched executes a full Goonami scan under the live watchdog configured by wd,
// returning either the completed Result or a non-nil WatchdogError naming the culprit.
func TryRunWatched(t *testing.T, cfgProto *cpb.Config, target string, wd limits.WatchdogConfig) (*Result, *limits.WatchdogError) {
	t.Helper()

	if wd.MaxLiveHeapDeltaBytes > 0 {
		runtime.GC()
	}
	var baseMem runtime.MemStats
	runtime.ReadMemStats(&baseMem)

	cfg := config.FromProto(cfgProto)
	workDir := t.TempDir()
	if err := cfg.CreateDirectories(workDir); err != nil {
		t.Fatalf("cfg.CreateDirectories(%q) failed: %v", workDir, err)
	}

	collector := metrics.NewCollector()
	var cleanupOnce sync.Once
	cleanup := func() {
		cleanupOnce.Do(func() {
			_ = cfg.Close(context.Background())
			metrics.SetRecorder(nil)
		})
	}
	t.Cleanup(cleanup)

	baseRunner, err := simplerunner.New(cfg)
	if err != nil {
		t.Fatalf("simplerunner.New() failed: %v", err)
	}
	tr := limits.NewTrackingRunner(baseRunner)

	scanCtx, cancelScan := context.WithCancel(t.Context())
	defer cancelScan()

	logger := &log.DefaultLogger{VerboseLevel: 0}
	ep, err := entrypoint.New(scanCtx, &entrypoint.Options{
		Config:   cfg,
		Runner:   tr,
		Logger:   logger,
		Recorder: collector,
	})
	if err != nil {
		t.Fatalf("entrypoint.New() failed: %v", err)
	}

	for i, dt := range wd.ExtraDetectors {
		if err := tr.RegisterDetector(scanCtx, dt); err != nil {
			t.Fatalf("tr.RegisterDetector(ExtraDetectors[%d]) failed: %v", i, err)
		}
	}

	type scanOutcome struct {
		results *srpb.ScanResults
		err     error
	}
	doneCh := make(chan scanOutcome, 1)
	scanStart := time.Now()
	go func() {
		results, err := ep.Run(scanCtx, target)
		doneCh <- scanOutcome{results: results.ToProto(), err: err}
	}()

	pollInterval := wd.PollInterval
	if pollInterval <= 0 {
		pollInterval = 50 * time.Millisecond
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	abortWith := func(wdErr *limits.WatchdogError) (*Result, *limits.WatchdogError) {
		cancelScan()
		if wd.OnAbort != nil {
			wd.OnAbort()
		}
		// Give ep.Run a short window to unwind after cancellation and server teardown.
		unwindTimer := time.NewTimer(time.Second)
		defer unwindTimer.Stop()
		select {
		case <-doneCh:
		case <-unwindTimer.C:
		}
		cleanup()
		return nil, wdErr
	}

	for {
		select {
		case out := <-doneCh:
			if out.err != nil {
				t.Fatalf("ep.Run(%q) failed: %v", target, out.err)
			}
			return &Result{
				Results:   out.results,
				Collector: collector,
				WorkDir:   workDir,
				Config:    cfg,
			}, nil
		case <-ticker.C:
			if wdErr := limits.EvaluateWatchdog(wd, tr, scanStart, baseMem.HeapAlloc); wdErr != nil {
				return abortWith(wdErr)
			}
		}
	}
}

// FullCatalogOptions tunes scanner performance and safety settings for FullCatalogConfig.
// Zero-valued fields fall back to production-like defaults.
type FullCatalogOptions struct {
	MaxConcurrency           int32
	TimeoutPerRequestSeconds int32
	MaxHTTPQPS               int32
	MaxHTTPRedirects         int32
	MaxRetryAfterSeconds     int32
	CrawlMaxRequests         int32
	CrawlMaxPageSizeBytes    int32
	WriteHTMLToFile          bool
	MaxArtifactFileBytes     int64
	MaxArtifactStorageBytes  int64
	BruteForceMaxAttempts    int32
	BruteForceTimeoutSeconds int32
	BruteForceMaxRPS         int32
	ProtocolTimeoutSeconds   int32
}

// FullCatalogConfig constructs a production-like Config running ps/nmap, all fingerprinters
// (including the full embedded webidentity catalog), and every registered non-LLM vulnerability
// detector against ports on 127.0.0.1.
func FullCatalogConfig(t *testing.T, ports []uint32, opts FullCatalogOptions) *cpb.Config {
	t.Helper()

	pollURI, recordURI := StartLocalCallbackServer(t)
	fakeNmapPath := WriteFakeNmapScript(t, "127.0.0.1", "ipv4", ports)

	if opts.MaxConcurrency == 0 {
		opts.MaxConcurrency = 10
	}
	if opts.TimeoutPerRequestSeconds == 0 {
		opts.TimeoutPerRequestSeconds = 5
	}
	if opts.MaxHTTPRedirects == 0 {
		opts.MaxHTTPRedirects = 5
	}
	if opts.MaxRetryAfterSeconds == 0 {
		opts.MaxRetryAfterSeconds = 1
	}
	if opts.CrawlMaxRequests == 0 {
		opts.CrawlMaxRequests = 25
	}
	if opts.CrawlMaxPageSizeBytes == 0 {
		opts.CrawlMaxPageSizeBytes = 256 * 1024
	}
	if opts.BruteForceMaxAttempts == 0 {
		opts.BruteForceMaxAttempts = 10
	}
	if opts.BruteForceTimeoutSeconds == 0 {
		opts.BruteForceTimeoutSeconds = 60
	}
	if opts.BruteForceMaxRPS == 0 {
		opts.BruteForceMaxRPS = 50
	}
	if opts.ProtocolTimeoutSeconds == 0 {
		opts.ProtocolTimeoutSeconds = 2
	}

	webIDCfg := wfpb.WebIdentityFpConfig_builder{
		WriteHtmlToFile: proto.Bool(opts.WriteHTMLToFile),
	}
	if opts.MaxArtifactFileBytes > 0 {
		webIDCfg.MaximumFileSizeBytes = proto.Int64(opts.MaxArtifactFileBytes)
	}
	if opts.MaxArtifactStorageBytes > 0 {
		webIDCfg.MaximumStorageSpaceBytes = proto.Int64(opts.MaxArtifactStorageBytes)
	}

	perfBuilder := cpb.GlobalConfig_Performance_builder{
		MaxConcurrency:           proto.Int32(opts.MaxConcurrency),
		TimeoutPerRequestSeconds: proto.Int32(opts.TimeoutPerRequestSeconds),
	}
	httpBuilder := cpb.GlobalConfig_Http_builder{
		MaxRedirects:             proto.Int32(opts.MaxHTTPRedirects),
		MaxAttemptsWhenRatelimit: proto.Int32(2),
		MaxRetryAfterSeconds:     proto.Int32(opts.MaxRetryAfterSeconds),
	}
	if opts.MaxHTTPQPS > 0 {
		httpBuilder.MaxRequestsPerSecond = proto.Int32(opts.MaxHTTPQPS)
	}

	return cpb.Config_builder{
		Globalcfg: cpb.GlobalConfig_builder{
			PortsToScan: ports,
			Performance: perfBuilder.Build(),
			Http:        httpBuilder.Build(),
		}.Build(),
		Workflowcfg: cpb.WorkflowConfiguration_builder{
			Portscan: proto.String("ps/nmap"),
			Fingerprinters: cpb.WorkflowConfiguration_ModuleFilter_builder{
				Require: []string{"fp/sslsupport", "fp/iswebservice", "fp/webidentity", ".*"},
			}.Build(),
			Detectors: cpb.WorkflowConfiguration_ModuleFilter_builder{
				Require: []string{".*"},
				// Exclude LLM-backed detector (requires external GenAI backend) and the example stub.
				Ignore: []string{"dt/adkweakcreds", "dt/tpl/ExampleTemplated"},
			}.Build(),
		}.Build(),
		Clients: cpb.ClientsConfig_builder{
			Nmap: ncpb.NmapClientConfig_builder{
				BinaryPath: proto.String(fakeNmapPath),
			}.Build(),
			CallbackServer: cbpb.CallbackserverConfig_builder{
				HttpPollConfig: cbpb.EndpointConfig_builder{
					Mode:      cbpb.CallbackEndpointMode_MODE_USE_REMOTE_SERVER.Enum(),
					PublicUri: proto.String(pollURI),
				}.Build(),
				HttpRecordConfig: cbpb.EndpointConfig_builder{
					Mode:      cbpb.CallbackEndpointMode_MODE_USE_REMOTE_SERVER.Enum(),
					PublicUri: proto.String(recordURI),
				}.Build(),
				DnsRecordConfig: cbpb.EndpointConfig_builder{
					Mode:      cbpb.CallbackEndpointMode_MODE_USE_REMOTE_SERVER.Enum(),
					PublicUri: proto.String("cb.localhost.lan"),
				}.Build(),
			}.Build(),
			HttpCrawler: hcpb.HttpCrawlerClientConfig_builder{
				MaxConcurrency:   proto.Int32(3),
				MaxPageSizeBytes: proto.Int32(opts.CrawlMaxPageSizeBytes),
				MaxDepth:         proto.Int32(1),
				MaxRequests:      proto.Int32(opts.CrawlMaxRequests),
			}.Build(),
			Ssh:      scpb.SSHClientConfig_builder{TimeoutSeconds: proto.Int32(opts.ProtocolTimeoutSeconds)}.Build(),
			Mysql:    mcpb.MySQLClientConfig_builder{TimeoutSeconds: proto.Int32(opts.ProtocolTimeoutSeconds)}.Build(),
			Postgres: pcpb.PostgresClientConfig_builder{TimeoutSeconds: proto.Int32(opts.ProtocolTimeoutSeconds)}.Build(),
		}.Build(),
		Plugins: cpb.PluginsConfig_builder{
			Webidentity: webIDCfg.Build(),
			Bruteforce: bfpb.BruteForceConfig_builder{
				MaxAttemptsPerService:       proto.Int32(opts.BruteForceMaxAttempts),
				MaxConcurrency:              proto.Int32(2),
				MaxRequestsPerSecond:        proto.Int32(opts.BruteForceMaxRPS),
				StopAtFirstValidCredentials: proto.Bool(true),
				TimeoutSeconds:              proto.Int32(opts.BruteForceTimeoutSeconds),
			}.Build(),
		}.Build(),
	}.Build()
}

// WriteCustomWebIdentitySignatures writes marshaled WebFingerprint protos as textproto files
// into a temporary directory suitable for WebIdentityFpConfig.SignaturesDirectory.
// Passing zero fingerprints creates an empty directory so fp/webidentity runs no active probes.
func WriteCustomWebIdentitySignatures(t *testing.T, fps ...*fpb.WebFingerprint) string {
	t.Helper()
	dir := t.TempDir()
	for i, fp := range fps {
		data, err := prototext.Marshal(fp)
		if err != nil {
			t.Fatalf("prototext.Marshal(fingerprint[%d]) failed: %v", i, err)
		}
		filePath := filepath.Join(dir, fmt.Sprintf("sig_%d.textproto", i))
		if err := os.WriteFile(filePath, data, 0644); err != nil {
			t.Fatalf("os.WriteFile(%q) failed: %v", filePath, err)
		}
	}
	return dir
}

// WriteFakeNmapScript creates a hermetic shell script emulating the nmap CLI by writing a valid
// nmaprun XML document listing openPorts to the path passed after "-oX".
func WriteFakeNmapScript(t *testing.T, address string, addrType string, openPorts []uint32) string {
	t.Helper()
	var portsXML strings.Builder
	for _, p := range openPorts {
		fmt.Fprintf(&portsXML, `<port protocol="tcp" portid="%d"><state state="open" reason="syn-ack"/></port>`, p)
	}

	xmlContent := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap" start="1">
  <host starttime="1" endtime="2">
    <status state="up" reason="localhost-response"/>
    <address addr="%s" addrtype="%s"/>
    <ports>%s</ports>
  </host>
</nmaprun>`, address, addrType, portsXML.String())

	script := fmt.Sprintf(`#!/bin/sh
OUT=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-oX" ]; then
    shift
    OUT="$1"
  fi
  shift
done
if [ -n "$OUT" ]; then
  cat << 'EOF' > "$OUT"
%s
EOF
fi
exit 0
`, xmlContent)

	scriptPath := filepath.Join(t.TempDir(), "fake_nmap.sh")
	if err := os.WriteFile(scriptPath, []byte(script), 0755); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", scriptPath, err)
	}
	return scriptPath
}

// StartLocalCallbackServer starts hermetic in-process HTTP recording and polling servers backed
// by an InMemoryInteractionStore and returns (pollURI, recordURI).
func StartLocalCallbackServer(t *testing.T) (string, string) {
	t.Helper()
	store := storage.NewInMemoryInteractionStore(t.Context(), 5*time.Minute, time.Minute)
	recordSrv := httptest.NewServer(&cbhttp.RecordingHandler{Store: store})
	t.Cleanup(recordSrv.Close)

	pollSrv := httptest.NewServer(&cbhttp.PollingHandler{Store: store})
	t.Cleanup(pollSrv.Close)

	return pollSrv.URL, recordSrv.URL
}

// MetricSum sums all counter series for wantMetric whose labels match every entry in wantLabels.
func MetricSum(collector *metrics.Collector, wantMetric *metrics.Counter, wantLabels map[metrics.LabelKey]string) int64 {
	if collector == nil || wantMetric == nil {
		return 0
	}
	var total int64
	for _, s := range collector.Series() {
		if s.Metric.Name() != wantMetric.Name() {
			continue
		}
		matched := true
		for k, wantVal := range wantLabels {
			found := false
			gotVal := ""
			for _, l := range s.Labels {
				if l.Key == k {
					gotVal = l.Value
					found = true
					break
				}
			}
			if !found || gotVal != wantVal {
				matched = false
				break
			}
		}
		if matched {
			total += s.Value()
		}
	}
	return total
}
