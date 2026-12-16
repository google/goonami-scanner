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

// Package entrypoint is the actual library entry point to use Goonami.
package entrypoint

import (
	"context"
	"fmt"

	"github.com/google/goonami-scanner/common/clients/callbackserver"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/metrics"
	"github.com/google/goonami-scanner/core/module"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"github.com/google/goonami-scanner/core/runner"
	"github.com/google/goonami-scanner/core/runner/simplerunner"

	srpb "github.com/google/tsunami-security-scanner/proto/go/scan_results_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

// Options are the parameters that control the behavior of the core engine of Goonami.
type Options struct {
	// Config is an already loaded configuration.
	Config *config.Config

	// (Optional) Runner to use. Can be used to more granularly control the behavior of the scan.
	Runner runner.Runner

	// (Optional) Logger to use.
	Logger log.Logger

	// (Optional) Recorder that receives the scan's metrics. When it is not set,
	// metrics are discarded.
	Recorder metrics.Recorder
}

// Entrypoint is the entry point to use Goonami.
type Entrypoint struct {
	config *config.Config
	runner runner.Runner
}

// New creates a new Entrypoint.
// Note: Creation of an entrypoint can have side-effects. The general Goonami core provides a
// configurable singleton logger and HTTP client through the use of globals.
func New(ctx context.Context, options *Options) (*Entrypoint, error) {
	ctx = log.ContextForModule(ctx, "entrypoint")
	if options.Config == nil {
		return nil, fmt.Errorf("a config is required")
	}

	if options.Logger != nil {
		log.SetLogger(options.Logger)
		log.InfoContextf(ctx, "the logger was modified")
	}

	if options.Recorder != nil {
		metrics.SetRecorder(options.Recorder)
		log.InfoContextf(ctx, "metrics collection is enabled")
	} else {
		log.WarnContextf(ctx, "metrics collection is disabled")
	}

	var r runner.Runner
	var err error
	if options.Runner == nil {
		if r, err = simplerunner.New(options.Config); err != nil {
			return nil, err
		}
	} else {
		r = options.Runner
	}

	clientName := goohttp.CurrentClientName(options.Config)
	log.InfoContextf(ctx, "verifying HTTP client %q", clientName)
	goohttp.ResetSharedClient()
	if err := goohttp.InitSharedClient(options.Config); err != nil {
		return nil, fmt.Errorf("initializing HTTP client %q: %w", clientName, err)
	}

	portScan, err := module.GetPortScanner(ctx, options.Config)
	if err != nil {
		return nil, err
	}
	log.InfoContextf(ctx, "registering port scanner: %s", portScan.Name())
	r.RegisterPortScanner(ctx, portScan)

	activeFPs, err := module.GetFingerprinters(ctx, options.Config)
	if err != nil {
		return nil, err
	}
	log.InfoContextf(ctx, "registering %d fingerprinters", len(activeFPs))
	for _, fp := range activeFPs {
		r.RegisterFingerprinter(ctx, fp)
	}

	activeDTs, err := module.GetDetectors(ctx, options.Config)
	if err != nil {
		return nil, err
	}
	log.InfoContextf(ctx, "registering %d vulnerability detectors", len(activeDTs))
	for _, dt := range activeDTs {
		r.RegisterDetector(ctx, dt)
	}

	log.InfoContextf(ctx, "initializing callback server client")
	if err := callbackserver.Initialize(ctx, options.Config); err != nil {
		return nil, err
	}

	if !callbackserver.DefaultClient().IsCallbackServerEnabled() {
		log.WarnContextf(ctx, "callback server client is not configured, detection relying on it will not work")
	}

	return &Entrypoint{
		config: options.Config,
		runner: r,
	}, nil
}

// Run runs the Goonami scanner.
func (e *Entrypoint) Run(ctx context.Context, target string) (*srpb.ScanResults, error) {
	ctx = log.ContextForModule(ctx, "entrypoint")
	log.InfoContextf(ctx, "running scan for target %q", target)
	return e.runner.Run(ctx, target)
}

// Artifacts returns the directory where artifacts were stored.
func (e *Entrypoint) Artifacts() string {
	return e.config.ArtifactsDirectory()
}

// Advisories initializes all registered vulnerability detectors using the default configuration
// and returns the combined list of advisories they support. If logger is non-nil, it replaces
// the global logger before initializing detectors.
func Advisories(ctx context.Context, logger log.Logger) (*vulnpb.VulnerabilityList, error) {
	ctx = log.ContextForModule(ctx, "entrypoint")
	if logger != nil {
		log.SetLogger(logger)
		log.InfoContextf(ctx, "the logger was modified")
	}

	cfg := config.Default()
	detectors, err := module.AllDetectors(ctx, cfg)
	if err != nil {
		return nil, err
	}

	log.InfoContextf(ctx, "collecting advisories from %d vulnerability detectors", len(detectors))
	var advisories []*vulnpb.Vulnerability
	for _, dt := range detectors {
		for _, adv := range dt.Advisories() {
			if adv != nil {
				advisories = append(advisories, adv)
			}
		}
	}

	return vulnpb.VulnerabilityList_builder{
		Vulnerabilities: advisories,
	}.Build(), nil
}
