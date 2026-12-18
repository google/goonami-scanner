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

// Package templatedengine provides the core logic for running templated detector plugins.
package templatedengine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/google/goonami-scanner/common/clients/callbackserver"
	"github.com/google/goonami-scanner/common/templatedengine/actions"
	"github.com/google/goonami-scanner/common/templatedengine/environment"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netservice"
	"google.golang.org/protobuf/encoding/prototext"
	"google.golang.org/protobuf/proto"

	tpb "github.com/google/tsunami-security-scanner-plugins/templated/templateddetector/proto/templated_plugin_go_proto"
	dpb "github.com/google/tsunami-security-scanner/proto/go/detection_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
	tspb "google.golang.org/protobuf/types/known/timestamppb"
)

const (
	namePrefix = "dt/tpl/"
)

var (
	// ErrNoCompatibleWorkflow is returned when no compatible workflow can be selected.
	ErrNoCompatibleWorkflow = errors.New("current scanner configuration has no compatible workflow")
)

// TemplatedDetector is a vulnerability detector that runs templated plugins.
type TemplatedDetector struct {
	cfg          *config.Config
	proto        *tpb.TemplatedPlugin
	knownActions map[string]*tpb.PluginAction

	// envForTesting forces the detector to use the specified shared environment. This is only used
	// for testing.
	envForTesting *environment.Environment
}

// New creates a new TemplatedDetector for a specific plugin.
func New(ctx context.Context, cfg *config.Config, proto *tpb.TemplatedPlugin) (*TemplatedDetector, error) {
	actionsCache := make(map[string]*tpb.PluginAction)
	for _, action := range proto.GetActions() {
		actionsCache[action.GetName()] = action
	}

	detector := &TemplatedDetector{
		proto:        proto,
		knownActions: actionsCache,
		cfg:          cfg,
	}

	if err := detector.Validate(); err != nil {
		return nil, err
	}

	return detector, nil
}

// Validate ensures that all actions are valid and all referenced actions exist in the cache.
func (d *TemplatedDetector) Validate() error {
	for name, action := range d.knownActions {
		if d.getRunnerForAction(action) == nil {
			return fmt.Errorf("%w: %q", actions.ErrInvalidAction, name)
		}

		for _, cleanupName := range action.GetCleanupActions() {
			if _, ok := d.knownActions[cleanupName]; !ok {
				return fmt.Errorf("%w: %q", actions.ErrActionNotFound, cleanupName)
			}
		}

		if httpReq := action.GetHttpRequest(); httpReq != nil && httpReq.GetResponse() != nil {
			if err := validateHTTPExpectations(name, httpReq.GetResponse()); err != nil {
				return err
			}
		}
	}

	for _, workflow := range d.proto.GetWorkflows() {
		var currentPhase tpb.PluginAction_ActionPhase
		for _, actionName := range workflow.GetActions() {
			action, ok := d.knownActions[actionName]
			if !ok {
				return fmt.Errorf("%w: %q", actions.ErrActionNotFound, actionName)
			}

			phase := actionPhase(action)
			if phase < currentPhase {
				return fmt.Errorf("%w: action %q has phase %v after %v", actions.ErrInvalidAction, actionName, phase, currentPhase)
			}
			currentPhase = phase
		}
	}

	return nil
}

func validateHTTPExpectations(actionName string, resp *tpb.HttpAction_HttpResponse) error {
	var conditions []*tpb.HttpAction_HttpResponse_Expectation
	conditions = append(conditions, resp.GetExpectAll().GetConditions()...)
	conditions = append(conditions, resp.GetExpectAny().GetConditions()...)

	for _, cond := range conditions {
		if !cond.HasBody() && !cond.HasHeader() {
			return fmt.Errorf("%w: %q: invalid expectation %q", actions.ErrInvalidAction, actionName, cond)
		}
		if cond.GetContains() != "" && cond.GetRegexp() != "" {
			return fmt.Errorf("%w: %q: expectation cannot set both contains and regexp", actions.ErrInvalidAction, actionName)
		}
		if pattern := cond.GetRegexp(); pattern != "" && !environment.HasVariables(pattern) {
			if _, err := regexp.Compile(pattern); err != nil {
				return fmt.Errorf("%w: %q: invalid expectation regexp %q: %v", actions.ErrInvalidAction, actionName, pattern, err)
			}
		}
	}
	return nil
}

func actionPhase(action *tpb.PluginAction) tpb.PluginAction_ActionPhase {
	if action.GetActionPhase() == tpb.PluginAction_ACTION_PHASE_UNDEFINED {
		return tpb.PluginAction_ACTION_PHASE_DETECTION
	}
	return action.GetActionPhase()
}

// NewForTesting creates a new TemplatedDetector for testing, forcing it to use the specified
// environment.
func NewForTesting(ctx context.Context, cfg *config.Config, proto *tpb.TemplatedPlugin, env *environment.Environment) (*TemplatedDetector, error) {
	d, err := New(ctx, cfg, proto)
	if err != nil {
		return nil, err
	}

	d.envForTesting = env
	return d, nil
}

// Name returns the name of the detector.
func (d *TemplatedDetector) Name() string {
	return namePrefix + d.proto.GetInfo().GetName()
}

// Advisories returns the vulnerability metadata defined by the templated plugin.
func (d *TemplatedDetector) Advisories() []*vulnpb.Vulnerability {
	if !d.proto.HasFinding() {
		return nil
	}
	return []*vulnpb.Vulnerability{proto.CloneOf(d.proto.GetFinding())}
}

// Detect performs the vulnerability detection.
func (d *TemplatedDetector) Detect(ctx context.Context, service *nspb.NetworkService) (*dpb.DetectionReportList, error) {
	reports, err := d.DetectWithVariables(ctx, service, nil)
	if err != nil {
		// Note: action failures are ignored as they generally indicate no vulnerability.
		if errors.Is(err, actions.ErrActionFailed) {
			log.DebugContextf(ctx, log.DebugLevelService, "vulnerability not found: %v", err)
			return nil, nil
		}

		// Failure to find a valid workflow is not reported up.
		if errors.Is(err, ErrNoCompatibleWorkflow) {
			log.WarnContextf(ctx, "no compatible workflow: %v", err)
			return nil, nil
		}

		// Any other error is probably coming from an issue with the plugin or the core engine.
		return nil, err
	}

	return reports, nil
}

// DetectWithVariables performs the vulnerability detection and allows injecting extra variables.
// extraVars are injected into the environment before evaluating the workflow variables.
//
// Caller is responsible for handling errors.
func (d *TemplatedDetector) DetectWithVariables(ctx context.Context, service *nspb.NetworkService, extraVars map[string]string) (*dpb.DetectionReportList, error) {
	return d.DetectForPhase(ctx, service, tpb.PluginAction_ACTION_PHASE_UNDEFINED, extraVars)
}

// DetectForPhase performs the vulnerability detection for a specific action phase and allows
// injecting extra variables. Actions with a lower phase than targetPhase are ignored, and
// execution stops with success once an action with a higher phase is reached. If targetPhase is
// ACTION_PHASE_UNDEFINED, all actions in the workflow are executed regardless of phase.
// extraVars are injected into the environment before evaluating the workflow variables.
//
// Caller is responsible for handling errors.
func (d *TemplatedDetector) DetectForPhase(ctx context.Context, service *nspb.NetworkService, targetPhase tpb.PluginAction_ActionPhase, extraVars map[string]string) (*dpb.DetectionReportList, error) {
	for _, workflow := range d.proto.GetWorkflows() {
		if !d.workflowMeetsConditions(ctx, workflow) {
			continue
		}

		return d.runWorkflowForService(ctx, service, workflow, targetPhase, extraVars)
	}

	return nil, ErrNoCompatibleWorkflow
}

func (d *TemplatedDetector) workflowMeetsConditions(ctx context.Context, workflow *tpb.PluginWorkflow) bool {
	switch workflow.GetCondition() {
	case tpb.PluginWorkflow_REQUIRES_CALLBACK_SERVER, tpb.PluginWorkflow_REQUIRES_DNS_CALLBACK_SERVER:
		if d.cfg == nil || !d.cfg.ClientsConfig().HasCallbackServer() {
			return false
		}
		return callbackserver.DefaultClient().IsCallbackServerEnabled()
	default:
		return true
	}
}

func (d *TemplatedDetector) getRunnerForAction(action *tpb.PluginAction) actions.ActionRunner {
	if action.GetHttpRequest() != nil {
		return actions.NewHTTPActionRunner(d.cfg)
	}
	if action.GetUtility() != nil {
		return &actions.UtilityActionRunner{}
	}
	if action.GetCallbackServer() != nil {
		return actions.NewCallbackServerActionRunner(d.cfg)
	}
	return nil
}

func (d *TemplatedDetector) dispatchAction(ctx context.Context, service *nspb.NetworkService, action *tpb.PluginAction, env *environment.Environment) error {
	if action.GetHttpRequest() != nil && !netservice.IsWebService(service) {
		return fmt.Errorf("%w: action %q requires an HTTP service", actions.ErrActionFailed, action.GetName())
	}

	runner := d.getRunnerForAction(action)
	if runner == nil {
		return fmt.Errorf("%w: %q", actions.ErrInvalidAction, action.GetName())
	}

	return runner.Run(ctx, service, action, env)
}

func (d *TemplatedDetector) runWorkflowForService(ctx context.Context, service *nspb.NetworkService, workflow *tpb.PluginWorkflow, targetPhase tpb.PluginAction_ActionPhase, extraVars map[string]string) (*dpb.DetectionReportList, error) {
	env := environment.New(d.cfg)
	if err := env.InitializeFor(ctx, service); err != nil {
		return nil, err
	}

	// Override for testing.
	if d.envForTesting != nil {
		env = d.envForTesting.Clone()
	}

	for k, v := range extraVars {
		env.Set(k, v)
	}

	for _, variable := range workflow.GetVariables() {
		val := env.Substitute(ctx, variable.GetValue())
		env.Set(variable.GetName(), val)
	}

	for _, actionName := range workflow.GetActions() {
		phase := actionPhase(d.knownActions[actionName])
		if targetPhase != tpb.PluginAction_ACTION_PHASE_UNDEFINED {
			if phase < targetPhase {
				continue
			}
			if phase > targetPhase {
				return nil, nil
			}
		}

		cleanups, err := d.runActionFromName(ctx, service, actionName, env)
		if err != nil {
			return nil, err
		}

		defer func() {
			for _, cleanupActionName := range cleanups {
				_, err := d.runActionFromName(ctx, service, cleanupActionName, env)
				if err != nil {
					log.ErrorContextf(ctx, "cleanup action %q failed: %v", cleanupActionName, err)
					break
				}
			}
		}()
	}

	return dpb.DetectionReportList_builder{
		DetectionReports: []*dpb.DetectionReport{
			dpb.DetectionReport_builder{
				NetworkService:     service,
				DetectionTimestamp: tspb.Now(),
				DetectionStatus:    dpb.DetectionStatus_VULNERABILITY_VERIFIED,
				Vulnerability:      d.proto.GetFinding(),
			}.Build(),
		},
	}.Build(), nil
}

// runActionFromName executes an action by name and returns its associated cleanup actions and any error encountered.
func (d *TemplatedDetector) runActionFromName(ctx context.Context, service *nspb.NetworkService, actionName string, env *environment.Environment) ([]string, error) {
	action, ok := d.knownActions[actionName]
	if !ok {
		return nil, fmt.Errorf("%w: %q", actions.ErrActionNotFound, actionName)
	}

	return action.GetCleanupActions(), d.dispatchAction(ctx, service, action, env)
}

// Registry is a helper to load all templated plugins.
type Registry struct {
	Detectors []module.InitVulnDetectorFn
}

// LoadPlugins loads all plugins from a given list of templated plugins.
func LoadPlugins(cfg *config.Config, plugins []*tpb.TemplatedPlugin) []module.InitVulnDetectorFn {
	var seenPlugins []string
	var detectors []module.InitVulnDetectorFn
	for _, p := range plugins {
		pluginProto := p

		if slices.Contains(seenPlugins, pluginProto.GetInfo().GetName()) {
			continue
		}

		seenPlugins = append(seenPlugins, pluginProto.GetInfo().GetName())
		detectors = append(detectors, func(ctx context.Context, cfg *config.Config) (module.VulnDetector, error) {
			return New(ctx, cfg, pluginProto)
		})
	}
	return detectors
}

// LoadPluginsFromFS loads all templated plugins found in the provided filesystem.
func LoadPluginsFromFS(ctx context.Context, pluginFilesFS fs.FS) ([]*tpb.TemplatedPlugin, error) {
	var plugins []*tpb.TemplatedPlugin

	err := fs.WalkDir(pluginFilesFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if ctx.Err() != nil {
			return ctx.Err()
		}

		if d.IsDir() || filepath.Ext(path) != ".textproto" || strings.HasSuffix(path, "_test.textproto") {
			return nil
		}

		plugin, err := loadPlugin(ctx, pluginFilesFS, path)
		if err != nil || plugin == nil {
			return err
		}

		plugins = append(plugins, plugin)
		return nil
	})

	if err != nil {
		return nil, fmt.Errorf("failed to walk embedded plugins: %w", err)
	}

	return plugins, nil
}

func loadPlugin(ctx context.Context, pluginFilesFS fs.FS, path string) (*tpb.TemplatedPlugin, error) {
	content, err := fs.ReadFile(pluginFilesFS, path)
	if err != nil {
		log.WarnContextf(ctx, "failed to read plugin file %s: %v", path, err)
		return nil, err
	}

	plugin := &tpb.TemplatedPlugin{}
	if err := prototext.Unmarshal(content, plugin); err != nil {
		log.WarnContextf(ctx, "failed to unmarshal plugin %s: %v", path, err)
		return nil, err
	}

	if plugin.GetConfig().GetDisabled() {
		log.InfoContextf(ctx, "plugin %s is disabled, skipping", path)
		return nil, nil
	}

	return plugin, nil
}
