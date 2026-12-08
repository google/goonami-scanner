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

// Package ncrack instruments the ncrack network authentication cracking tool.
package ncrack

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/net/iputils"
	"github.com/google/goonami-scanner/core/net/netendpoint"

	bfpb "github.com/google/goonami-scanner/common/bruteforce/bruteforce_config_go_proto"
	nccpb "github.com/google/goonami-scanner/common/clients/ncrack/ncrack_client_config_go_proto"
	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
)

var (
	// ErrMissingTarget is returned when a request does not specify any target endpoints.
	ErrMissingTarget = errors.New("ncrack request requires at least one target endpoint")

	// ErrInvalidTargetService is returned when the target service name is empty or invalid.
	ErrInvalidTargetService = errors.New("invalid or empty ncrack target service")

	// ErrMissingCredentials is returned when usernames or passwords are not provided.
	ErrMissingCredentials = errors.New("ncrack request requires at least one username and password")

	// ErrNcrackExecution is returned when ncrack fails to execute.
	ErrNcrackExecution = errors.New("ncrack execution failed")

	// ErrNcrackOutputRead is returned when there is an error while reading ncrack output.
	ErrNcrackOutputRead = errors.New("error while reading ncrack output")

	// ErrNcrackTempFile is returned when there is an error with the ncrack temporary file.
	ErrNcrackTempFile = errors.New("error with ncrack temporary file")
)

// Request contains the parameters for a single ncrack execution.
type Request struct {
	// Endpoints are the target network endpoints to brute-force.
	Endpoints []*npb.NetworkEndpoint
	// TargetService is the ncrack service module name (e.g., "ssh", "ftp", "wordpress").
	TargetService string
	// Usernames is the list of usernames written to the temporary -U file.
	Usernames []string
	// Passwords is the list of passwords written to the temporary -P file.
	Passwords []string
	// Pairwise enables --pairwise mode, testing usernames and passwords in lockstep pairs.
	Pairwise bool
	// QuitCrackingAfterOneFound enables -f to stop after the first valid credential is found.
	QuitCrackingAfterOneFound bool
	// SSL enables SSL/TLS on the target service (,ssl).
	SSL bool
	// Path sets the URL path for HTTP-based target services such as WordPress (,path=...).
	Path string
	// Domain sets the domain for target services such as WinRM (,domain=...).
	Domain string
	// DB sets the database name for target services such as MongoDB (,db=...).
	DB string
}

// Client is the interface of the ncrack client. We define an interface so callers can substitute a
// fake implementation in unit tests.
type Client interface {
	Run(ctx context.Context, req *Request) (*OutputNormal, error)
	IsTargetServiceExcluded(targetService string) bool
}

// SimpleClient instruments the external ncrack binary.
type SimpleClient struct {
	config     *nccpb.NcrackClientConfig
	coreConfig *config.Config
}

// New creates a new ncrack client from the provided configuration.
func New(cfg *config.Config) *SimpleClient {
	ncrackCfg := &nccpb.NcrackClientConfig{}
	if cfg != nil && cfg.ClientsConfig().HasNcrack() {
		ncrackCfg = cfg.ClientsConfig().GetNcrack()
	}

	return &SimpleClient{
		coreConfig: cfg,
		config:     ncrackCfg,
	}
}

// IsTargetServiceExcluded reports whether targetService is listed in excluded_target_services in
// the client configuration (case-insensitive).
func (c *SimpleClient) IsTargetServiceExcluded(targetService string) bool {
	for _, excluded := range c.config.GetExcludedTargetServices() {
		if strings.EqualFold(excluded, targetService) {
			return true
		}
	}
	return false
}

// CommandLine returns the ncrack CLI arguments built for req (with empty -oN, -U, and -P paths).
func (c *SimpleClient) CommandLine(ctx context.Context, req *Request) ([]string, error) {
	ctx = log.ContextForModule(ctx, "client/ncrack")
	return c.buildOpts(ctx, req, "", "", "")
}

// Run executes ncrack for req and returns the parsed normal output report.
func (c *SimpleClient) Run(ctx context.Context, req *Request) (*OutputNormal, error) {
	ctx = log.ContextForModule(ctx, "client/ncrack")
	if err := validateRequest(req); err != nil {
		return nil, err
	}

	scanCtx := ctx
	if c.config.GetTimeoutSeconds() > 0 {
		var cancel context.CancelFunc
		duration := time.Duration(c.config.GetTimeoutSeconds()) * time.Second
		scanCtx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
	}

	outputFile, err := c.createOutputFile()
	if err != nil {
		return nil, err
	}
	defer os.Remove(outputFile)

	usersFile, err := c.createCredentialsFile("ncrack-users-*.txt", req.Usernames)
	if err != nil {
		return nil, err
	}
	defer os.Remove(usersFile)

	passwordsFile, err := c.createCredentialsFile("ncrack-passwords-*.txt", req.Passwords)
	if err != nil {
		return nil, err
	}
	defer os.Remove(passwordsFile)

	args, err := c.buildOpts(ctx, req, outputFile, usersFile, passwordsFile)
	if err != nil {
		return nil, err
	}

	binaryPath := c.config.GetBinaryPath()
	if binaryPath == "" {
		binaryPath = "ncrack"
	}

	log.DebugContextf(ctx, log.DebugLevelSession, "running %q with args: %v", binaryPath, args)
	cmd := exec.CommandContext(scanCtx, binaryPath, args...)
	if err := cmd.Run(); err != nil {
		if ctxErr := scanCtx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("%w: %w: %v", ErrNcrackExecution, ctxErr, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrNcrackExecution, err)
	}

	output, err := os.ReadFile(outputFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNcrackOutputRead, err)
	}

	return ParseNormalOutput(output)
}

func (c *SimpleClient) createOutputFile() (string, error) {
	tmpFile, err := os.CreateTemp("", "ncrack-*.report")
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNcrackTempFile, err)
	}

	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpFile.Name())
		return "", fmt.Errorf("%w: %v", ErrNcrackTempFile, err)
	}

	return tmpFile.Name(), nil
}

func (c *SimpleClient) createCredentialsFile(pattern string, entries []string) (string, error) {
	tmpFile, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrNcrackTempFile, err)
	}

	content := strings.Join(entries, "\n") + "\n"
	if _, err := tmpFile.WriteString(content); err != nil {
		tmpFile.Close()
		os.Remove(tmpFile.Name())
		return "", fmt.Errorf("%w: %v", ErrNcrackTempFile, err)
	}

	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpFile.Name())
		return "", fmt.Errorf("%w: %v", ErrNcrackTempFile, err)
	}

	return tmpFile.Name(), nil
}

func (c *SimpleClient) optTiming(ctx context.Context) string {
	switch c.config.GetTimingTemplate() {
	case nccpb.NcrackClientConfig_PARANOID:
		return "-T0"
	case nccpb.NcrackClientConfig_SNEAKY:
		return "-T1"
	case nccpb.NcrackClientConfig_POLITE:
		return "-T2"
	case nccpb.NcrackClientConfig_NORMAL:
		return "-T3"
	case nccpb.NcrackClientConfig_AGGRESSIVE:
		return "-T4"
	case nccpb.NcrackClientConfig_INSANE:
		return "-T5"
	default:
		log.WarnContextf(ctx, "invalid timing template: %v, defaulting to NORMAL (-T3)", c.config.GetTimingTemplate())
		return "-T3"
	}
}

func isIPv6Endpoint(ep *npb.NetworkEndpoint) bool {
	if ep.GetIpAddress().GetAddressFamily() == npb.AddressFamily_IPV6 {
		return true
	}
	return iputils.IsIPv6(ep.GetIpAddress().GetAddress())
}

func buildServiceSpec(req *Request, ep *npb.NetworkEndpoint) (string, error) {
	authority, err := netendpoint.ToURIAuthority(ep)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s://%s", strings.ToLower(req.TargetService), authority)
	if req.Path != "" {
		fmt.Fprintf(&b, ",path=%s", req.Path)
	}
	if req.Domain != "" {
		fmt.Fprintf(&b, ",domain=%s", req.Domain)
	}
	if req.DB != "" {
		fmt.Fprintf(&b, ",db=%s", req.DB)
	}
	if req.SSL {
		b.WriteString(",ssl")
	}
	return b.String(), nil
}

func validateRequest(req *Request) error {
	if req == nil || len(req.Endpoints) == 0 {
		return ErrMissingTarget
	}
	if strings.TrimSpace(req.TargetService) == "" {
		return ErrInvalidTargetService
	}
	if len(req.Usernames) == 0 || len(req.Passwords) == 0 {
		return ErrMissingCredentials
	}
	return nil
}

func (c *SimpleClient) buildOpts(ctx context.Context, req *Request, outputFile, usersFile, passwordsFile string) ([]string, error) {
	if err := validateRequest(req); err != nil {
		return nil, err
	}

	args := []string{
		"-oN", outputFile,
		c.optTiming(ctx),
		"-U", usersFile,
		"-P", passwordsFile,
	}

	if req.Pairwise {
		args = append(args, "--pairwise")
	}
	if req.QuitCrackingAfterOneFound {
		args = append(args, "-f")
	}

	hasIPv6 := false
	var serviceSpecs []string
	for _, ep := range req.Endpoints {
		if isIPv6Endpoint(ep) {
			hasIPv6 = true
		}
		spec, err := buildServiceSpec(req, ep)
		if err != nil {
			return nil, err
		}
		serviceSpecs = append(serviceSpecs, spec)
	}

	if hasIPv6 {
		args = append(args, "-6")
	}

	args = append(args, serviceSpecs...)
	args = append(args, c.optGlobal()...)

	return args, nil
}

func (c *SimpleClient) optGlobal() []string {
	var globalOpts []string

	var bfCfg *bfpb.BruteForceConfig
	if c.coreConfig != nil {
		bfCfg = c.coreConfig.PluginsConfig().GetBruteforce()
	}
	if maxConcurrency := bfCfg.GetMaxConcurrency(); maxConcurrency > 0 {
		globalOpts = append(globalOpts, fmt.Sprintf("CL=%d", maxConcurrency))
	}
	if qps := bfCfg.GetMaxRequestsPerSecond(); qps > 0 {
		delayMs := max(1, 1000/int(qps))
		globalOpts = append(globalOpts, fmt.Sprintf("cd=%dms", delayMs))
	}

	if maxTime := c.config.GetMaxTime(); maxTime != "" {
		globalOpts = append(globalOpts, "to="+maxTime)
	}

	if len(globalOpts) == 0 {
		return nil
	}
	return []string{"-g", strings.Join(globalOpts, ",")}
}
