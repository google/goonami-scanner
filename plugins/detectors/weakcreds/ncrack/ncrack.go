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

// Package ncrack implements weak credentials detectors ("dt/wk/ncrack/<service>") backed by the
// ncrack client and Goonami's brute-force framework, migrating Tsunami's NcrackCredentialTester.
package ncrack

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/google/goonami-scanner/common/bruteforce"
	ncrackclient "github.com/google/goonami-scanner/common/clients/ncrack"
	"github.com/google/goonami-scanner/common/credentialstore"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
	vpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

const (
	// ModulePrefix is the prefix used for all per-service ncrack detector module names.
	ModulePrefix = "dt/wk/ncrack/"
)

var (
	// ErrUnsupportedService is returned when an unknown ncrack target service is requested.
	ErrUnsupportedService = errors.New("unsupported ncrack target service")

	// ErrNilClient is returned when a nil ncrack.Client is passed to NewHandlerWithClient.
	ErrNilClient = errors.New("ncrack client must not be nil")
)

// ServiceSpec defines an ncrack target service, the network service names that map to it, and its
// service-specific default credentials.
type ServiceSpec struct {
	// TargetService is the canonical ncrack service module name (e.g., "ssh", "ftp", "wordpress").
	TargetService string
	// NetworkServiceNames are the lowercase network/web service names accepted for this target.
	NetworkServiceNames []string
	// DefaultCredentials are the service-specific default credentials from Tsunami's
	// service_default_credentials.textproto.
	DefaultCredentials []bruteforce.Credential
}

var supportedServices = []ServiceSpec{
	{
		TargetService:       "cassandra",
		NetworkServiceNames: []string{"cassandra"},
		DefaultCredentials: []bruteforce.Credential{
			{Username: "cassandra", Password: "cassandra"},
		},
	},
	{
		TargetService:       "cvs",
		NetworkServiceNames: []string{"cvspserver", "cvs"},
	},
	{
		TargetService:       "dicom",
		NetworkServiceNames: []string{"dicom"},
	},
	{
		TargetService:       "ftp",
		NetworkServiceNames: []string{"ftp"},
	},
	{
		TargetService:       "imap",
		NetworkServiceNames: []string{"imap"},
	},
	{
		TargetService:       "mongodb",
		NetworkServiceNames: []string{"mongod", "mongodb"},
		DefaultCredentials: []bruteforce.Credential{
			{Username: "myUserAdmin", Password: ""},
		},
	},
	{
		TargetService:       "mqtt",
		NetworkServiceNames: []string{"mqtt"},
	},
	{
		TargetService:       "mssql",
		NetworkServiceNames: []string{"ms-sql-s", "mssql"},
		DefaultCredentials: []bruteforce.Credential{
			{Username: "sa", Password: ""},
		},
	},
	{
		TargetService:       "pop3",
		NetworkServiceNames: []string{"pop3"},
	},
	{
		TargetService:       "redis",
		NetworkServiceNames: []string{"redis"},
		DefaultCredentials: []bruteforce.Credential{
			{Username: "default", Password: ""},
		},
	},
	{
		TargetService:       "sip",
		NetworkServiceNames: []string{"sip"},
	},
	{
		TargetService:       "smb",
		NetworkServiceNames: []string{"netbios-ssn", "smb"},
	},
	{
		TargetService:       "smb2",
		NetworkServiceNames: []string{"microsoft-ds", "smb2"},
	},
	{
		TargetService:       "ssh",
		NetworkServiceNames: []string{"ssh"},
	},
	{
		TargetService:       "telnet",
		NetworkServiceNames: []string{"telnet"},
	},
	{
		TargetService:       "vnc",
		NetworkServiceNames: []string{"vnc"},
	},
	{
		TargetService:       "winrm",
		NetworkServiceNames: []string{"winrm"},
	},
	{
		TargetService:       "wordpress",
		NetworkServiceNames: []string{"wordpress"},
		DefaultCredentials: []bruteforce.Credential{
			{Username: "admin", Password: "password"},
		},
	},
}

func init() {
	for _, spec := range supportedServices {
		targetService := spec.TargetService
		module.RegisterDetector(ModuleNameForService(targetService), func(ctx context.Context, cfg *config.Config) (module.VulnDetector, error) {
			return NewForService(ctx, cfg, targetService)
		})
	}
}

// SupportedServices returns a copy of all supported ncrack target service specifications.
func SupportedServices() []ServiceSpec {
	out := make([]ServiceSpec, len(supportedServices))
	for i, spec := range supportedServices {
		out[i] = ServiceSpec{
			TargetService:       spec.TargetService,
			NetworkServiceNames: slices.Clone(spec.NetworkServiceNames),
			DefaultCredentials:  slices.Clone(spec.DefaultCredentials),
		}
	}
	return out
}

// LookupService finds the ServiceSpec matching targetOrNetworkService by canonical ncrack module
// name or network service name (case-insensitive).
func LookupService(targetOrNetworkService string) (ServiceSpec, bool) {
	needle := strings.ToLower(strings.TrimSpace(targetOrNetworkService))
	if needle == "" {
		return ServiceSpec{}, false
	}
	for _, spec := range supportedServices {
		if spec.TargetService == needle || slices.Contains(spec.NetworkServiceNames, needle) {
			return ServiceSpec{
				TargetService:       spec.TargetService,
				NetworkServiceNames: slices.Clone(spec.NetworkServiceNames),
				DefaultCredentials:  slices.Clone(spec.DefaultCredentials),
			}, true
		}
	}
	return ServiceSpec{}, false
}

// ModuleNameForService returns the detector module name for the given ncrack target service
// (e.g., "dt/wk/ncrack/ssh").
func ModuleNameForService(targetService string) string {
	return ModulePrefix + strings.ToLower(strings.TrimSpace(targetService))
}

// BaseVulnerability returns the base vulnerability metadata for weak credentials on targetService.
func BaseVulnerability(targetService string) *vpb.Vulnerability {
	lower := strings.ToLower(strings.TrimSpace(targetService))
	upper := strings.ToUpper(lower)
	return vpb.Vulnerability_builder{
		MainId: vpb.VulnerabilityId_builder{
			Publisher: "GOOGLE",
			Value:     "WEAK_CREDENTIALS_FOR_" + upper,
		}.Build(),
		Severity:       vpb.Severity_CRITICAL,
		Title:          fmt.Sprintf("Weak '%s' service credential", lower),
		Description:    fmt.Sprintf("Well known or weak credentials are detected for '%s' service.", lower),
		Recommendation: "Change the password of all affected users to a strong one.",
	}.Build()
}

// Handler implements bruteforce.BatchHandler and bruteforce.Worker for a single ncrack target
// service.
type Handler struct {
	client      ncrackclient.Client
	spec        ServiceSpec
	stopAtFirst bool
}

// NewHandler creates a new ncrack brute-force handler for targetService using the given config.
func NewHandler(cfg *config.Config, targetService string) (*Handler, error) {
	if cfg == nil {
		return nil, bruteforce.ErrConfigNil
	}
	h, err := NewHandlerWithClient(ncrackclient.New(cfg), targetService)
	if err != nil {
		return nil, err
	}
	h.stopAtFirst = cfg.PluginsConfig().GetBruteforce().GetStopAtFirstValidCredentials()
	return h, nil
}

// NewHandlerWithClient creates a new ncrack brute-force handler for targetService using a custom
// ncrack.Client (such as fakencrack.Client in unit tests).
func NewHandlerWithClient(client ncrackclient.Client, targetService string) (*Handler, error) {
	if client == nil {
		return nil, ErrNilClient
	}
	spec, ok := LookupService(targetService)
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedService, targetService)
	}
	return &Handler{
		client:      client,
		spec:        spec,
		stopAtFirst: true,
	}, nil
}

// NewForService creates a new weak credentials detector for targetService with default options.
func NewForService(ctx context.Context, cfg *config.Config, targetService string) (module.VulnDetector, error) {
	return NewForServiceWithOptions(ctx, cfg, targetService, nil)
}

// NewForServiceWithOptions creates a new weak credentials detector for targetService with custom
// brute-force options.
func NewForServiceWithOptions(ctx context.Context, cfg *config.Config, targetService string, opts *bruteforce.Options) (*bruteforce.Detector, error) {
	handler, err := NewHandler(cfg, targetService)
	if err != nil {
		return nil, err
	}
	return NewWithHandler(ctx, cfg, handler, opts)
}

// NewWithHandler creates a new brute-force detector from an existing Handler and optional Options.
func NewWithHandler(ctx context.Context, cfg *config.Config, handler *Handler, opts *bruteforce.Options) (*bruteforce.Detector, error) {
	if cfg == nil {
		return nil, bruteforce.ErrConfigNil
	}
	if handler == nil {
		return nil, bruteforce.ErrHandlerNil
	}
	if opts == nil {
		store, err := defaultCredentialStore()
		if err != nil {
			return nil, err
		}
		opts = &bruteforce.Options{
			CredentialStore:    store,
			DefaultCredentials: slices.Clone(handler.spec.DefaultCredentials),
		}
	}
	return bruteforce.New(ctx, cfg, handler, opts)
}

func defaultCredentialStore() (*credentialstore.CredentialStore, error) {
	store, err := credentialstore.NewWithDefaults()
	if err != nil {
		return nil, err
	}
	for _, user := range store.Usernames() {
		if err := store.PrependPasswordForUser(user, ""); err != nil {
			return nil, err
		}
	}
	return store, nil
}

// Name returns the unique module name of the detector (e.g., "dt/wk/ncrack/ssh").
func (h *Handler) Name() string {
	return ModuleNameForService(h.spec.TargetService)
}

// Vulnerability returns the base vulnerability metadata reported when weak credentials are found.
func (h *Handler) Vulnerability() *vpb.Vulnerability {
	return BaseVulnerability(h.spec.TargetService)
}

// Fingerprint determines whether service matches this handler's ncrack target service and is not
// excluded by configuration.
func (h *Handler) Fingerprint(ctx context.Context, service *nspb.NetworkService) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if tp := service.GetTransportProtocol(); tp != npb.TransportProtocol_TCP && tp != npb.TransportProtocol_TRANSPORT_PROTOCOL_UNSPECIFIED {
		return false, nil
	}
	if h.client.IsTargetServiceExcluded(h.spec.TargetService) {
		return false, nil
	}

	svcName := resolveServiceName(service)
	if !slices.Contains(h.spec.NetworkServiceNames, svcName) {
		return false, nil
	}

	if _, err := netendpoint.ToURIAuthority(service.GetNetworkEndpoint()); err != nil {
		return false, err
	}
	return true, nil
}

func resolveServiceName(service *nspb.NetworkService) string {
	if netservice.IsWebService(service) {
		if webSw := service.GetServiceContext().GetWebServiceContext().GetSoftware().GetName(); webSw != "" {
			return strings.ToLower(webSw)
		}
		if sw := service.GetSoftware().GetName(); sw != "" {
			return strings.ToLower(sw)
		}
		return strings.ToLower(service.GetServiceName())
	}
	if name := service.GetServiceName(); name != "" {
		return strings.ToLower(name)
	}
	if sw := service.GetSoftware().GetName(); sw != "" {
		return strings.ToLower(sw)
	}
	return ""
}

// NewWorker returns a bruteforce.Worker for testing credentials via ncrack.
func (h *Handler) NewWorker() bruteforce.Worker {
	return h
}

// TestCredentials tests a batch of candidate credentials against the target service in a single
// ncrack invocation using deduplicated username and password lists.
func (h *Handler) TestCredentials(ctx context.Context, service *nspb.NetworkService, creds []bruteforce.Credential) ([]bruteforce.Credential, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(creds) == 0 {
		return nil, nil
	}
	if _, err := netendpoint.ToURIAuthority(service.GetNetworkEndpoint()); err != nil {
		return nil, err
	}

	var usernames, passwords []string
	seenUsers := make(map[string]bool, len(creds))
	seenPasswords := make(map[string]bool, len(creds))
	for _, cred := range creds {
		if !seenUsers[cred.Username] {
			seenUsers[cred.Username] = true
			usernames = append(usernames, cred.Username)
		}
		if !seenPasswords[cred.Password] {
			seenPasswords[cred.Password] = true
			passwords = append(passwords, cred.Password)
		}
	}

	out, err := h.client.Run(ctx, &ncrackclient.Request{
		Endpoints:                 []*npb.NetworkEndpoint{service.GetNetworkEndpoint()},
		TargetService:             h.spec.TargetService,
		Usernames:                 usernames,
		Passwords:                 passwords,
		QuitCrackingAfterOneFound: h.stopAtFirst,
		SSL:                       netservice.HasTLS(service),
	})
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if out == nil {
		return nil, nil
	}

	var valid []bruteforce.Credential
	for _, dc := range out.DiscoveredCredentials {
		valid = append(valid, bruteforce.Credential{
			Username: dc.Username,
			Password: dc.Password,
		})
	}
	return valid, nil
}

// TestCredential tests a single username/password pair against the target service using ncrack.
func (h *Handler) TestCredential(ctx context.Context, service *nspb.NetworkService, cred bruteforce.Credential) (bool, error) {
	valid, err := h.TestCredentials(ctx, service, []bruteforce.Credential{cred})
	if err != nil {
		return false, err
	}
	for _, dc := range valid {
		if dc.Username == cred.Username && dc.Password == cred.Password {
			return true, nil
		}
	}
	return false, nil
}

// Close releases any resources held by the worker.
func (h *Handler) Close() error {
	return nil
}
