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

// Package http abstracts away HTTP clients so that they can be switched transparently.
package http

import (
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sync"

	"github.com/google/goonami-scanner/core/config"
)

var (
	// ErrPageTooBig is returned when the response body is larger than the maximum size.
	ErrPageTooBig = errors.New("page is too big")

	registryMut sync.RWMutex
	registry    = make(map[string]CreateHTTPClientFn)

	sharedClientMu         sync.Mutex
	sharedClientCfg        *config.Config
	sharedBaseClient       Client
	sharedClient           Client
	sharedNoRedirectClient Client
)

// Client is the interface for HTTP clients.
type Client interface {
	Do(req *http.Request) (*http.Response, error)
}

// CreateHTTPClientFn is a function that creates a new HTTP Client.
type CreateHTTPClientFn func(*config.Config, *ClientOptions) (Client, error)

// Register registers a new HTTP client factory.
func Register(name string, factory CreateHTTPClientFn) {
	registryMut.Lock()
	defer registryMut.Unlock()
	registry[name] = factory
}

// NewClient returns an HTTP Client configured by the global configuration.
// If the configured client is not registered, it returns an error.
//
// The returned client is instrumented.
func NewClient(cfg *config.Config, options *ClientOptions) (Client, error) {
	base, forbidden, err := newBaseClient(cfg, options)
	if err != nil {
		return nil, err
	}
	if options != nil && options.AllowForbiddenPaths {
		return base, nil
	}
	return &filteredClient{
		wrapped:   base,
		forbidden: forbidden,
	}, nil
}

func newBaseClient(cfg *config.Config, options *ClientOptions) (Client, []*regexp.Regexp, error) {
	if cfg == nil {
		return nil, nil, errors.New("config is nil")
	}

	name := CurrentClientName(cfg)
	registryMut.RLock()
	factory, exists := registry[name]
	registryMut.RUnlock()

	if !exists {
		return nil, nil, fmt.Errorf("http client %q is not registered", name)
	}

	effectiveOpts := DefaultClientOptions()
	if options != nil {
		copied := *options
		effectiveOpts = &copied
	}

	forbidden, err := ForbiddenPaths(cfg)
	if err != nil {
		return nil, nil, err
	}
	effectiveOpts.ForbiddenPaths = slices.Concat(forbidden, effectiveOpts.ExtraForbiddenPaths)
	effectiveOpts.ExtraForbiddenPaths = nil

	client, err := factory(cfg, effectiveOpts)
	if err != nil {
		return nil, nil, err
	}

	var out Client = &metricsClient{wrapped: client}
	if effectiveOpts.RetryOnRateLimit {
		out = &retriableClient{
			wrapped: out,
			cfg:     cfg,
		}
	}

	return out, effectiveOpts.ForbiddenPaths, nil
}

type filteredClient struct {
	wrapped   Client
	forbidden []*regexp.Regexp
}

func (c *filteredClient) Do(req *http.Request) (*http.Response, error) {
	if req != nil && IsURLPathForbidden(req.URL, c.forbidden) {
		return nil, fmt.Errorf("%w: %s", ErrForbiddenPath, req.URL.Path)
	}
	return c.wrapped.Do(req)
}

// InitSharedClient initializes the shared HTTP Client from cfg and returns any initialization
// error without panicking.
func InitSharedClient(cfg *config.Config) error {
	sharedClientMu.Lock()
	defer sharedClientMu.Unlock()
	return initSharedClientLocked(cfg)
}

func initSharedClientLocked(cfg *config.Config) error {
	if sharedClientCfg != cfg {
		resetSharedClientsLocked()
	}
	if sharedClient != nil {
		return nil
	}
	base, forbidden, err := newBaseClient(cfg, DefaultClientOptions())
	if err != nil {
		return err
	}
	sharedClientCfg = cfg
	sharedBaseClient = base
	sharedClient = &filteredClient{
		wrapped:   base,
		forbidden: forbidden,
	}
	return nil
}

// SharedClient returns a shared HTTP Client configured by the global configuration with default
// options.
// If there is any issue creating the client, Goonami panics.
func SharedClient(cfg *config.Config) Client {
	sharedClientMu.Lock()
	defer sharedClientMu.Unlock()
	if err := initSharedClientLocked(cfg); err != nil {
		panic(fmt.Sprintf("failed to create shared HTTP client: %v", err))
	}
	return sharedClient
}

// SharedClientAllowingForbiddenPaths returns a shared HTTP Client with AllowForbiddenPaths enabled
// for direct Do requests while keeping ForbiddenPaths enforced on HTTP redirects.
func SharedClientAllowingForbiddenPaths(cfg *config.Config, disableFollowRedirects bool) (Client, error) {
	sharedClientMu.Lock()
	defer sharedClientMu.Unlock()
	if sharedClientCfg != cfg {
		resetSharedClientsLocked()
	}
	if !disableFollowRedirects {
		if err := initSharedClientLocked(cfg); err != nil {
			return nil, err
		}
		return sharedBaseClient, nil
	}
	if sharedNoRedirectClient == nil {
		opts := DefaultClientOptions()
		opts.AllowForbiddenPaths = true
		opts.DisableFollowRedirects = true
		client, err := NewClient(cfg, opts)
		if err != nil {
			return nil, err
		}
		sharedClientCfg = cfg
		sharedNoRedirectClient = client
	}
	return sharedNoRedirectClient, nil
}

// ResetSharedClient resets the shared HTTP client so that the next call to SharedClient
// re-initializes it with the provided configuration.
func ResetSharedClient() {
	sharedClientMu.Lock()
	defer sharedClientMu.Unlock()
	resetSharedClientsLocked()
}

func resetSharedClientsLocked() {
	sharedClientCfg = nil
	sharedBaseClient = nil
	sharedClient = nil
	sharedNoRedirectClient = nil
}

// CurrentClientName returns the name of the current HTTP client.
func CurrentClientName(cfg *config.Config) string {
	return cfg.GlobalConfig().GetHttp().GetClient()
}
