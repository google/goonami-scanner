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

// Package simpleclient provides a simple HTTP client.
package simpleclient

import (
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"time"

	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/metrics"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"golang.org/x/time/rate"
)

func init() {
	goohttp.Register("simpleclient", newClient)
}

var (
	// ErrConfigNil is returned when the configuration is nil.
	ErrConfigNil = errors.New("config is nil")

	// ErrTooManyRedirects is returned when a request exceeds the maximum number of redirects.
	ErrTooManyRedirects = errors.New("stopped after too many redirects")

	// Shared connection-pooled transports reused across SimpleClient instances to prevent
	// per-client transport/socket/goroutine leaks while preserving per-client TLS verification.
	sharedInsecureTransport = newTransport(false)
	sharedVerifiedTransport = newTransport(true)
)

func newTransport(enforceTLSVerification bool) *http.Transport {
	return &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 10,
		IdleConnTimeout:     30 * time.Second,
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: !enforceTLSVerification,
		},
	}
}

// SimpleClient is a simple HTTP client that uses the standard library client and a rate limiter.
type SimpleClient struct {
	client  *http.Client
	limiter *rate.Limiter
}

// New creates a new SimpleClient.
func New(cfg *config.Config, options *goohttp.ClientOptions) (*SimpleClient, error) {
	if cfg == nil {
		return nil, ErrConfigNil
	}

	if options == nil {
		options = goohttp.DefaultClientOptions()
	}

	qps := cfg.GlobalConfig().GetPerformance().GetMaxHttpRequestsPerSecond()
	limiter := rate.NewLimiter(rate.Limit(qps), int(qps))

	// note that if the limit if infinity, a burst value of 0 is ignored.
	if qps == 0 {
		limiter.SetLimit(rate.Inf)
	}

	transport := sharedInsecureTransport
	if options.EnforceTLSCertVerification {
		transport = sharedVerifiedTransport
	}

	client := &http.Client{
		Timeout:   cfg.TimeoutPerRequest(),
		Transport: transport,
	}

	if options.StoreCookies {
		jar, err := cookiejar.New(nil)
		if err != nil {
			return nil, err
		}
		client.Jar = jar
	}

	maxRedirects := int(cfg.GlobalConfig().GetPerformance().GetMaxHttpRedirects())
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !options.IsRedirectAllowed(req.URL) {
			return http.ErrUseLastResponse
		}

		if len(via) >= maxRedirects {
			metrics.BudgetExhausted.Add(req.Context(), 1,
				metrics.Module("simpleclient"),
				metrics.LimitName(metrics.LimitMaxHTTPRedirects))
			return ErrTooManyRedirects
		}

		return nil
	}

	return &SimpleClient{
		client:  client,
		limiter: limiter,
	}, nil
}

// Do sends an HTTP request and returns an HTTP response in case of success.
func (c *SimpleClient) Do(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if err := c.limiter.Wait(ctx); err != nil {
		return nil, err
	}

	resp, err := c.client.Do(req)
	if err != nil {
		log.DebugContextf(ctx, log.DebugLevelRequest, "%s %q error: %v", req.Method, req.URL.Path, err)
		return resp, err
	}

	// On 101 Switching Protocols, net/http hands raw socket ownership to resp.Body and stops enforcing
	// Client.Timeout and req.Context() (while Client.Timeout wraps resp.Body in cancelTimerBody,
	// masking io.Writer). Close it immediately because SimpleClient only supports HTTP request/response.
	if resp.StatusCode == http.StatusSwitchingProtocols {
		resp.Body.Close()
		resp.Body = http.NoBody
	}

	log.DebugContextf(ctx, log.DebugLevelRequest, "%s %q status:%d", req.Method, req.URL.Path, resp.StatusCode)
	return resp, nil
}

func newClient(cfg *config.Config, options *goohttp.ClientOptions) (goohttp.Client, error) {
	return New(cfg, options)
}
