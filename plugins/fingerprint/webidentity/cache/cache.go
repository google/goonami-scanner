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

// Package cache provides an in-memory HTTP response cache with request coalescing for web fingerprinting.
package cache

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"

	goohttp "github.com/google/goonami-scanner/core/net/http"
	"golang.org/x/sync/singleflight"
)

const (
	// defaultMaxBodyBytes is the maximum number of bytes read from an active HTTP response (10 MB).
	defaultMaxBodyBytes = 10 * 1024 * 1024
)

var (
	// ErrNilRequest is returned when attempting to fetch with a nil HTTP request.
	ErrNilRequest = errors.New("http request cannot be nil")
	// ErrNoClient is returned when attempting to fetch without an HTTP client configured.
	ErrNoClient = errors.New("no http client configured for cache fetch")
)

// HTTPDoer executes HTTP requests.
type HTTPDoer interface {
	Do(req *http.Request) (*http.Response, error)
}

// Cache provides thread-safe in-memory caching and singleflight request coalescing.
type Cache struct {
	mu           sync.RWMutex
	entries      map[string]*CachedResponse
	failed       map[string]error
	order        []*CachedResponse
	client       HTTPDoer
	group        singleflight.Group
	maxBodyBytes int64
}

// Option configures a Cache instance.
type Option func(*Cache)

// WithMaxBodyBytes sets the maximum body size read during active fetches.
func WithMaxBodyBytes(max int64) Option {
	return func(c *Cache) {
		if max > 0 {
			c.maxBodyBytes = max
		}
	}
}

// New creates a new Cache with the given HTTP client and options.
func New(client HTTPDoer, opts ...Option) *Cache {
	c := &Cache{
		entries:      make(map[string]*CachedResponse),
		failed:       make(map[string]error),
		client:       client,
		maxBodyBytes: defaultMaxBodyBytes,
	}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// Put adds or updates a response in the cache.
func (c *Cache) Put(method, rawURL string, resp *http.Response, body []byte) *CachedResponse {
	key := normalizeKey(method, rawURL)
	parsedURL, _ := url.Parse(rawURL)

	statusCode := 200
	status := "200 OK"
	var header http.Header
	if resp != nil {
		statusCode = resp.StatusCode
		status = resp.Status
		header = resp.Header.Clone()
	} else {
		header = make(http.Header)
	}

	entry := &CachedResponse{
		StatusCode: statusCode,
		Status:     status,
		Header:     header,
		Body:       bytes.Clone(body),
		URL:        parsedURL,
		Method:     strings.ToUpper(method),
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.failed, key)
	if prev, exists := c.entries[key]; exists {
		if idx := slices.Index(c.order, prev); idx >= 0 {
			c.order[idx] = entry
		}
	} else {
		c.order = append(c.order, entry)
	}
	c.entries[key] = entry
	return entry
}

// Get looks up a cached response by method and URL.
func (c *Cache) Get(method, rawURL string) (*CachedResponse, bool) {
	key := normalizeKey(method, rawURL)
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, ok := c.entries[key]
	return entry, ok
}

// All returns a slice of all cached responses in insertion order.
func (c *Cache) All() []*CachedResponse {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return slices.Clone(c.order)
}

func (c *Cache) lookup(key string) (*CachedResponse, bool, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if entry, ok := c.entries[key]; ok {
		return entry, true, nil
	}
	if err, ok := c.failed[key]; ok {
		return nil, true, err
	}
	return nil, false, nil
}

func (c *Cache) recordFailure(key string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists {
		c.failed[key] = err
	}
}

// Fetch retrieves a response from cache or issues an HTTP request using singleflight coalescing.
// Failed fetches (except caller context cancellations) are negative-cached for the lifetime of the
// Cache so subsequent workflows probing the same failing or stalling URL do not repeatedly block.
func (c *Cache) Fetch(ctx context.Context, req *http.Request) (*CachedResponse, error) {
	if req == nil || req.URL == nil {
		return nil, ErrNilRequest
	}
	method := req.Method
	if method == "" {
		method = "GET"
	}
	rawURL := req.URL.String()
	key := normalizeKey(method, rawURL)

	if entry, ok, err := c.lookup(key); ok {
		return entry, err
	}

	if c.client == nil {
		return nil, ErrNoClient
	}

	res, err, _ := c.group.Do(key, func() (any, error) {
		// Double check after acquiring singleflight lock.
		if entry, ok, err := c.lookup(key); ok {
			return entry, err
		}

		reqWithCtx := req.WithContext(ctx)
		resp, err := c.client.Do(reqWithCtx)
		if err != nil {
			if ctx.Err() == nil {
				c.recordFailure(key, err)
			}
			return nil, err
		}
		defer resp.Body.Close()

		body, err := goohttp.ReadBody(resp, int(min(c.maxBodyBytes, int64(math.MaxInt))))
		if err != nil && !errors.Is(err, goohttp.ErrPageTooBig) {
			readErr := fmt.Errorf("reading response body: %w", err)
			if ctx.Err() == nil {
				c.recordFailure(key, readErr)
			}
			return nil, readErr
		}

		return c.Put(method, rawURL, resp, body), nil
	})

	if err != nil {
		return nil, err
	}
	return res.(*CachedResponse), nil
}

func normalizeKey(method, rawURL string) string {
	if method == "" {
		method = "GET"
	}
	method = strings.ToUpper(method)
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return method + " " + rawURL
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	parsed.Host = strings.ToLower(parsed.Host)
	return method + " " + parsed.String()
}
