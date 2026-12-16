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

// Package httpcrawler provides a simple web crawler.
package httpcrawler

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sync"

	"github.com/google/goonami-scanner/common/clients/httpcrawler/parser"
	"github.com/google/goonami-scanner/common/clients/httpcrawler/scope"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	goohttp "github.com/google/goonami-scanner/core/net/http"
	"golang.org/x/sync/errgroup"
	"google.golang.org/protobuf/proto"

	cpb "github.com/google/goonami-scanner/common/clients/httpcrawler/httpcrawler_client_config_go_proto"
)

var (
	// ErrNoCallback is returned when the crawler is called without a callback function.
	ErrNoCallback = errors.New("a valid callback function is required")

	// ErrCrawlRequest is returned when a crawl request fails.
	ErrCrawlRequest = errors.New("crawl request failed")

	// ErrReadResponseBody is returned when reading the response body fails.
	ErrReadResponseBody = errors.New("failed to read response body")
)

// PageCallback is a function that is called on every page crawled. The response's body MUST NOT be
// used at all. Use the content parameter instead.
type PageCallback func(ctx context.Context, info *PageInfo, resp *http.Response, content []byte) error

// Crawler is the interface for a web crawler.
type Crawler interface {
	Crawl(context.Context, PageCallback, []string) (*CrawlStats, error)
}

// DefaultClientConfig returns the default configuration for the HTTP crawler client.
func DefaultClientConfig() *cpb.HttpCrawlerClientConfig {
	return &cpb.HttpCrawlerClientConfig{}
}

// SimpleCrawler is a simple implementation of the Crawler interface.
type SimpleCrawler struct {
	config               *cpb.HttpCrawlerClientConfig
	coreConfig           *config.Config
	extraExclusionRegexp []*regexp.Regexp
	forbiddenPaths       []*regexp.Regexp
	mut                  sync.Mutex
	sentRequests         int32
}

// PageInfo contains information about the currently crawled page.
type PageInfo struct {
	URL   string
	Depth int32
}

// CrawlStats contains statistics about the crawl.
type CrawlStats struct {
	TotalPagesCrawled int32
}

// NewSimpleCrawler creates a new SimpleCrawler.
func NewSimpleCrawler(ctx context.Context, config *config.Config) *SimpleCrawler {
	ctx = log.ContextForModule(ctx, "client/httpcrawler")
	clientConfig := DefaultClientConfig()
	if config.ClientsConfig().HasHttpCrawler() {
		userCfg := config.ClientsConfig().GetHttpCrawler()
		proto.Merge(clientConfig, userCfg)
	}

	if clientConfig.GetMaxPageSizeBytes() == 0 {
		log.WarnContextf(ctx, "max page size is 0, everything will be dropped")
	}

	var extraExclusions []*regexp.Regexp
	for _, pathExclusion := range clientConfig.GetExclusions() {
		extraExclusions = append(extraExclusions, regexp.MustCompile(pathExclusion))
	}

	forbiddenPaths, err := goohttp.ForbiddenPaths(config)
	if err != nil {
		log.WarnContextf(ctx, "failed to compile global forbidden paths: %v", err)
		forbiddenPaths = extraExclusions
	} else {
		forbiddenPaths = slices.Concat(forbiddenPaths, extraExclusions)
	}

	return &SimpleCrawler{
		config:               clientConfig,
		coreConfig:           config,
		extraExclusionRegexp: extraExclusions,
		forbiddenPaths:       forbiddenPaths,
	}
}

// Crawl starts the crawling process.
func (c *SimpleCrawler) Crawl(ctx context.Context, callback PageCallback, urls []string) (*CrawlStats, error) {
	if callback == nil {
		return nil, ErrNoCallback
	}

	run := &crawlRun{
		queue:    make(chan *PageInfo, 500),
		visited:  make(map[string]bool),
		callback: callback,
	}

	scopes, err := scope.Load(c.config, urls)
	if err != nil {
		return nil, err
	}

	opts := goohttp.DefaultClientOptions()
	opts.ExtraForbiddenPaths = c.extraExclusionRegexp
	opts.AllowRedirect = func(targetURL *url.URL) bool {
		inScope, err := scope.MatchAnyScope(targetURL.String(), scopes)
		return err == nil && inScope
	}
	client, err := goohttp.NewClient(c.coreConfig, opts)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCrawlRequest, err)
	}

	ctx = log.ContextForModule(ctx, "client/httpcrawler")
	run.scopes = scopes
	run.client = client
	for _, url := range urls {
		if err := c.queueForCrawl(ctx, url, 0, run); err != nil {
			return nil, err
		}
	}

	run.StartWatcher()
	group, grpctx := errgroup.WithContext(ctx)
	group.SetLimit(int(c.config.GetMaxConcurrency()))

	for page := range run.Pages() {
		group.Go(func() error {
			return c.crawlPage(grpctx, run, page)
		})
	}

	if err := group.Wait(); err != nil {
		return nil, err
	}

	return &CrawlStats{
		TotalPagesCrawled: run.CountVisited(),
	}, nil
}

func (c *SimpleCrawler) crawlPage(ctx context.Context, run *crawlRun, page *PageInfo) error {
	defer func() { run.PageDone() }()

	if ctx.Err() != nil {
		return ctx.Err()
	}

	req, err := http.NewRequestWithContext(ctx, "GET", page.URL, nil)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrCrawlRequest, err)
	}

	if !c.checkAndIncreaseRequestCount() {
		log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (max requests): %s", page.URL)
		return nil
	}

	resp, err := run.client.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		// Do not consider deadline, EOF, or forbidden-path errors as fatal.
		if errors.Is(err, goohttp.ErrForbiddenPath) {
			log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (forbidden path): %q", page.URL)
			return nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (deadline exceeded): %q", page.URL)
			return nil
		}

		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (EOF): %q", page.URL)
			return nil
		}

		return fmt.Errorf("%w: %v", ErrCrawlRequest, err)
	}

	maxsize := int(c.config.GetMaxPageSizeBytes())
	content, err := goohttp.ReadBody(resp, maxsize)
	resp.Body.Close()
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if errors.Is(err, goohttp.ErrPageTooBig) {
			log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (page too big): %q", page.URL)
			return nil
		}

		if errors.Is(err, context.DeadlineExceeded) {
			log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (deadline exceeded): %q", page.URL)
			return nil
		}

		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (EOF): %q", page.URL)
			return nil
		}

		return fmt.Errorf("%w: %v", ErrReadResponseBody, err)
	}

	if len(content) == 0 {
		log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (empty page): %q", page.URL)
		return nil
	}

	return c.processResponse(ctx, run, page, resp, content)
}

func (c *SimpleCrawler) processResponse(ctx context.Context, run *crawlRun, page *PageInfo, resp *http.Response, content []byte) error {
	if err := run.Callback(ctx, page, resp, content); err != nil {
		return err
	}

	links, err := parser.ExtractLinksFromHTML(page.URL, content)
	if err != nil {
		log.WarnContextf(ctx, "failed to parse links from %q: %v", page.URL, err)
		return nil
	}

	newdepth := page.Depth + 1
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := c.queueForCrawl(ctx, link, newdepth, run); err != nil {
			return err
		}
	}

	return nil
}

// queueForCrawl performs the necessary checks and queue a page for later crawling.
func (c *SimpleCrawler) queueForCrawl(ctx context.Context, url string, depth int32, run *crawlRun) error {
	if depth > c.config.GetMaxDepth() {
		log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (max depth): %q", url)
		return nil
	}

	inScope, err := scope.MatchAnyScope(url, run.scopes)
	if err != nil {
		return err
	}

	if !inScope {
		log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (scope): %q", url)
		return nil
	}

	if c.isExcluded(url) {
		log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (excluded): %q", url)
		return nil
	}

	if run.AlreadyVisited(url) {
		log.DebugContextf(ctx, log.DebugLevelRequest, "skipping (already visited): %q", url)
		return nil
	}
	run.AddToVisited(url)

	run.QueuePage(url, depth)
	return nil
}

func (c *SimpleCrawler) isExcluded(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return goohttp.IsURLPathForbidden(u, c.forbiddenPaths)
}

func (c *SimpleCrawler) checkAndIncreaseRequestCount() bool {
	c.mut.Lock()
	defer c.mut.Unlock()
	newcount := c.sentRequests + 1

	if newcount > c.config.GetMaxRequests() {
		return false
	}

	c.sentRequests++
	return true
}
