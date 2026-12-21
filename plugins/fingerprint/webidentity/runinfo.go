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

package webidentity

import (
	"cmp"
	"net/http"
	"slices"
	"sync"

	"github.com/google/goonami-scanner/common/clients/httpcrawler"
	"github.com/google/goonami-scanner/core/net/crawl"
)

// runInfo contains internal state for a single run of the fingerprinting module.
type runInfo struct {
	mut          sync.Mutex
	crawlResults map[string]*crawl.Result
}

// AddVisited records a visited page and its content hash in the crawl results.
func (r *runInfo) AddVisited(info *httpcrawler.PageInfo, resp *http.Response, content []byte) {
	r.mut.Lock()
	defer r.mut.Unlock()

	r.crawlResults[info.URL] = crawl.New(crawl.Options{
		URL:          info.URL,
		Depth:        info.Depth,
		ResponseCode: int32(resp.StatusCode),
		Content:      content,
		ContentType:  crawl.ContentTypeHash,
	})
}

// HasCrawlResult reports whether a crawl result exists for the given URL.
func (r *runInfo) HasCrawlResult(url string) bool {
	r.mut.Lock()
	defer r.mut.Unlock()

	_, ok := r.crawlResults[url]
	return ok
}

// CrawlResults returns all recorded crawl results sorted by target URL.
func (r *runInfo) CrawlResults() []*crawl.Result {
	r.mut.Lock()
	defer r.mut.Unlock()

	crawlResults := make([]*crawl.Result, 0, len(r.crawlResults))
	for _, result := range r.crawlResults {
		crawlResults = append(crawlResults, result)
	}
	slices.SortFunc(crawlResults, func(a, b *crawl.Result) int {
		return cmp.Compare(a.URL(), b.URL())
	})

	return crawlResults
}
