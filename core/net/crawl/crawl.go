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

// Package crawl provides immutable, concurrency-safe wrappers over Tsunami web crawl protos.
package crawl

import (
	"bytes"
	"strings"

	"google.golang.org/protobuf/proto"

	wcpb "github.com/google/tsunami-security-scanner/proto/go/web_crawl_go_proto"
)

// ContentType classifies the payload stored in a Result.
type ContentType int

const (
	// ContentTypeUnspecified indicates an unspecified crawl content type.
	ContentTypeUnspecified ContentType = iota
	// ContentTypeHash indicates that Content stores a hash of the response body.
	ContentTypeHash
	// ContentTypeRaw indicates that Content stores the raw response body bytes.
	ContentTypeRaw
)

// String returns the canonical proto enum name for the crawl content type.
func (t ContentType) String() string {
	switch t {
	case ContentTypeHash:
		return "CONTENT_TYPE_HASH"
	case ContentTypeRaw:
		return "CONTENT_TYPE_RAW"
	default:
		return "CONTENT_TYPE_UNSPECIFIED"
	}
}

// ToProto converts ContentType into Tsunami's CrawlContentType enum.
func (t ContentType) ToProto() wcpb.CrawlContentType {
	switch t {
	case ContentTypeHash:
		return wcpb.CrawlContentType_CONTENT_TYPE_HASH
	case ContentTypeRaw:
		return wcpb.CrawlContentType_CONTENT_TYPE_RAW
	default:
		return wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED
	}
}

// ContentTypeFromProto converts Tsunami's CrawlContentType enum into ContentType.
func ContentTypeFromProto(t wcpb.CrawlContentType) ContentType {
	switch t {
	case wcpb.CrawlContentType_CONTENT_TYPE_HASH:
		return ContentTypeHash
	case wcpb.CrawlContentType_CONTENT_TYPE_RAW:
		return ContentTypeRaw
	default:
		return ContentTypeUnspecified
	}
}

// HTTPHeader represents a single response header recorded on a crawled resource.
type HTTPHeader struct {
	// Key is the header field name.
	Key string
	// Value is the header field value.
	Value string
}

// Options configures a newly constructed crawl Result.
type Options struct {
	// URL is the crawled target URL.
	URL string
	// Depth is the crawl depth at which the resource was discovered.
	Depth int32
	// ResponseCode is the HTTP status code returned by the target.
	ResponseCode int32
	// Content holds the recorded response body or content hash bytes.
	Content []byte
	// HTTPContentType is the MIME/Content-Type string reported for the response.
	HTTPContentType string
	// Headers lists HTTP response headers captured for the crawled resource.
	Headers []HTTPHeader
	// ContentType classifies whether Content is raw bytes or a hash.
	ContentType ContentType
}

// Result wraps a Tsunami CrawlResult proto as an immutable value for safe
// concurrent access across fingerprinters and detectors.
type Result struct {
	proto *wcpb.CrawlResult
}

// New constructs an immutable Result from opts.
func New(opts Options) *Result {
	b := wcpb.CrawlResult_builder{}
	if opts.URL != "" {
		b.CrawlTarget = wcpb.CrawlTarget_builder{
			Url: opts.URL,
		}.Build()
	}
	if opts.Depth != 0 {
		b.CrawlDepth = opts.Depth
	}
	if opts.ResponseCode != 0 {
		b.ResponseCode = opts.ResponseCode
	}
	if opts.HTTPContentType != "" {
		b.ContentType = opts.HTTPContentType
	}
	if opts.Content != nil {
		b.Content = bytes.Clone(opts.Content)
	}
	if len(opts.Headers) > 0 {
		headers := make([]*wcpb.HttpHeader, 0, len(opts.Headers))
		for _, h := range opts.Headers {
			headers = append(headers, wcpb.HttpHeader_builder{
				Key:   h.Key,
				Value: h.Value,
			}.Build())
		}
		b.ResponseHeaders = headers
	}
	if ct := opts.ContentType.ToProto(); ct != wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED {
		b.CrawlContentType = ct
	}
	return &Result{proto: b.Build()}
}

// FromProto wraps a cloned Tsunami CrawlResult proto. Returns nil if p is nil.
func FromProto(p *wcpb.CrawlResult) *Result {
	if p == nil {
		return nil
	}
	return &Result{proto: proto.CloneOf(p)}
}

// Clone returns an independent deep copy of the crawl result, or nil if the receiver is nil.
func (r *Result) Clone() *Result {
	if r == nil {
		return nil
	}
	return &Result{proto: proto.CloneOf(r.proto)}
}

// Proto returns a deep copy of the underlying Tsunami CrawlResult proto, or nil if the receiver is nil.
func (r *Result) Proto() *wcpb.CrawlResult {
	if r == nil {
		return nil
	}
	return proto.CloneOf(r.proto)
}

// Equal reports whether r and other represent equivalent crawl results.
func (r *Result) Equal(other *Result) bool {
	if r == nil || other == nil {
		return r == other
	}
	return proto.Equal(r.proto, other.proto)
}

// URL returns the crawled target URL, or "" if unset or nil.
func (r *Result) URL() string {
	if r == nil {
		return ""
	}
	return r.proto.GetCrawlTarget().GetUrl()
}

// Depth returns the crawl depth, or 0 if unset or nil.
func (r *Result) Depth() int32 {
	if r == nil {
		return 0
	}
	return r.proto.GetCrawlDepth()
}

// ResponseCode returns the HTTP status code, or 0 if unset or nil.
func (r *Result) ResponseCode() int32 {
	if r == nil {
		return 0
	}
	return r.proto.GetResponseCode()
}

// HTTPContentType returns the response Content-Type value, or "" if unset or nil.
func (r *Result) HTTPContentType() string {
	if r == nil {
		return ""
	}
	return r.proto.GetContentType()
}

// Content returns a copy of the recorded response content bytes, or nil if unset or nil.
func (r *Result) Content() []byte {
	if r == nil {
		return nil
	}
	return bytes.Clone(r.proto.GetContent())
}

// ContentType returns whether Content holds raw bytes or a hash.
func (r *Result) ContentType() ContentType {
	if r == nil {
		return ContentTypeUnspecified
	}
	return ContentTypeFromProto(r.proto.GetCrawlContentType())
}

// Headers returns a copy of the response headers slice, or nil if empty or nil.
func (r *Result) Headers() []HTTPHeader {
	if r == nil {
		return nil
	}
	protos := r.proto.GetResponseHeaders()
	if len(protos) == 0 {
		return nil
	}
	out := make([]HTTPHeader, 0, len(protos))
	for _, h := range protos {
		out = append(out, HTTPHeader{
			Key:   h.GetKey(),
			Value: h.GetValue(),
		})
	}
	return out
}

// Header performs a case-insensitive lookup for the first matching response header.
func (r *Result) Header(name string) (string, bool) {
	if r == nil {
		return "", false
	}
	for _, h := range r.proto.GetResponseHeaders() {
		if strings.EqualFold(h.GetKey(), name) {
			return h.GetValue(), true
		}
	}
	return "", false
}
