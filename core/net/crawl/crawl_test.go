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

package crawl

import (
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	wcpb "github.com/google/tsunami-security-scanner/proto/go/web_crawl_go_proto"
)

func TestContentTypeMapping(t *testing.T) {
	tests := []struct {
		name        string
		contentType ContentType
		wantPB      wcpb.CrawlContentType
		wantStr     string
	}{
		{
			name:        "when_unspecified_maps_to_unspecified",
			contentType: ContentTypeUnspecified,
			wantPB:      wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED,
			wantStr:     "CONTENT_TYPE_UNSPECIFIED",
		},
		{
			name:        "when_hash_maps_to_hash",
			contentType: ContentTypeHash,
			wantPB:      wcpb.CrawlContentType_CONTENT_TYPE_HASH,
			wantStr:     "CONTENT_TYPE_HASH",
		},
		{
			name:        "when_raw_maps_to_raw",
			contentType: ContentTypeRaw,
			wantPB:      wcpb.CrawlContentType_CONTENT_TYPE_RAW,
			wantStr:     "CONTENT_TYPE_RAW",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.contentType.ToProto(); got != tc.wantPB {
				t.Errorf("%v.ToProto() = %v, want %v", tc.contentType, got, tc.wantPB)
			}
			if got := ContentTypeFromProto(tc.wantPB); got != tc.contentType {
				t.Errorf("ContentTypeFromProto(%v) = %v, want %v", tc.wantPB, got, tc.contentType)
			}
			if got := tc.contentType.String(); got != tc.wantStr {
				t.Errorf("%v.String() = %q, want %q", tc.contentType, got, tc.wantStr)
			}
		})
	}
}

func TestResultConstructionAndIsolation(t *testing.T) {
	payload := []byte("<html>hello</html>")
	headers := []HTTPHeader{
		{Key: "Content-Type", Value: "text/html"},
		{Key: "Server", Value: "nginx"},
	}
	cr := New(Options{
		URL:             "https://example.com/index.php",
		Depth:           2,
		ResponseCode:    200,
		HTTPContentType: "text/html; charset=utf-8",
		Content:         payload,
		Headers:         headers,
		ContentType:     ContentTypeRaw,
	})
	payload[0] = 'X'
	headers[0].Value = "mutated"

	if got := cr.URL(); got != "https://example.com/index.php" {
		t.Errorf("cr.URL() = %q, want https://example.com/index.php", got)
	}
	if got := cr.Depth(); got != 2 {
		t.Errorf("cr.Depth() = %d, want 2", got)
	}
	if got := cr.ResponseCode(); got != 200 {
		t.Errorf("cr.ResponseCode() = %d, want 200", got)
	}
	if got := cr.HTTPContentType(); got != "text/html; charset=utf-8" {
		t.Errorf("cr.HTTPContentType() = %q, want text/html; charset=utf-8", got)
	}
	if got := cr.ContentType(); got != ContentTypeRaw {
		t.Errorf("cr.ContentType() = %v, want ContentTypeRaw", got)
	}

	gotBytes := cr.Content()
	if string(gotBytes) != "<html>hello</html>" {
		t.Errorf("cr.Content() = %q, want %q", gotBytes, "<html>hello</html>")
	}
	gotBytes[0] = 'Y'
	if got := string(cr.Content()); got != "<html>hello</html>" {
		t.Errorf("mutating Content() slice modified internal bytes: got %q, want %q", got, "<html>hello</html>")
	}

	wantHeaders := []HTTPHeader{
		{Key: "Content-Type", Value: "text/html"},
		{Key: "Server", Value: "nginx"},
	}
	gotHeaders := cr.Headers()
	if diff := cmp.Diff(wantHeaders, gotHeaders); diff != "" {
		t.Errorf("cr.Headers() diff (-want +got):\n%s", diff)
	}
	gotHeaders[0].Value = "changed"
	if diff := cmp.Diff(wantHeaders, cr.Headers()); diff != "" {
		t.Errorf("mutating Headers() slice affected internal state (-want +got):\n%s", diff)
	}

	if val, ok := cr.Header("content-type"); !ok || val != "text/html" {
		t.Errorf("cr.Header(%q) = (%q, %v), want (%q, true)", "content-type", val, ok, "text/html")
	}
	if val, ok := cr.Header("X-Missing"); ok || val != "" {
		t.Errorf("cr.Header(%q) = (%q, %v), want (%q, false)", "X-Missing", val, ok, "")
	}

	roundTripped := FromProto(cr.Proto())
	if diff := cmp.Diff(cr.Proto(), roundTripped.Proto(), protocmp.Transform()); diff != "" {
		t.Errorf("FromProto(cr.Proto()) diff (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(cr.Proto(), cr.Clone().Proto(), protocmp.Transform()); diff != "" {
		t.Errorf("cr.Clone().Proto() diff (-want +got):\n%s", diff)
	}
	if diff := cmp.Diff(cr, roundTripped); diff != "" {
		t.Errorf("cmp.Diff(cr, roundTripped) = %s, want empty", diff)
	}
}

func TestResultFromProtoIsolationAndNil(t *testing.T) {
	if FromProto(nil) != nil {
		t.Errorf("FromProto(nil) != nil")
	}

	raw := wcpb.CrawlResult_builder{
		CrawlTarget:      wcpb.CrawlTarget_builder{Url: "http://example.com/a"}.Build(),
		ResponseCode:     200,
		Content:          []byte("abc"),
		CrawlContentType: wcpb.CrawlContentType_CONTENT_TYPE_HASH,
	}.Build()
	wrapped := FromProto(raw)
	raw.SetResponseCode(500)
	if wrapped.ResponseCode() != 200 {
		t.Errorf("wrapped.ResponseCode() = %d, want 200 (FromProto must clone)", wrapped.ResponseCode())
	}
	out := wrapped.Proto()
	out.SetResponseCode(404)
	if wrapped.ResponseCode() != 200 {
		t.Errorf("wrapped.ResponseCode() = %d, want 200 (Proto() must clone)", wrapped.ResponseCode())
	}

	var nilCR *Result
	if nilCR.Clone() != nil || nilCR.Proto() != nil || nilCR.URL() != "" ||
		nilCR.Depth() != 0 || nilCR.ResponseCode() != 0 || nilCR.HTTPContentType() != "" ||
		nilCR.Content() != nil || nilCR.ContentType() != ContentTypeUnspecified ||
		nilCR.Headers() != nil {
		t.Errorf("(*Result)(nil) returned unexpected non-zero value")
	}
	if val, ok := nilCR.Header("Content-Type"); ok || val != "" {
		t.Errorf("(*Result)(nil).Header(%q) = (%q, %v), want (%q, false)", "Content-Type", val, ok, "")
	}
	if !nilCR.Equal(nil) {
		t.Errorf("nilCR.Equal(nil) = false, want true")
	}
	if nilCR.Equal(wrapped) || wrapped.Equal(nilCR) {
		t.Errorf("nil vs non-nil Equal() returned true, want false")
	}
}

func TestResultConcurrentReads(t *testing.T) {
	cr := New(Options{
		URL:             "https://example.com/login",
		Depth:           1,
		ResponseCode:    200,
		HTTPContentType: "text/html",
		Content:         []byte("body"),
		Headers:         []HTTPHeader{{Key: "Content-Type", Value: "text/html"}},
		ContentType:     ContentTypeRaw,
	})

	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 25 {
				_ = cr.URL()
				_ = cr.ResponseCode()
				_ = cr.Content()
				_ = cr.ContentType()
				_ = cr.Headers()
				_, _ = cr.Header("Content-Type")
				_ = cr.Proto()
				_ = cr.Clone()
				_ = cr.Equal(cr)
			}
		}()
	}
	wg.Wait()
}
