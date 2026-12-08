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

package http

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestReadBody(t *testing.T) {
	tests := []struct {
		name    string
		resp    *http.Response
		maxsize int
		want    []byte
		wantErr error
		anyErr  bool
	}{
		{
			name:    "when_body_is_smaller_than_maxsize_it_is_returned",
			resp:    &http.Response{Body: io.NopCloser(strings.NewReader("abc"))},
			maxsize: 10,
			want:    []byte("abc"),
		},
		{
			name:    "when_body_is_smaller_than_maxsize_does_not_read_after_eof",
			resp:    &http.Response{Body: io.NopCloser(&failAfterEOFReader{data: "abc"})},
			maxsize: 10,
			want:    []byte("abc"),
		},
		{
			name:    "when_body_is_equal_to_maxsize_it_is_returned",
			resp:    &http.Response{Body: io.NopCloser(strings.NewReader("abcdefghij"))},
			maxsize: 10,
			want:    []byte("abcdefghij"),
		},
		{
			name:    "when_body_is_larger_than_maxsize_returns_prefix_and_err_page_too_big",
			resp:    &http.Response{Body: io.NopCloser(strings.NewReader("abcdefghijkl"))},
			maxsize: 10,
			want:    []byte("abcdefghij"),
			wantErr: ErrPageTooBig,
		},
		{
			name:    "when_body_is_empty_returns_empty_slice",
			resp:    &http.Response{Body: io.NopCloser(strings.NewReader(""))},
			maxsize: 10,
			want:    []byte{},
		},
		{
			name:    "when_maxsize_is_zero_and_body_is_empty_returns_empty_slice",
			resp:    &http.Response{Body: io.NopCloser(strings.NewReader(""))},
			maxsize: 0,
			want:    []byte{},
		},
		{
			name:    "when_maxsize_is_zero_and_body_is_non_empty_returns_err_page_too_big",
			resp:    &http.Response{Body: io.NopCloser(strings.NewReader("a"))},
			maxsize: 0,
			want:    []byte{},
			wantErr: ErrPageTooBig,
		},
		{
			name:    "when_maxsize_is_negative_returns_error",
			resp:    &http.Response{Body: io.NopCloser(strings.NewReader("abc"))},
			maxsize: -1,
			anyErr:  true,
		},
		{
			name:    "when_response_is_nil_returns_nil",
			resp:    nil,
			maxsize: 10,
			want:    nil,
		},
		{
			name:    "when_response_body_is_nil_returns_nil",
			resp:    &http.Response{Body: nil},
			maxsize: 10,
			want:    nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			actual, err := ReadBody(tc.resp, tc.maxsize)
			if tc.anyErr {
				if err == nil {
					t.Errorf("ReadBody(%v, %d) returned nil error, want non-nil error", tc.resp, tc.maxsize)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("ReadBody(%v, %d) returned error %v, want %v", tc.resp, tc.maxsize, err, tc.wantErr)
			}

			if tc.want == nil {
				if actual != nil {
					t.Errorf("ReadBody(%v, %d) = %q, want nil", tc.resp, tc.maxsize, actual)
				}
				return
			}

			if actual == nil || string(actual) != string(tc.want) {
				t.Errorf("ReadBody(%v, %d) = %q, want %q", tc.resp, tc.maxsize, actual, tc.want)
			}
		})
	}
}

type errorReader struct{}

func (errorReader) Read(p []byte) (int, error) {
	return 0, errors.New("read error")
}

type errorAfterNReader struct {
	data string
	off  int
	err  error
}

func (r *errorAfterNReader) Read(p []byte) (int, error) {
	if r.off < len(r.data) {
		n := copy(p, r.data[r.off:])
		r.off += n
		return n, nil
	}
	return 0, r.err
}

type failAfterEOFReader struct {
	data string
	off  int
	eof  bool
}

func (r *failAfterEOFReader) Read(p []byte) (int, error) {
	if r.eof {
		return 0, errors.New("unexpected read after EOF")
	}
	if r.off < len(r.data) {
		n := copy(p, r.data[r.off:])
		r.off += n
		return n, nil
	}
	r.eof = true
	return 0, io.EOF
}

func TestReadBody_Error(t *testing.T) {
	errBoundary := errors.New("boundary read error")
	tests := []struct {
		name    string
		reader  io.Reader
		maxsize int
		wantErr error
	}{
		{
			name:    "when_reader_errors_immediately_returns_error",
			reader:  errorReader{},
			maxsize: 10,
		},
		{
			name:    "when_reader_errors_after_maxsize_bytes_returns_error",
			reader:  &errorAfterNReader{data: "abcdefghij", err: errBoundary},
			maxsize: 10,
			wantErr: errBoundary,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			resp := &http.Response{
				Body: io.NopCloser(tc.reader),
			}

			got, err := ReadBody(resp, tc.maxsize)
			if err == nil {
				t.Fatalf("ReadBody(resp, %d) = (%q, nil), want non-nil error", tc.maxsize, got)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("ReadBody(resp, %d) error = %v, want %v", tc.maxsize, err, tc.wantErr)
			}
			if got != nil {
				t.Errorf("ReadBody(resp, %d) body = %q, want nil on read error", tc.maxsize, got)
			}
		})
	}
}

func TestReadBody_ProportionalAllocation(t *testing.T) {
	const maxSize = 10 * 1024 * 1024
	resp := &http.Response{
		Body: io.NopCloser(strings.NewReader("hello")),
	}

	actual, err := ReadBody(resp, maxSize)
	if err != nil {
		t.Fatalf("ReadBody(resp, %d) failed: %v", maxSize, err)
	}
	if string(actual) != "hello" {
		t.Errorf("ReadBody(resp, %d) = %q, want %q", maxSize, actual, "hello")
	}
	if cap(actual) >= 64*1024 {
		t.Errorf("ReadBody(resp, %d) cap(actual) = %d, want < %d", maxSize, cap(actual), 64*1024)
	}
}
