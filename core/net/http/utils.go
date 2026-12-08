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
	"fmt"
	"io"
	"net/http"
)

// ReadBody reads up to maxsize bytes from resp.Body using io.LimitReader so
// memory grows proportionally to the actual response size instead of
// allocating maxsize bytes upfront.
//
// If resp or resp.Body is nil, ReadBody returns nil, nil. An empty response
// body returns an empty slice and a nil error. If the response body exceeds
// maxsize bytes, ReadBody returns the first maxsize bytes read along with
// ErrPageTooBig.
func ReadBody(resp *http.Response, maxsize int) ([]byte, error) {
	if resp == nil || resp.Body == nil {
		return nil, nil
	}
	if maxsize < 0 {
		return nil, fmt.Errorf("maxsize must be non-negative, got %d", maxsize)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(maxsize)))
	if err != nil {
		return nil, err
	}

	if len(body) == maxsize {
		var extra [1]byte
		_, err := io.ReadFull(resp.Body, extra[:])
		if err == nil {
			return body, ErrPageTooBig
		}
		if !errors.Is(err, io.EOF) {
			return nil, err
		}
	}

	return body, nil
}
