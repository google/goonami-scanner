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
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/goonami-scanner/core/config"
)

var (
	// ErrForbiddenPath is returned when an HTTP request targets a forbidden URL path.
	ErrForbiddenPath = errors.New("forbidden URL path")

	// ErrInvalidForbiddenPath is returned when a configured forbidden path pattern fails to compile.
	ErrInvalidForbiddenPath = errors.New("invalid forbidden path pattern")
)

var (
	defaultForbiddenPathPatterns = []string{
		`(?:^|[^a-zA-Z])(?i:abort(?:quit)*)(?:[^a-zA-Z]|$)`,
		`(?:^|[^a-zA-Z])(?i:delete)(?:[^a-zA-Z]|$)`,
		`(?:^|[^a-zA-Z])(?i:drop)(?:[^a-zA-Z]|$)`,
		`(?:^|[^a-zA-Z])(?i:(?:hup)+)(?:[^a-zA-Z]|$)`,
		`(?:^|[^a-zA-Z])(?i:kill(?:all)?)(?:[^a-zA-Z]|$)`,
		`(?:^|[^a-zA-Z])(?i:(?:quit)+)(?:[^a-zA-Z]|$)`,
		`(?:^|[^a-zA-Z])(?i:remove)(?:[^a-zA-Z]|$)`,
	}

	defaultForbiddenPaths = func() []*regexp.Regexp {
		var compiled []*regexp.Regexp
		for _, p := range defaultForbiddenPathPatterns {
			compiled = append(compiled, regexp.MustCompile(p))
		}
		return compiled
	}()
)

// DefaultForbiddenPathPatterns returns the default regular expressions for blocking destructive or
// server-terminating HTTP paths across crawlers and LLM tools. Each pattern is case-insensitive on
// the action keyword and anchored on non-alphabetic word boundaries so benign words containing
// those substrings (such as "/skill.md", "/static/dropdown.js", "/img/backdrop.png", or
// "/equity/overview") are allowed while delimited paths and lifecycle endpoints ("/abortquitquit",
// "/quitquitquit", "/huphuphup", "/killall") are blocked.
func DefaultForbiddenPathPatterns() []string {
	return slices.Clone(defaultForbiddenPathPatterns)
}

// ForbiddenPaths returns the compiled forbidden URL path patterns from config, or the default
// forbidden paths when globalcfg.http.forbidden_paths is empty or unset. It returns
// ErrInvalidForbiddenPath if any configured pattern fails to compile.
func ForbiddenPaths(cfg *config.Config) ([]*regexp.Regexp, error) {
	var patterns []string
	if cfg != nil {
		patterns = cfg.GlobalConfig().GetHttp().GetForbiddenPaths()
	}
	if len(patterns) == 0 {
		return slices.Clone(defaultForbiddenPaths), nil
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("%w %q: %v", ErrInvalidForbiddenPath, p, err)
		}
		compiled = append(compiled, re)
	}
	return compiled, nil
}

// IsURLPathForbidden reports whether targetURL's canonicalized path or query matches any of the
// forbidden regular expressions. Only the URL path and query are evaluated (never the scheme or
// host/authority), and percent-encoded sequences and relative segments are normalized before
// matching so encoded paths (such as "/%6b%69%6c%6c") cannot bypass the filter.
func IsURLPathForbidden(targetURL *url.URL, forbidden []*regexp.Regexp) bool {
	if targetURL == nil || len(forbidden) == 0 {
		return false
	}

	candidate := path.Clean("/" + targetURL.Path)
	if targetURL.RawQuery != "" {
		candidate += "?" + unescapeQueryLenient(targetURL.RawQuery)
	}

	for _, re := range forbidden {
		if re.MatchString(candidate) {
			return true
		}
	}
	return false
}

func unescapeQueryLenient(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		switch raw[i] {
		case '+':
			b.WriteByte(' ')
		case '%':
			if i+2 < len(raw) {
				hi, ok1 := unhex(raw[i+1])
				lo, ok2 := unhex(raw[i+2])
				if ok1 && ok2 {
					b.WriteByte(hi<<4 | lo)
					i += 2
					continue
				}
			}
			b.WriteByte('%')
		default:
			b.WriteByte(raw[i])
		}
	}
	return b.String()
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}
