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

// Minimal, bounded Redis Serialization Protocol v2 (RESP2) wire encoder and
// frame decoder used by the redisunauth detector.
//
// Rather than pulling in a full external Redis client library, this file
// implements only the subset of RESP2 needed to send non-destructive probe
// commands (encoded as RESP2 arrays of bulk strings) and parse replies from
// untrusted TCP/TLS peers. All reads enforce strict per-session byte, line
// length, bulk size, array element count, and nesting depth caps so hostile or
// non-Redis services cannot cause unbounded allocations or CPU usage.

package redisunauth

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// Defensive wire-parsing limits enforced across a single probe session to
// protect against memory exhaustion or malformed responses from untrusted peers.
const (
	// maxSessionBytes caps total bytes read across all frames in one probe session.
	maxSessionBytes = 65536
	// maxBulkBytes is the largest single bulk payload whose
	// "$<5-digit-len>\r\n...payload...\r\n" frame fits within maxSessionBytes.
	maxBulkBytes = maxSessionBytes - len("$65526\r\n\r\n")
	// maxLineBytes caps any single CRLF-terminated header or inline RESP2 line.
	maxLineBytes = 4096
	// maxArrayElements caps the declared element count of any single RESP2 array.
	maxArrayElements = 1024
	// maxNestingDepth caps recursive array nesting depth when decoding replies.
	maxNestingDepth = 4
)

// errRespProtocol is returned (usually wrapped) when a peer violates RESP2
// framing rules or exceeds one of the session safety bounds above.
var errRespProtocol = errors.New("invalid or out-of-bounds RESP2 frame")

// respKind identifies the RESP2 wire type of a decoded frame.
type respKind int

const (
	respSimpleString respKind = iota // '+' simple string
	respError                        // '-' error message
	respInteger                      // ':' 64-bit signed integer
	respBulkString                   // '$' length-prefixed bulk string
	respNullBulk                     // "$-1\r\n" null bulk string
	respArray                        // '*' array of nested frames
	respNullArray                    // "*-1\r\n" null array
)

// respValue holds a single decoded RESP2 reply frame. Only the field
// corresponding to kind is populated (text for simple/error/bulk strings,
// integer for integers, and elements for arrays).
type respValue struct {
	kind     respKind
	text     string
	integer  int64
	elements []respValue
}

// respReader decodes sequential RESP2 frames from an underlying stream while
// tracking the cumulative byte budget consumed over the probe session.
type respReader struct {
	br       *bufio.Reader
	consumed int
}

// newRespReader wraps r in a bounded RESP2 frame reader enforcing maxSessionBytes.
func newRespReader(r io.Reader) *respReader {
	// Read up to maxSessionBytes + 1 so exceeding the 64 KiB session budget is
	// deterministically surfaced as errRespProtocol rather than clean io.EOF.
	limited := io.LimitReader(r, maxSessionBytes+1) // NOMUTANTS -- defensive session cap
	return &respReader{br: bufio.NewReader(limited)}
}

// encodeCommand serializes a Redis command and its arguments as a RESP2 array
// of bulk strings (e.g., "*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n").
func encodeCommand(args ...string) []byte {
	var out bytes.Buffer
	fmt.Fprintf(&out, "*%d\r\n", len(args))
	for _, arg := range args {
		fmt.Fprintf(&out, "$%d\r\n%s\r\n", len(arg), arg)
	}
	return out.Bytes()
}

// readFrame parses the next top-level RESP2 reply frame from the stream.
// It returns io.EOF if the peer closes the connection cleanly before sending
// the first byte of a frame, or a wrapped errRespProtocol on framing or budget
// errors.
func (rr *respReader) readFrame() (respValue, error) {
	return rr.readFrameAtDepth(0, true)
}

// readFrameAtDepth decodes a RESP2 frame at the given array nesting depth.
// Clean io.EOF is only permitted when atFrameStart is true (top-level
// boundary); EOF mid-frame or inside a nested array is a protocol error.
func (rr *respReader) readFrameAtDepth(depth int, atFrameStart bool) (respValue, error) {
	if depth > maxNestingDepth {
		return respValue{}, fmt.Errorf("%w: array nesting depth exceeded %d", errRespProtocol, maxNestingDepth)
	}
	prefix, err := rr.readByte(atFrameStart)
	if err != nil {
		return respValue{}, err
	}
	switch prefix {
	case '+':
		line, err := rr.readCrLfLine()
		if err != nil {
			return respValue{}, err
		}
		return respValue{kind: respSimpleString, text: line}, nil
	case '-':
		line, err := rr.readCrLfLine()
		if err != nil {
			return respValue{}, err
		}
		return respValue{kind: respError, text: line}, nil
	case ':':
		line, err := rr.readCrLfLine()
		if err != nil {
			return respValue{}, err
		}
		val, err := parseStrictInt64(line)
		if err != nil {
			return respValue{}, fmt.Errorf("%w: invalid integer %q", errRespProtocol, line)
		}
		return respValue{kind: respInteger, integer: val}, nil
	case '$':
		return rr.readBulkString()
	case '*':
		return rr.readArray(depth)
	default:
		return respValue{}, fmt.Errorf("%w: unexpected prefix byte %d", errRespProtocol, prefix)
	}
}

// readBulkString parses a '$' length-prefixed bulk string (or "$-1\r\n" null
// bulk string), verifying its trailing CRLF and replacing invalid UTF-8
// sequences with the Unicode replacement character.
func (rr *respReader) readBulkString() (respValue, error) {
	line, err := rr.readCrLfLine()
	if err != nil {
		return respValue{}, err
	}
	declaredLen, err := parseStrictInt64(line)
	if err != nil {
		return respValue{}, fmt.Errorf("%w: invalid bulk length %q", errRespProtocol, line)
	}
	if declaredLen == -1 {
		return respValue{kind: respNullBulk}, nil
	}
	if declaredLen < -1 || declaredLen > int64(maxBulkBytes) {
		return respValue{}, fmt.Errorf("%w: out-of-bounds bulk length %d", errRespProtocol, declaredLen)
	}
	length := int(declaredLen)
	if rr.consumed+length+2 > maxSessionBytes {
		return respValue{}, fmt.Errorf("%w: bulk payload exceeds session byte budget", errRespProtocol)
	}
	buf := make([]byte, length+2)
	if _, err := io.ReadFull(rr.br, buf); err != nil {
		return respValue{}, fmt.Errorf("%w: truncated bulk payload: %v", errRespProtocol, err)
	}
	if err := rr.consume(length + 2); err != nil {
		return respValue{}, err
	}
	if buf[length] != '\r' || buf[length+1] != '\n' {
		return respValue{}, fmt.Errorf("%w: missing trailing CRLF after bulk string", errRespProtocol)
	}
	return respValue{kind: respBulkString, text: strings.ToValidUTF8(string(buf[:length]), "\uFFFD")}, nil
}

// readArray parses a '*' array header (or "*-1\r\n" null array) and recursively
// decodes its elements within maxArrayElements and maxNestingDepth.
func (rr *respReader) readArray(depth int) (respValue, error) {
	line, err := rr.readCrLfLine()
	if err != nil {
		return respValue{}, err
	}
	declaredCount, err := parseStrictInt64(line)
	if err != nil {
		return respValue{}, fmt.Errorf("%w: invalid array count %q", errRespProtocol, line)
	}
	if declaredCount == -1 {
		return respValue{kind: respNullArray}, nil
	}
	if declaredCount < -1 || declaredCount > maxArrayElements {
		return respValue{}, fmt.Errorf("%w: out-of-bounds array count %d", errRespProtocol, declaredCount)
	}
	count := int(declaredCount)
	// Cap initial preallocation so a bogus declared count from a truncated peer
	// cannot force a large upfront allocation before EOF is detected.
	elements := make([]respValue, 0, min(count, 64))
	for range count {
		elem, err := rr.readFrameAtDepth(depth+1, false)
		if err != nil {
			return respValue{}, err
		}
		elements = append(elements, elem)
	}
	return respValue{kind: respArray, elements: elements}, nil
}

// readCrLfLine reads bytes up to a strict "\r\n" terminator, rejecting bare CR
// or LF bytes, enforcing maxLineBytes, and normalizing invalid UTF-8 sequences.
func (rr *respReader) readCrLfLine() (string, error) {
	var line []byte
	for {
		b, err := rr.readByte(false)
		if err != nil {
			return "", err
		}
		if b == '\r' {
			lf, err := rr.readByte(false)
			if err != nil {
				return "", err
			}
			if lf != '\n' {
				return "", fmt.Errorf("%w: expected LF after CR", errRespProtocol)
			}
			return strings.ToValidUTF8(string(line), "\uFFFD"), nil
		}
		if b == '\n' {
			return "", fmt.Errorf("%w: missing CR before LF", errRespProtocol)
		}
		if len(line) >= maxLineBytes {
			return "", fmt.Errorf("%w: line exceeded %d bytes", errRespProtocol, maxLineBytes)
		}
		line = append(line, b)
	}
}

// readByte reads a single byte from the stream and charges it against the
// session byte budget. When cleanEOFAllowed is false, io.EOF is wrapped as
// errRespProtocol.
func (rr *respReader) readByte(cleanEOFAllowed bool) (byte, error) {
	b, err := rr.br.ReadByte()
	if err != nil {
		if cleanEOFAllowed && errors.Is(err, io.EOF) {
			return 0, io.EOF
		}
		return 0, fmt.Errorf("%w: truncated frame: %v", errRespProtocol, err)
	}
	if err := rr.consume(1); err != nil {
		return 0, err
	}
	return b, nil
}

// consume increments the session byte counter and fails if maxSessionBytes is
// exceeded.
func (rr *respReader) consume(n int) error {
	rr.consumed += n
	if rr.consumed > maxSessionBytes {
		return fmt.Errorf("%w: session exceeded byte budget of %d", errRespProtocol, maxSessionBytes)
	}
	return nil
}

// parseStrictInt64 parses a base-10 signed integer consisting only of an
// optional leading '-' followed by ASCII digits, rejecting leading '+' or
// whitespace.
func parseStrictInt64(raw string) (int64, error) {
	if raw == "" {
		return 0, errRespProtocol
	}
	for i := range len(raw) {
		c := raw[i]
		if !(i == 0 && c == '-' && len(raw) > 1) && (c < '0' || c > '9') {
			return 0, errRespProtocol
		}
	}
	return strconv.ParseInt(raw, 10, 64)
}
