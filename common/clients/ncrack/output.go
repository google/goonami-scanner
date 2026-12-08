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

package ncrack

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"

	"github.com/google/goonami-scanner/core/net/netendpoint"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
)

// ErrNcrackOutputParse is returned when there is an error while parsing ncrack output.
var ErrNcrackOutputParse = errors.New("error while parsing ncrack output")

// credentialLineRegex matches ncrack normal (-oN) report credential lines formatted as:
// "<ip> <port>/<protocol> <service>: '<username>' '<password>'"
// See https://github.com/nmap/ncrack/blob/20e010c5efc856ccdd35d850230792aca62047ab/output.cc#L486
var credentialLineRegex = regexp.MustCompile(`^(?P<ip>\S+) (?P<port>\d+)/(?P<protocol>\w+) (?P<service>\w+): '(?P<username>.*)' '(?P<password>.*)'$`)

// OutputNormal contains the parsed results of an ncrack normal (-oN) report.
type OutputNormal struct {
	// DiscoveredCredentials contains all valid credentials identified during the ncrack run.
	DiscoveredCredentials []DiscoveredCredential
}

// DiscoveredCredential represents a single valid credential identified by ncrack.
type DiscoveredCredential struct {
	NetworkEndpoint *npb.NetworkEndpoint
	Protocol        string
	Service         string
	Username        string
	Password        string
}

// ParseNormalOutput parses raw ncrack normal (-oN) report bytes into an OutputNormal structure.
func ParseNormalOutput(data []byte) (*OutputNormal, error) {
	var creds []DiscoveredCredential

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		matches := credentialLineRegex.FindStringSubmatch(line)
		if matches == nil {
			continue
		}

		ip := matches[1]
		portStr := matches[2]
		protocol := matches[3]
		service := matches[4]
		username := matches[5]
		password := matches[6]

		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil || port == 0 {
			return nil, fmt.Errorf("%w: invalid port %q", ErrNcrackOutputParse, portStr)
		}

		ep, err := netendpoint.WithPort(netendpoint.FromString(ip), uint32(port))
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNcrackOutputParse, err)
		}

		creds = append(creds, DiscoveredCredential{
			NetworkEndpoint: ep,
			Protocol:        protocol,
			Service:         service,
			Username:        username,
			Password:        password,
		})
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNcrackOutputParse, err)
	}

	return &OutputNormal{
		DiscoveredCredentials: creds,
	}, nil
}
