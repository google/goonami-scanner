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

// Package netendpoint provides the Endpoint wrapper and utility functions for working with endpoints.
package netendpoint

import (
	"errors"
	"strings"

	"github.com/google/goonami-scanner/core/net/iputils"
)

var (
	// ErrEndpointMissingAddress is returned when the network endpoint is missing both hostname and
	// IP address.
	ErrEndpointMissingAddress = errors.New("endpoint has neither a hostname nor an IP address")

	// ErrInvalidEndpointType is returned when an endpoint's type cannot be promoted to a port
	// endpoint type.
	ErrInvalidEndpointType = errors.New("invalid network endpoint type")
)

// FromString creates an Endpoint from a string. Note that this function does not support
// inputs that contain a port. It assumes the endpoint is a hostname if it fails to be parsed as an
// IP address.
func FromString(endpoint string) *Endpoint {
	if !iputils.IsIP(endpoint) {
		return New(Options{
			Type:     EndpointTypeHostname,
			Hostname: endpoint,
		})
	}

	family := AddressFamilyIPv4
	if iputils.IsIPv6(endpoint) {
		family = AddressFamilyIPv6
	}
	return New(Options{
		Type:          EndpointTypeIP,
		IPAddress:     endpoint,
		AddressFamily: family,
	})
}

// FromTarget converts a scan target (a CIDR range, IP address, or hostname)
// into one or more Endpoints without ports. Non-CIDR inputs are
// converted as a single endpoint via FromString; empty targets return
// ErrEndpointMissingAddress, and invalid or oversized CIDR ranges return errors
// wrapping iputils.ErrInvalidCIDR or iputils.ErrCIDRTooLarge.
func FromTarget(target string) ([]*Endpoint, error) {
	if target == "" {
		return nil, ErrEndpointMissingAddress
	}
	if !strings.Contains(target, "/") {
		return []*Endpoint{FromString(target)}, nil
	}

	ips, err := iputils.ExpandCIDR(target)
	if err != nil {
		return nil, err
	}

	endpoints := make([]*Endpoint, 0, len(ips))
	for _, ip := range ips {
		endpoints = append(endpoints, FromString(ip))
	}
	return endpoints, nil
}

// WithPort returns a copy of endpoint with port attached and its endpoint type promoted to the
// corresponding *_PORT variant (IP_PORT, HOSTNAME_PORT, or IP_HOSTNAME_PORT). It returns
// ErrInvalidEndpointType if endpoint does not have type IP, HOSTNAME, or IP_HOSTNAME.
func WithPort(endpoint *Endpoint, port uint32) (*Endpoint, error) {
	return endpoint.WithPort(port)
}

// ToURIAuthority converts an Endpoint to a URI authority.
// Note that it prioritizes the hostname to allow virtual-host matching of HTTP servers to succeed.
//
// Examples:
//
//   - IP: "127.0.0.1" -> "127.0.0.1" ;; "3ffe::1" -> "[3ffe::1]"
//   - IP_PORT: "127.0.0.1:80" -> "127.0.0.1:80" ;; "3ffe::1:80" -> "[3ffe::1]:80"
//   - IP_HOSTNAME_PORT: "127.0.0.1:example.com:443" -> "example.com:443"
//   - HOSTNAME_PORT: "example.com:80" -> "example.com:80"
//   - IP_HOSTNAME: "127.0.0.1:example.com" -> "example.com"
//   - HOSTNAME: "example.com" -> "example.com"
func ToURIAuthority(endpoint *Endpoint) (string, error) {
	return endpoint.URIAuthority()
}

// ToURIAuthorities converts an Endpoint to all available URI authorities.
// It returns both the hostname-based and IP-based authorities when both are non-empty.
// It puts the hostname-based authorities first in the list.
// If endpoint is nil or has neither a non-empty hostname nor a non-empty IP address, it returns
// ErrEndpointMissingAddress.
func ToURIAuthorities(endpoint *Endpoint) ([]string, error) {
	return endpoint.URIAuthorities()
}
