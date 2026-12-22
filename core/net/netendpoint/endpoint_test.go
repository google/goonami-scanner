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

package netendpoint

import (
	"errors"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
)

func TestEnumMappings(t *testing.T) {
	t.Run("address_family", func(t *testing.T) {
		tests := []struct {
			name     string
			family   AddressFamily
			pb       npb.AddressFamily
			wantName string
		}{
			{
				name:     "unspecified",
				family:   AddressFamilyUnspecified,
				pb:       npb.AddressFamily_ADDRESS_FAMILY_UNSPECIFIED,
				wantName: "ADDRESS_FAMILY_UNSPECIFIED",
			},
			{
				name:     "ipv4",
				family:   AddressFamilyIPv4,
				pb:       npb.AddressFamily_IPV4,
				wantName: "IPV4",
			},
			{
				name:     "ipv6",
				family:   AddressFamilyIPv6,
				pb:       npb.AddressFamily_IPV6,
				wantName: "IPV6",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if got := tc.family.String(); got != tc.wantName {
					t.Errorf("String() = %q, want %q", got, tc.wantName)
				}
				if got := tc.family.ToProto(); got != tc.pb {
					t.Errorf("ToProto() = %v, want %v", got, tc.pb)
				}
				if got := AddressFamilyFromProto(tc.pb); got != tc.family {
					t.Errorf("AddressFamilyFromProto(%v) = %v, want %v", tc.pb, got, tc.family)
				}
			})
		}
	})

	t.Run("transport_protocol", func(t *testing.T) {
		tests := []struct {
			name     string
			proto    TransportProtocol
			pb       npb.TransportProtocol
			wantName string
		}{
			{
				name:     "unspecified",
				proto:    TransportProtocolUnspecified,
				pb:       npb.TransportProtocol_TRANSPORT_PROTOCOL_UNSPECIFIED,
				wantName: "TRANSPORT_PROTOCOL_UNSPECIFIED",
			},
			{
				name:     "tcp",
				proto:    TransportProtocolTCP,
				pb:       npb.TransportProtocol_TCP,
				wantName: "TCP",
			},
			{
				name:     "udp",
				proto:    TransportProtocolUDP,
				pb:       npb.TransportProtocol_UDP,
				wantName: "UDP",
			},
			{
				name:     "sctp",
				proto:    TransportProtocolSCTP,
				pb:       npb.TransportProtocol_SCTP,
				wantName: "SCTP",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if got := tc.proto.String(); got != tc.wantName {
					t.Errorf("String() = %q, want %q", got, tc.wantName)
				}
				if got := tc.proto.ToProto(); got != tc.pb {
					t.Errorf("ToProto() = %v, want %v", got, tc.pb)
				}
				if got := TransportProtocolFromProto(tc.pb); got != tc.proto {
					t.Errorf("TransportProtocolFromProto(%v) = %v, want %v", tc.pb, got, tc.proto)
				}
			})
		}
	})

	t.Run("endpoint_type", func(t *testing.T) {
		tests := []struct {
			name     string
			epType   EndpointType
			pb       npb.NetworkEndpoint_Type
			wantName string
		}{
			{
				name:     "unspecified",
				epType:   EndpointTypeUnspecified,
				pb:       npb.NetworkEndpoint_TYPE_UNSPECIFIED,
				wantName: "TYPE_UNSPECIFIED",
			},
			{
				name:     "ip",
				epType:   EndpointTypeIP,
				pb:       npb.NetworkEndpoint_IP,
				wantName: "IP",
			},
			{
				name:     "ip_port",
				epType:   EndpointTypeIPPort,
				pb:       npb.NetworkEndpoint_IP_PORT,
				wantName: "IP_PORT",
			},
			{
				name:     "hostname",
				epType:   EndpointTypeHostname,
				pb:       npb.NetworkEndpoint_HOSTNAME,
				wantName: "HOSTNAME",
			},
			{
				name:     "hostname_port",
				epType:   EndpointTypeHostnamePort,
				pb:       npb.NetworkEndpoint_HOSTNAME_PORT,
				wantName: "HOSTNAME_PORT",
			},
			{
				name:     "ip_hostname",
				epType:   EndpointTypeIPHostname,
				pb:       npb.NetworkEndpoint_IP_HOSTNAME,
				wantName: "IP_HOSTNAME",
			},
			{
				name:     "ip_hostname_port",
				epType:   EndpointTypeIPHostnamePort,
				pb:       npb.NetworkEndpoint_IP_HOSTNAME_PORT,
				wantName: "IP_HOSTNAME_PORT",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				if got := tc.epType.String(); got != tc.wantName {
					t.Errorf("String() = %q, want %q", got, tc.wantName)
				}
				if got := tc.epType.ToProto(); got != tc.pb {
					t.Errorf("ToProto() = %v, want %v", got, tc.pb)
				}
				if got := EndpointTypeFromProto(tc.pb); got != tc.epType {
					t.Errorf("EndpointTypeFromProto(%v) = %v, want %v", tc.pb, got, tc.epType)
				}
			})
		}
	})
}

func TestNewEndpointInference(t *testing.T) {
	tests := []struct {
		name           string
		opts           Options
		wantType       EndpointType
		wantFamily     AddressFamily
		wantHost       string
		wantIP         string
		wantHasPort    bool
		wantPort       uint32
		wantIPv6       bool
		wantAuthority  string
		wantAuthorityE error
	}{
		{
			name:           "empty_options",
			opts:           Options{},
			wantType:       EndpointTypeUnspecified,
			wantFamily:     AddressFamilyUnspecified,
			wantAuthorityE: ErrEndpointMissingAddress,
		},
		{
			name:          "ipv4_only",
			opts:          Options{IPAddress: "127.0.0.1"},
			wantType:      EndpointTypeIP,
			wantFamily:    AddressFamilyIPv4,
			wantIP:        "127.0.0.1",
			wantAuthority: "127.0.0.1",
		},
		{
			name:          "ipv6_port",
			opts:          Options{IPAddress: "2001:db8::1", Port: 8443},
			wantType:      EndpointTypeIPPort,
			wantFamily:    AddressFamilyIPv6,
			wantIP:        "2001:db8::1",
			wantHasPort:   true,
			wantPort:      8443,
			wantIPv6:      true,
			wantAuthority: "[2001:db8::1]:8443",
		},
		{
			name:          "ipv4_mapped_ipv6",
			opts:          Options{IPAddress: "::ffff:192.0.2.1", Port: 80},
			wantType:      EndpointTypeIPPort,
			wantFamily:    AddressFamilyIPv6,
			wantIP:        "::ffff:192.0.2.1",
			wantHasPort:   true,
			wantPort:      80,
			wantIPv6:      true,
			wantAuthority: "[::ffff:192.0.2.1]:80",
		},
		{
			name:          "explicit_address_family_preserved",
			opts:          Options{IPAddress: "127.0.0.1", AddressFamily: AddressFamilyIPv6},
			wantType:      EndpointTypeIP,
			wantFamily:    AddressFamilyIPv6,
			wantIP:        "127.0.0.1",
			wantIPv6:      true,
			wantAuthority: "[127.0.0.1]",
		},
		{
			name:          "unrecognized_ip_still_sets_ip_endpoint",
			opts:          Options{IPAddress: "not-an-ip"},
			wantType:      EndpointTypeIP,
			wantFamily:    AddressFamilyUnspecified,
			wantIP:        "not-an-ip",
			wantAuthority: "not-an-ip",
		},
		{
			name:          "hostname_only",
			opts:          Options{Hostname: "example.com"},
			wantType:      EndpointTypeHostname,
			wantHost:      "example.com",
			wantAuthority: "example.com",
		},
		{
			name:          "hostname_port_zero_explicit",
			opts:          Options{Hostname: "example.com", HasPort: true},
			wantType:      EndpointTypeHostnamePort,
			wantHost:      "example.com",
			wantHasPort:   true,
			wantPort:      0,
			wantAuthority: "example.com:0",
		},
		{
			name:          "ip_hostname_port",
			opts:          Options{IPAddress: "10.0.0.1", Hostname: "app.example.com", Port: 443},
			wantType:      EndpointTypeIPHostnamePort,
			wantFamily:    AddressFamilyIPv4,
			wantHost:      "app.example.com",
			wantIP:        "10.0.0.1",
			wantHasPort:   true,
			wantPort:      443,
			wantAuthority: "app.example.com:443",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ep := New(tc.opts)
			if got := ep.Type(); got != tc.wantType {
				t.Errorf("Type() = %v, want %v", got, tc.wantType)
			}
			if got := ep.AddressFamily(); got != tc.wantFamily {
				t.Errorf("AddressFamily() = %v, want %v", got, tc.wantFamily)
			}
			if got := ep.Hostname(); got != tc.wantHost {
				t.Errorf("Hostname() = %q, want %q", got, tc.wantHost)
			}
			if got := ep.IPAddress(); got != tc.wantIP {
				t.Errorf("IPAddress() = %q, want %q", got, tc.wantIP)
			}
			if got := ep.HasPort(); got != tc.wantHasPort {
				t.Errorf("HasPort() = %v, want %v", got, tc.wantHasPort)
			}
			if got := ep.Port(); got != tc.wantPort {
				t.Errorf("Port() = %d, want %d", got, tc.wantPort)
			}
			if got := ep.IsIPv6(); got != tc.wantIPv6 {
				t.Errorf("IsIPv6() = %v, want %v", got, tc.wantIPv6)
			}
			auth, err := ep.URIAuthority()
			if !errors.Is(err, tc.wantAuthorityE) {
				t.Errorf("URIAuthority() error = %v, want %v", err, tc.wantAuthorityE)
			}
			if auth != tc.wantAuthority {
				t.Errorf("URIAuthority() = %q, want %q", auth, tc.wantAuthority)
			}
		})
	}
}

func TestEndpointIsolationAndConversions(t *testing.T) {
	origProto := npb.NetworkEndpoint_builder{
		Type:      npb.NetworkEndpoint_IP_HOSTNAME_PORT,
		IpAddress: npb.IpAddress_builder{AddressFamily: npb.AddressFamily_IPV4, Address: "127.0.0.1"}.Build(),
		Hostname:  npb.Hostname_builder{Name: "localhost"}.Build(),
		Port:      npb.Port_builder{PortNumber: 8080}.Build(),
	}.Build()

	ep := FromProto(origProto)
	origProto.GetPort().SetPortNumber(9999)
	if got := ep.Port(); got != 8080 {
		t.Errorf("FromProto aliased input proto: Port() = %d, want 8080", got)
	}

	gotProto := ep.Proto()
	gotProto.GetHostname().SetName("mutated.example")
	if got := ep.Hostname(); got != "localhost" {
		t.Errorf("Proto() aliased internal proto: Hostname() = %q, want %q", got, "localhost")
	}

	cloned := ep.Clone()
	if !ep.Equal(cloned) {
		t.Errorf("Equal(Clone()) = false, want true")
	}
	if diff := cmp.Diff(ep, cloned); diff != "" {
		t.Errorf("Clone() mismatch (-want +got):\n%s", diff)
	}
	if ep.Equal(nil) || (*Endpoint)(nil).Equal(ep) {
		t.Errorf("Equal with one nil returned true, want false")
	}
	if !(*Endpoint)(nil).Equal(nil) {
		t.Errorf("Equal(nil, nil) = false, want true")
	}

	hostOnly := ep.WithHostnameOnly()
	wantHostOnly := New(Options{Hostname: "localhost", Port: 8080, Type: EndpointTypeHostnamePort})
	if diff := cmp.Diff(wantHostOnly.Proto(), hostOnly.Proto(), protocmp.Transform()); diff != "" {
		t.Errorf("WithHostnameOnly() mismatch (-want +got):\n%s", diff)
	}

	ipOnly := ep.WithIPOnly()
	wantIPOnly := New(Options{IPAddress: "127.0.0.1", AddressFamily: AddressFamilyIPv4, Port: 8080, Type: EndpointTypeIPPort})
	if diff := cmp.Diff(wantIPOnly.Proto(), ipOnly.Proto(), protocmp.Transform()); diff != "" {
		t.Errorf("WithIPOnly() mismatch (-want +got):\n%s", diff)
	}
	if hostOnly.WithIPOnly() != nil {
		t.Errorf("hostname-only Endpoint.WithIPOnly() != nil")
	}
	if ipOnly.WithHostnameOnly() != nil {
		t.Errorf("ip-only Endpoint.WithHostnameOnly() != nil")
	}

	auths, err := ep.URIAuthorities()
	if err != nil {
		t.Fatalf("URIAuthorities() unexpected error: %v", err)
	}
	if diff := cmp.Diff([]string{"localhost:8080", "127.0.0.1:8080"}, auths); diff != "" {
		t.Errorf("URIAuthorities() mismatch (-want +got):\n%s", diff)
	}

	host, err := ep.Host()
	if err != nil {
		t.Fatalf("Host() unexpected error: %v", err)
	}
	if host != "127.0.0.1_localhost" {
		t.Errorf("Host() = %q, want %q", host, "127.0.0.1_localhost")
	}

	base := New(Options{Hostname: "example.com"})
	withPort, err := base.WithPort(443)
	if err != nil {
		t.Fatalf("WithPort(443) unexpected error: %v", err)
	}
	if withPort.Type() != EndpointTypeHostnamePort || withPort.Port() != 443 {
		t.Errorf("WithPort(443) = (%v, %d), want (HOSTNAME_PORT, 443)", withPort.Type(), withPort.Port())
	}
}

func TestNilEndpointHelpers(t *testing.T) {
	if FromProto(nil) != nil {
		t.Errorf("FromProto(nil) != nil")
	}
	var ep *Endpoint
	if ep.Clone() != nil || ep.Proto() != nil || ep.WithHostnameOnly() != nil || ep.WithIPOnly() != nil {
		t.Errorf("nil Endpoint copy methods returned non-nil")
	}
	if ep.HasHostname() || ep.HasIPAddress() || ep.HasPort() || ep.IsIPv6() {
		t.Errorf("nil Endpoint boolean methods returned true")
	}
	if ep.Hostname() != "" || ep.IPAddress() != "" || ep.Port() != 0 {
		t.Errorf("nil Endpoint getters returned non-zero values")
	}
	if ep.Type() != EndpointTypeUnspecified || ep.AddressFamily() != AddressFamilyUnspecified {
		t.Errorf("nil Endpoint enums returned non-unspecified")
	}
	if _, err := ep.WithPort(80); !errors.Is(err, ErrInvalidEndpointType) {
		t.Errorf("(*Endpoint)(nil).WithPort(80) error = %v, want %v", err, ErrInvalidEndpointType)
	}
	if _, err := ep.Host(); !errors.Is(err, ErrEndpointMissingAddress) {
		t.Errorf("(*Endpoint)(nil).Host() error = %v, want %v", err, ErrEndpointMissingAddress)
	}
	if _, err := ep.URIAuthority(); !errors.Is(err, ErrEndpointMissingAddress) {
		t.Errorf("(*Endpoint)(nil).URIAuthority() error = %v, want %v", err, ErrEndpointMissingAddress)
	}
	if _, err := ep.URIAuthorities(); !errors.Is(err, ErrEndpointMissingAddress) {
		t.Errorf("(*Endpoint)(nil).URIAuthorities() error = %v, want %v", err, ErrEndpointMissingAddress)
	}
}

func TestEndpointConcurrentReads(t *testing.T) {
	ep := New(Options{IPAddress: "2001:db8::1", Hostname: "app.example.com", Port: 8443})
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = ep.Proto()
			_ = ep.Clone()
			_ = ep.WithHostnameOnly()
			_ = ep.WithIPOnly()
			_ = ep.Type()
			_ = ep.Hostname()
			_ = ep.IPAddress()
			_ = ep.AddressFamily()
			_ = ep.IsIPv6()
			_ = ep.Port()
			_, _ = ep.Host()
			_, _ = ep.URIAuthority()
			_, _ = ep.URIAuthorities()
		}()
	}
	wg.Wait()
}
