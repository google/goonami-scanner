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
	"fmt"
	"github.com/google/goonami-scanner/core/net/iputils"
	"google.golang.org/protobuf/proto"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
)

// AddressFamily identifies whether an endpoint IP address is IPv4 or IPv6.
type AddressFamily int

const (
	// AddressFamilyUnspecified indicates an unspecified IP address family.
	AddressFamilyUnspecified AddressFamily = iota
	// AddressFamilyIPv4 indicates an IPv4 address.
	AddressFamilyIPv4
	// AddressFamilyIPv6 indicates an IPv6 address.
	AddressFamilyIPv6
)

// String returns the canonical Tsunami enum name for the address family.
func (f AddressFamily) String() string {
	switch f {
	case AddressFamilyIPv4:
		return "IPV4"
	case AddressFamilyIPv6:
		return "IPV6"
	default:
		return "ADDRESS_FAMILY_UNSPECIFIED"
	}
}

// ToProto converts the AddressFamily to the Tsunami protobuf enum.
func (f AddressFamily) ToProto() npb.AddressFamily {
	switch f {
	case AddressFamilyIPv4:
		return npb.AddressFamily_IPV4
	case AddressFamilyIPv6:
		return npb.AddressFamily_IPV6
	default:
		return npb.AddressFamily_ADDRESS_FAMILY_UNSPECIFIED
	}
}

// AddressFamilyFromProto converts a Tsunami AddressFamily protobuf enum.
func AddressFamilyFromProto(f npb.AddressFamily) AddressFamily {
	switch f {
	case npb.AddressFamily_IPV4:
		return AddressFamilyIPv4
	case npb.AddressFamily_IPV6:
		return AddressFamilyIPv6
	default:
		return AddressFamilyUnspecified
	}
}

// TransportProtocol identifies the transport layer protocol of a network service.
type TransportProtocol int

const (
	// TransportProtocolUnspecified indicates an unspecified transport protocol.
	TransportProtocolUnspecified TransportProtocol = iota
	// TransportProtocolTCP indicates TCP.
	TransportProtocolTCP
	// TransportProtocolUDP indicates UDP.
	TransportProtocolUDP
	// TransportProtocolSCTP indicates SCTP.
	TransportProtocolSCTP
)

// String returns the canonical Tsunami enum name for the transport protocol.
func (p TransportProtocol) String() string {
	switch p {
	case TransportProtocolTCP:
		return "TCP"
	case TransportProtocolUDP:
		return "UDP"
	case TransportProtocolSCTP:
		return "SCTP"
	default:
		return "TRANSPORT_PROTOCOL_UNSPECIFIED"
	}
}

// ToProto converts the TransportProtocol to the Tsunami protobuf enum.
func (p TransportProtocol) ToProto() npb.TransportProtocol {
	switch p {
	case TransportProtocolTCP:
		return npb.TransportProtocol_TCP
	case TransportProtocolUDP:
		return npb.TransportProtocol_UDP
	case TransportProtocolSCTP:
		return npb.TransportProtocol_SCTP
	default:
		return npb.TransportProtocol_TRANSPORT_PROTOCOL_UNSPECIFIED
	}
}

// TransportProtocolFromProto converts a Tsunami TransportProtocol protobuf enum.
func TransportProtocolFromProto(p npb.TransportProtocol) TransportProtocol {
	switch p {
	case npb.TransportProtocol_TCP:
		return TransportProtocolTCP
	case npb.TransportProtocol_UDP:
		return TransportProtocolUDP
	case npb.TransportProtocol_SCTP:
		return TransportProtocolSCTP
	default:
		return TransportProtocolUnspecified
	}
}

// EndpointType classifies which address, hostname, and port fields are populated on an Endpoint.
type EndpointType int

const (
	// EndpointTypeUnspecified indicates an unspecified endpoint type.
	EndpointTypeUnspecified EndpointType = iota
	// EndpointTypeIP indicates an endpoint with an IP address only.
	EndpointTypeIP
	// EndpointTypeIPPort indicates an endpoint with an IP address and port.
	EndpointTypeIPPort
	// EndpointTypeHostname indicates an endpoint with a hostname only.
	EndpointTypeHostname
	// EndpointTypeHostnamePort indicates an endpoint with a hostname and port.
	EndpointTypeHostnamePort
	// EndpointTypeIPHostname indicates an endpoint with both an IP address and a hostname.
	EndpointTypeIPHostname
	// EndpointTypeIPHostnamePort indicates an endpoint with an IP address, hostname, and port.
	EndpointTypeIPHostnamePort
)

// String returns the canonical Tsunami enum name for the endpoint type.
func (t EndpointType) String() string {
	switch t {
	case EndpointTypeIP:
		return "IP"
	case EndpointTypeIPPort:
		return "IP_PORT"
	case EndpointTypeHostname:
		return "HOSTNAME"
	case EndpointTypeHostnamePort:
		return "HOSTNAME_PORT"
	case EndpointTypeIPHostname:
		return "IP_HOSTNAME"
	case EndpointTypeIPHostnamePort:
		return "IP_HOSTNAME_PORT"
	default:
		return "TYPE_UNSPECIFIED"
	}
}

// ToProto converts the EndpointType to the Tsunami protobuf enum.
func (t EndpointType) ToProto() npb.NetworkEndpoint_Type {
	switch t {
	case EndpointTypeIP:
		return npb.NetworkEndpoint_IP
	case EndpointTypeIPPort:
		return npb.NetworkEndpoint_IP_PORT
	case EndpointTypeHostname:
		return npb.NetworkEndpoint_HOSTNAME
	case EndpointTypeHostnamePort:
		return npb.NetworkEndpoint_HOSTNAME_PORT
	case EndpointTypeIPHostname:
		return npb.NetworkEndpoint_IP_HOSTNAME
	case EndpointTypeIPHostnamePort:
		return npb.NetworkEndpoint_IP_HOSTNAME_PORT
	default:
		return npb.NetworkEndpoint_TYPE_UNSPECIFIED
	}
}

// EndpointTypeFromProto converts a Tsunami NetworkEndpoint_Type protobuf enum.
func EndpointTypeFromProto(t npb.NetworkEndpoint_Type) EndpointType {
	switch t {
	case npb.NetworkEndpoint_IP:
		return EndpointTypeIP
	case npb.NetworkEndpoint_IP_PORT:
		return EndpointTypeIPPort
	case npb.NetworkEndpoint_HOSTNAME:
		return EndpointTypeHostname
	case npb.NetworkEndpoint_HOSTNAME_PORT:
		return EndpointTypeHostnamePort
	case npb.NetworkEndpoint_IP_HOSTNAME:
		return EndpointTypeIPHostname
	case npb.NetworkEndpoint_IP_HOSTNAME_PORT:
		return EndpointTypeIPHostnamePort
	default:
		return EndpointTypeUnspecified
	}
}

// Options configures a newly constructed Endpoint.
type Options struct {
	IPAddress     string
	AddressFamily AddressFamily
	Hostname      string
	Port          uint32
	HasPort       bool
	Type          EndpointType
}

// Endpoint is an immutable, nil-safe wrapper around Tsunami's NetworkEndpoint proto.
type Endpoint struct {
	proto *npb.NetworkEndpoint
}

// New constructs an immutable Endpoint from opts, inferring AddressFamily and EndpointType when omitted.
func New(opts Options) *Endpoint {
	addrFamily := opts.AddressFamily
	if addrFamily == AddressFamilyUnspecified && opts.IPAddress != "" {
		switch {
		case iputils.IsIPv4(opts.IPAddress):
			addrFamily = AddressFamilyIPv4
		case iputils.IsIPv6(opts.IPAddress):
			addrFamily = AddressFamilyIPv6
		}
	}

	hasIP := opts.IPAddress != "" || addrFamily != AddressFamilyUnspecified
	hasHost := opts.Hostname != ""
	hasPort := opts.Port > 0 || opts.HasPort

	epType := opts.Type
	if epType == EndpointTypeUnspecified {
		epType = inferEndpointType(hasIP, hasHost, hasPort)
	}

	var ipProto *npb.IpAddress
	if hasIP {
		ipProto = npb.IpAddress_builder{
			AddressFamily: addrFamily.ToProto(),
			Address:       opts.IPAddress,
		}.Build()
	}

	var hostProto *npb.Hostname
	if hasHost {
		hostProto = npb.Hostname_builder{Name: opts.Hostname}.Build()
	}

	var portProto *npb.Port
	if hasPort {
		portProto = npb.Port_builder{PortNumber: opts.Port}.Build()
	}

	return &Endpoint{
		proto: npb.NetworkEndpoint_builder{
			Type:      epType.ToProto(),
			IpAddress: ipProto,
			Hostname:  hostProto,
			Port:      portProto,
		}.Build(),
	}
}

func inferEndpointType(hasIP, hasHost, hasPort bool) EndpointType {
	switch {
	case hasIP && hasHost && hasPort:
		return EndpointTypeIPHostnamePort
	case hasIP && hasHost:
		return EndpointTypeIPHostname
	case hasIP && hasPort:
		return EndpointTypeIPPort
	case hasIP:
		return EndpointTypeIP
	case hasHost && hasPort:
		return EndpointTypeHostnamePort
	case hasHost:
		return EndpointTypeHostname
	default:
		return EndpointTypeUnspecified
	}
}

// FromProto wraps a deep copy of p in an Endpoint, returning nil when p is nil.
func FromProto(p *npb.NetworkEndpoint) *Endpoint {
	if p == nil {
		return nil
	}
	return &Endpoint{proto: proto.CloneOf(p)}
}

// Protos converts non-nil Endpoints into cloned Tsunami NetworkEndpoint protos.
func Protos(endpoints []*Endpoint) []*npb.NetworkEndpoint {
	var protos []*npb.NetworkEndpoint
	for _, ep := range endpoints {
		if ep != nil {
			protos = append(protos, ep.Proto())
		}
	}
	return protos
}

// Clone returns a deep copy of the Endpoint, or nil if the receiver is nil.
func (e *Endpoint) Clone() *Endpoint {
	if e == nil || e.proto == nil {
		return nil
	}
	return &Endpoint{proto: proto.CloneOf(e.proto)}
}

// Proto returns a cloned NetworkEndpoint proto, or nil if the receiver is nil.
func (e *Endpoint) Proto() *npb.NetworkEndpoint {
	if e == nil {
		return nil
	}
	return proto.CloneOf(e.proto)
}

// Type returns the EndpointType of the endpoint.
func (e *Endpoint) Type() EndpointType {
	if e == nil || e.proto == nil {
		return EndpointTypeUnspecified
	}
	return EndpointTypeFromProto(e.proto.GetType())
}

// HasHostname reports whether the endpoint has a Hostname submessage set.
func (e *Endpoint) HasHostname() bool {
	return e != nil && e.proto != nil && e.proto.HasHostname()
}

// Hostname returns the endpoint hostname, or an empty string if unset.
func (e *Endpoint) Hostname() string {
	if e == nil || e.proto == nil {
		return ""
	}
	return e.proto.GetHostname().GetName()
}

// HasIPAddress reports whether the endpoint has an IpAddress submessage set.
func (e *Endpoint) HasIPAddress() bool {
	return e != nil && e.proto != nil && e.proto.HasIpAddress()
}

// IPAddress returns the endpoint IP address string, or an empty string if unset.
func (e *Endpoint) IPAddress() string {
	if e == nil || e.proto == nil {
		return ""
	}
	return e.proto.GetIpAddress().GetAddress()
}

// AddressFamily returns the address family of the endpoint IP address.
func (e *Endpoint) AddressFamily() AddressFamily {
	if e == nil || e.proto == nil {
		return AddressFamilyUnspecified
	}
	return AddressFamilyFromProto(e.proto.GetIpAddress().GetAddressFamily())
}

// IsIPv6 reports whether the endpoint IP address uses the IPv6 address family.
func (e *Endpoint) IsIPv6() bool {
	return e.AddressFamily() == AddressFamilyIPv6
}

// HasPort reports whether the endpoint has a Port submessage set.
func (e *Endpoint) HasPort() bool {
	return e != nil && e.proto != nil && e.proto.HasPort()
}

// Port returns the endpoint port number, or 0 if unset.
func (e *Endpoint) Port() uint32 {
	if e == nil || e.proto == nil {
		return 0
	}
	return e.proto.GetPort().GetPortNumber()
}

// Equal reports whether e and other have equal underlying NetworkEndpoint protos.
func (e *Endpoint) Equal(other *Endpoint) bool {
	if e == nil || other == nil {
		return e == other
	}
	return proto.Equal(e.proto, other.proto)
}

// WithPort returns a new Endpoint with the specified port number, preserving host/IP fields.
func (e *Endpoint) WithPort(port uint32) (*Endpoint, error) {
	var portType EndpointType
	switch e.Type() {
	case EndpointTypeIP:
		portType = EndpointTypeIPPort
	case EndpointTypeHostname:
		portType = EndpointTypeHostnamePort
	case EndpointTypeIPHostname:
		portType = EndpointTypeIPHostnamePort
	default:
		return nil, fmt.Errorf("%w: %s", ErrInvalidEndpointType, e.Type())
	}
	return New(Options{
		IPAddress:     e.IPAddress(),
		AddressFamily: e.AddressFamily(),
		Hostname:      e.Hostname(),
		Port:          port,
		HasPort:       true,
		Type:          portType,
	}), nil
}

// WithHostnameOnly returns a copy of the endpoint stripped of its IP address, or nil if unset.
func (e *Endpoint) WithHostnameOnly() *Endpoint {
	if e == nil || e.proto == nil || e.Hostname() == "" {
		return nil
	}
	epType := EndpointTypeHostname
	if e.HasPort() {
		epType = EndpointTypeHostnamePort
	}
	return New(Options{
		Hostname: e.Hostname(),
		Port:     e.Port(),
		HasPort:  e.HasPort(),
		Type:     epType,
	})
}

// WithIPOnly returns a copy of the endpoint stripped of its hostname, or nil if unset.
func (e *Endpoint) WithIPOnly() *Endpoint {
	if e == nil || e.proto == nil || e.IPAddress() == "" {
		return nil
	}
	epType := EndpointTypeIP
	if e.HasPort() {
		epType = EndpointTypeIPPort
	}
	return New(Options{
		IPAddress:     e.IPAddress(),
		AddressFamily: e.AddressFamily(),
		Port:          e.Port(),
		HasPort:       e.HasPort(),
		Type:          epType,
	})
}

// Host returns the canonical host string for the endpoint.
func (e *Endpoint) Host() (string, error) {
	ip := e.IPAddress()
	hostname := e.Hostname()

	switch {
	case ip != "" && hostname != "":
		return fmt.Sprintf("%s_%s", ip, hostname), nil
	case ip != "":
		return ip, nil
	case hostname != "":
		return hostname, nil
	default:
		return "", ErrEndpointMissingAddress
	}
}

// URIAuthority returns the primary URI authority for the endpoint.
func (e *Endpoint) URIAuthority() (string, error) {
	authorities, err := e.URIAuthorities()
	if err != nil {
		return "", err
	}
	return authorities[0], nil
}

// URIAuthorities returns all URI authorities for the endpoint, ordered hostname-first.
func (e *Endpoint) URIAuthorities() ([]string, error) {
	var authorities []string

	if hostname := e.Hostname(); hostname != "" {
		if e.HasPort() {
			authorities = append(authorities, fmt.Sprintf("%s:%d", hostname, e.Port()))
		} else {
			authorities = append(authorities, hostname)
		}
	}

	if address := e.IPAddress(); address != "" {
		if e.IsIPv6() {
			address = fmt.Sprintf("[%s]", address)
		}

		if e.HasPort() {
			authorities = append(authorities, fmt.Sprintf("%s:%d", address, e.Port()))
		} else {
			authorities = append(authorities, address)
		}
	}

	if len(authorities) == 0 {
		return nil, ErrEndpointMissingAddress
	}

	return authorities, nil
}
