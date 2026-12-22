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

// Package nmap provides a port scanner that uses nmap.
package nmap

import (
	"context"
	"errors"

	"github.com/google/goonami-scanner/common/clients/nmap"
	"github.com/google/goonami-scanner/core/config"
	"github.com/google/goonami-scanner/core/log"
	"github.com/google/goonami-scanner/core/module"
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
	"github.com/google/goonami-scanner/core/report"
)

const (
	moduleName = "ps/nmap"
)

var (
	// ErrNoOutput is returned when the nmap output is nil.
	ErrNoOutput = errors.New("nmap output is nil")

	// ErrInvalidHostsCount is returned when the number of hosts in the nmap output is not 1.
	ErrInvalidHostsCount = errors.New("invalid number of hosts in nmap output")

	// ErrInvalidAddressType is returned when the address type in the nmap output is invalid.
	ErrInvalidAddressType = errors.New("invalid address type in nmap output")

	// ErrNoAddressOrHostname is returned when there are no addresses or hostnames in the nmap output.
	ErrNoAddressOrHostname = errors.New("expected at least one address or hostname in nmap output")
)

type nmapClient interface {
	Run(ctx context.Context, target string) (*nmap.OutputXML, error)
}

// Module implements the portscan.Module interface for nmap.
type Module struct {
	*module.BaseModule
	config *config.Config
	client nmapClient
}

func init() {
	module.RegisterPortScanner(moduleName, New)
}

// New creates a new nmap module.
func New(ctx context.Context, config *config.Config) (module.PortScanner, error) {
	return &Module{
		BaseModule: module.NewBaseModule(moduleName),
		config:     config,
		client:     nmap.New(config),
	}, nil
}

// Scan performs a port scan using nmap.
func (m *Module) Scan(ctx context.Context, target string) (*report.PortScan, error) {
	results, err := m.client.Run(ctx, target)
	if err != nil {
		return nil, err
	}

	return processResults(ctx, results)
}

func processResults(ctx context.Context, results *nmap.OutputXML) (*report.PortScan, error) {
	if results == nil {
		return nil, ErrNoOutput
	}

	// The client currently only supports a single target.
	if len(results.Hosts) != 1 {
		return nil, ErrInvalidHostsCount
	}

	host := results.Hosts[0]
	if host.Status.State != "up" {
		return nil, nil
	}

	endpoint, err := parseNetworkEndpoint(&host)
	if err != nil {
		return nil, err
	}

	result := report.NewPortScan(endpoint)

	for _, port := range host.Ports.Ports {
		if port.State.State != "open" {
			continue
		}

		service, err := parseService(ctx, endpoint, &port)
		if err != nil {
			return nil, err
		}

		if service == nil {
			continue
		}

		result.AddService(service)
	}

	return result, nil
}

func parseNetworkEndpoint(host *nmap.Host) (*netendpoint.Endpoint, error) {
	var opts netendpoint.Options

	if len(host.Hostnames.Hostnames) > 0 && len(host.Addresses) > 0 {
		opts.Type = netendpoint.EndpointTypeIPHostname
	} else if len(host.Hostnames.Hostnames) > 0 {
		opts.Type = netendpoint.EndpointTypeHostname
	} else if len(host.Addresses) > 0 {
		opts.Type = netendpoint.EndpointTypeIP
	} else {
		return nil, ErrNoAddressOrHostname
	}

	if len(host.Addresses) > 0 {
		opts.IPAddress = host.Addresses[0].Addr
		switch host.Addresses[0].AddrType {
		case "ipv4":
			opts.AddressFamily = netendpoint.AddressFamilyIPv4
		case "ipv6":
			opts.AddressFamily = netendpoint.AddressFamilyIPv6
		default:
			return nil, ErrInvalidAddressType
		}
	}

	if len(host.Hostnames.Hostnames) > 0 {
		opts.Hostname = host.Hostnames.Hostnames[0].Name
	}

	return netendpoint.New(opts), nil
}

func parseService(ctx context.Context, endpoint *netendpoint.Endpoint, port *nmap.Port) (*netservice.NetworkService, error) {
	portEndpoint, err := netendpoint.WithPort(endpoint, uint32(port.PortID))
	if err != nil {
		return nil, err
	}

	opts := netservice.Options{
		Endpoint:    portEndpoint,
		ServiceName: "unknown",
	}

	switch port.Protocol {
	case "tcp":
		opts.TransportProtocol = netendpoint.TransportProtocolTCP
	case "udp":
		opts.TransportProtocol = netendpoint.TransportProtocolUDP
	case "sctp":
		opts.TransportProtocol = netendpoint.TransportProtocolSCTP
	default:
		log.WarnContextf(ctx, "skipping unknown protocol in nmap output: %s", port.Protocol)
		return nil, nil
	}

	if port.Service == nil {
		return netservice.New(opts), nil
	}

	opts.ServiceName = port.Service.Name
	opts.CPEs = append(opts.CPEs, port.Service.CPE...)

	if port.Service.Product != "" {
		opts.SoftwareName = port.Service.Product
	}

	if port.Service.Version != "" {
		opts.Versions = []string{port.Service.Version}
	}

	for _, script := range port.Scripts {
		if err := parseScripts(ctx, &script, &opts); err != nil {
			return nil, err
		}
	}

	return netservice.New(opts), nil
}

func parseScripts(ctx context.Context, script *nmap.Script, opts *netservice.Options) error {
	switch script.ID {
	case "http-methods":
		return parseScriptHTTPMethods(script, opts)
	case "ssl-enum-ciphers":
		return parseScriptSSLCiphers(script, opts)
	// silently ignored
	case "http-server-headers", "ssl-cert", "fingerprint-strings":
		return nil
	default:
		log.WarnContextf(ctx, "ignoring unsupported script: %s", script.ID)
		return nil
	}
}

// parseScriptHTTPMethods parses the `http-methods` script output.
func parseScriptHTTPMethods(script *nmap.Script, opts *netservice.Options) error {
	for _, table := range script.Tables {
		if table.Key == "Supported Methods" {
			for _, elem := range table.Elems {
				opts.SupportedHTTPMethods = append(opts.SupportedHTTPMethods, elem.Value)
			}
		}
	}

	return nil
}

// parseScriptSSLCiphers parses the `ssl-enum-ciphers` script output.
func parseScriptSSLCiphers(script *nmap.Script, opts *netservice.Options) error {
	for _, table := range script.Tables {
		opts.SupportedSSLVersions = append(opts.SupportedSSLVersions, table.Key)
	}

	return nil
}
