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

package report

import (
	"github.com/google/goonami-scanner/core/net/netservice"

	npb "github.com/google/tsunami-security-scanner/proto/go/network_go_proto"
	nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
)

func testEndpoint(host string, port uint32) *npb.NetworkEndpoint {
	return npb.NetworkEndpoint_builder{
		Type:     npb.NetworkEndpoint_HOSTNAME_PORT,
		Hostname: npb.Hostname_builder{Name: host}.Build(),
		Port:     npb.Port_builder{PortNumber: port}.Build(),
	}.Build()
}

func testService(host string, port uint32, name string) *netservice.NetworkService {
	return netservice.FromProto(nspb.NetworkService_builder{
		NetworkEndpoint: testEndpoint(host, port),
		ServiceName:     name,
	}.Build())
}
