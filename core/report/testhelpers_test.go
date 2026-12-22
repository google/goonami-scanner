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
	"github.com/google/goonami-scanner/core/net/netendpoint"
	"github.com/google/goonami-scanner/core/net/netservice"
)

func testEndpoint(host string, port uint32) *netendpoint.Endpoint {
	return netendpoint.New(netendpoint.Options{
		Type:     netendpoint.EndpointTypeHostnamePort,
		Hostname: host,
		Port:     port,
	})
}

func testService(host string, port uint32, name string) *netservice.NetworkService {
	return netservice.New(netservice.Options{
		Endpoint:    testEndpoint(host, port),
		ServiceName: name,
	})
}
