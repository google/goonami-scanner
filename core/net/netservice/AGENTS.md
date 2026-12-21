# Package `netservice`

Package `netservice` wraps Tsunami `*nspb.NetworkService` protobuf messages in
Goonami's concurrency-safe `*netservice.NetworkService` type and provides
methods for inspecting, addressing, cloning, and updating target service
metadata and web crawl state. Each `NetworkService` guards reads and writes with
an internal `sync.RWMutex`. It determines whether a target service supports
SSL/TLS, TCP, or HTTP, and builds `http://` or `https://` base URLs from the
service's `NetworkEndpoint` for HTTP clients, LLM tools, and templated
detectors. It also appends and queries `*wcpb.CrawlResult` entries stored in the
service's `WebServiceContext`, resolving relative or absolute URIs against the
primary web root.

## Services

-   **`NetworkService`, `FromProto`, `FromProtos`, `ToProtos`, `Proto`, and
    `Clone`**: `NetworkService` wraps `*nspb.NetworkService` with a
    `sync.RWMutex`. `FromProto(service)` wraps a proto (returning `nil` if
    `service == nil`), `FromProtos` and `ToProtos` convert slices,
    `(*NetworkService).Proto()` returns a deep copy of the underlying
    `*nspb.NetworkService` (or `nil` on a `nil` receiver), and
    `(*NetworkService).Clone()` returns a deep copy with an independent mutex.
-   **`Endpoint`, `HasEndpoint`, `Hostname`, `IPAddress`, `Port`, `Host`,
    `URIAuthority`, `URIAuthorities`, `TargetInfo`, `ServiceName`,
    `SoftwareName`, `WebSoftwareName`, `TransportProtocol`, `IsTCP`,
    `ApplicationRoot`, and `CrawlResults`**: Nil-safe, read-locked accessors for
    a deep copy of the service's `NetworkEndpoint` (`nil` when unset), endpoint
    presence, scalar endpoint fields (`Hostname`, `IPAddress`, `Port`),
    formatted host and URI authority strings (`Host`, `URIAuthority`,
    `URIAuthorities`), a `TargetInfo` proto builder (`TargetInfo`), service
    name, software name, web software name, transport protocol, TCP/unspecified
    transport check (`IsTCP`), web application root, and a shallow-cloned
    `*wcpb.CrawlResult` slice (`CrawlResults`).
-   **`SetEndpoint`, `AddSupportedSSLVersion`, `AddSupportedHTTPMethod`, and
    `SetWebIdentity`**: Nil-safe, write-locked mutators for replacing the
    endpoint (`SetEndpoint`), appending deduplicated TLS versions or HTTP
    methods (`AddSupportedSSLVersion`, `AddSupportedHTTPMethod`), and recording
    identified software, versions, and application root (`SetWebIdentity`).
-   **`HasTLS` and `IsWebService`**: `(*NetworkService).HasTLS() bool` reports
    whether the service lists any `SupportedSslVersions`, and
    `(*NetworkService).IsWebService() bool` reports whether it lists any
    `SupportedHttpMethods`.
-   **`BuildWebRoot` and `BuildAllWebRoots`**:
    `(*NetworkService).BuildAllWebRoots() ([]string, error)` formats `http://`
    or `https://` base URLs (chosen via `HasTLS`) from
    `netendpoint.ToURIAuthorities(s.Endpoint())`, ordering hostname-based URLs
    ahead of IP-based URLs and propagating errors such as
    `netendpoint.ErrEndpointMissingAddress`.
    `(*NetworkService).BuildWebRoot() (string, error)` returns the first URL
    from `BuildAllWebRoots` without a trailing slash, prioritizing the hostname
    so HTTP virtual-host matching succeeds.
-   **`AddCrawlResults`**: `(*NetworkService).AddCrawlResults(crawlResults
    []*wcpb.CrawlResult)` appends `crawlResults` to
    `WebServiceContext.CrawlResults` under the write lock, initializing
    `ServiceContext` and `WebServiceContext` when missing.
-   **`GetCrawlContent` and `WasCrawled`**: `(*NetworkService).GetCrawlContent(
    uri string) ([]byte, wcpb.CrawlContentType, bool)` resolves relative or
    absolute `uri` values against `BuildWebRoot()` and returns the first
    matching `CrawlResult` content, `CrawlContentType`, and `true`, or
    `(nil, wcpb.CrawlContentType_CONTENT_TYPE_UNSPECIFIED, false)` when
    unresolved or absent.
    `(*NetworkService).WasCrawled(uri string) bool` wraps `GetCrawlContent` to
    report whether the resolved `uri` appears in the service's crawl results.
-   **`AddVulnerability` and `Vulnerabilities`**:
    `(*NetworkService).AddVulnerability(vuln, vulnType)` clones non-nil
    `*finding.Vulnerability` payloads into a `finding.Finding` with
    `finding.VulnType` and the current timestamp under the write lock, and
    `(*NetworkService).Vulnerabilities()` returns cloned `[]finding.Finding`
    snapshots.

## Usage

```go
import (
  "fmt"

  "github.com/google/goonami-scanner/core/net/netservice"
  wcpb "github.com/google/tsunami-security-scanner/proto/go/web_crawl_go_proto"
)

func recordAndReadPage(
    service *netservice.NetworkService,
    payload []byte,
) ([]byte, error) {
  if !service.IsWebService() {
    return nil, fmt.Errorf("target is not an HTTP web service")
  }

  webRoot, err := service.BuildWebRoot()
  if err != nil {
    return nil, err
  }

  targetURL := webRoot + "/login"
  result := wcpb.CrawlResult_builder{
    CrawlTarget:      wcpb.CrawlTarget_builder{Url: targetURL}.Build(),
    Content:          payload,
    CrawlContentType: wcpb.CrawlContentType_CONTENT_TYPE_RAW,
  }.Build()
  service.AddCrawlResults([]*wcpb.CrawlResult{result})

  if body, _, ok := service.GetCrawlContent("/login"); ok {
    return body, nil
  }
  return nil, nil
}
```
