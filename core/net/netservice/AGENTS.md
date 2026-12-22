# Package `netservice`

Package `netservice` wraps Tsunami `*nspb.NetworkService` protobuf messages in
Goonami's concurrency-safe `*netservice.NetworkService` type and provides
methods for inspecting, addressing, cloning, and updating target service
metadata and web crawl state. Each `NetworkService` guards reads and writes with
an internal `sync.RWMutex`. It determines whether a target service supports
SSL/TLS, TCP, or HTTP, and builds `http://` or `https://` base URLs from the
service's `NetworkEndpoint` for HTTP clients, LLM tools, and templated
detectors. It also appends and queries `crawl.Result` entries stored in the
service's `WebServiceContext`, resolving relative or absolute URIs against the
primary web root.

## Services

-   **`NetworkService`, `Options`, `New`, `FromProto`, `FromProtos`, `ToProtos`,
    `Proto`, and `Clone`**: `NetworkService` wraps `*nspb.NetworkService` with a
    `sync.RWMutex`. `New(Options)` constructs a standalone `NetworkService`
    without raw protos, `FromProto(service)` wraps a proto (returning `nil` if
    `service == nil`), `FromProtos` and `ToProtos` convert slices,
    `(*NetworkService).Proto()` returns a deep copy of the underlying
    `*nspb.NetworkService` (or `nil` on a `nil` receiver), and
    `(*NetworkService).Clone()` returns a deep copy with an independent mutex.
-   **`Endpoint`, `HasEndpoint`, `Hostname`, `IPAddress`, `Port`, `Host`,
    `URIAuthority`, `URIAuthorities`, `TargetInfo`, `ServiceName`,
    `SoftwareName`, `Versions`, `CPEs`, `SupportedHTTPMethods`,
    `SupportedSSLVersions`, `WebSoftwareName`, `HasWebSoftware`, `WebVersions`,
    `TransportProtocol`, `IsTCP`, `ApplicationRoot`, and `CrawlResults`**:
    Nil-safe, read-locked accessors for an immutable `*netendpoint.Endpoint`
    wrapper (`nil` when unset), endpoint presence, scalar endpoint fields
    (`Hostname`, `IPAddress`, `Port`), formatted host and URI authority strings
    (`Host`, `URIAuthority`, `URIAuthorities`), a `TargetInfo` proto builder
    (`TargetInfo`), service name, software name and versions, CPEs, supported
    HTTP methods and SSL/TLS versions, web software name, web presence/version
    helpers, `netendpoint.TransportProtocol`, TCP/unspecified transport check
    (`IsTCP`), web application root, and cloned `*crawl.Result` wrappers
    (`CrawlResults`).
-   **`SetEndpoint`, `AddSupportedSSLVersion`, `AddSupportedHTTPMethod`, and
    `SetWebIdentity`**: Nil-safe, write-locked mutators for replacing the
    endpoint (`*netendpoint.Endpoint`), appending deduplicated TLS versions or
    HTTP methods (`AddSupportedSSLVersion`, `AddSupportedHTTPMethod`), and
    recording identified software, versions, and application root
    (`SetWebIdentity`).
-   **`HasTLS` and `IsWebService`**: `(*NetworkService).HasTLS() bool` reports
    whether the service lists any `SupportedSslVersions`, and
    `(*NetworkService).IsWebService() bool` reports whether it lists any
    `SupportedHttpMethods`.
-   **`BuildWebRoot` and `BuildAllWebRoots`**:
    `(*NetworkService).BuildAllWebRoots() ([]string, error)` formats `http://`
    or `https://` base URLs (chosen via `HasTLS`) from
    `s.Endpoint().URIAuthorities()`, ordering hostname-based URLs ahead of
    IP-based URLs and propagating errors such as
    `netendpoint.ErrEndpointMissingAddress`.
    `(*NetworkService).BuildWebRoot() (string, error)` returns the first URL
    from `BuildAllWebRoots` without a trailing slash, prioritizing the hostname
    so HTTP virtual-host matching succeeds.
-   **`AddCrawlResults`**: `(*NetworkService).AddCrawlResults(crawlResults
    []*crawl.Result)` clones and appends non-nil `crawlResults` to
    `WebServiceContext.CrawlResults` under the write lock, initializing
    `ServiceContext` and `WebServiceContext` when missing.
-   **`GetCrawlContent` and `WasCrawled`**: `(*NetworkService).GetCrawlContent(
    uri string) ([]byte, crawl.ContentType, bool)` resolves relative or absolute
    `uri` values against `BuildWebRoot()` and returns a copy of the first
    matching crawl content, `crawl.ContentType`, and `true`, or
    `(nil, crawl.ContentTypeUnspecified, false)` when unresolved or absent.
    `(*NetworkService).WasCrawled(uri string) bool` wraps `GetCrawlContent` to
    report whether the resolved `uri` appears in the service's crawl results.
-   **`AddVulnerability` and `Vulnerabilities`**:
    `(*NetworkService).AddVulnerability(ctx, vuln, vulnType)` clones non-nil
    `*finding.Vulnerability` payloads into a `finding.Finding` with
    `finding.VulnType` and the current timestamp under the write lock, logs the
    report via `log.VulnContextf` / `log.VulnContext` (when
    `vulnType.IsFinding()`, using `log.ModuleFromContext(ctx)` when present),
    and `(*NetworkService).Vulnerabilities()` returns cloned `[]finding.Finding`
    snapshots.

## Usage

```go
import (
  "fmt"

  "github.com/google/goonami-scanner/core/net/crawl"
  "github.com/google/goonami-scanner/core/net/netservice"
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
  result := crawl.New(crawl.Options{
    URL:         targetURL,
    Content:     payload,
    ContentType: crawl.ContentTypeRaw,
  })
  service.AddCrawlResults([]*crawl.Result{result})

  if body, _, ok := service.GetCrawlContent("/login"); ok {
    return body, nil
  }
  return nil, nil
}
```
