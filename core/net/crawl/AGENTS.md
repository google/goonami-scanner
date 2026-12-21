# Package `crawl`

Package `crawl` provides Goonami's immutable `*crawl.Result` wrapper over
Tsunami's `web_crawl_go_proto.CrawlResult` message along with Go domain types
`ContentType`, `HTTPHeader`, and `Options`. Values clone mutable byte slices,
response headers, and protobuf messages on input and output so fingerprinters
and detectors can read crawl records concurrently without data races.

## Services

-   **`Result`, `Options`, `New`, `FromProto`, `Proto`, `Clone`, and
    `Equal`**: Immutable, nil-safe wrapper over `*wcpb.CrawlResult` with
    accessors (`URL`, `Depth`, `ResponseCode`, `HTTPContentType`, `Content`,
    `ContentType`, `Headers`, and case-insensitive `Header`).
-   **`ContentType`, `ContentTypeUnspecified`, `ContentTypeHash`,
    `ContentTypeRaw`, and `ContentTypeFromProto`**: Go enum classifying whether
    `Content` stores raw body bytes or a content hash, with `String` and
    `ToProto` conversions.
-   **`HTTPHeader`**: Key/value response header representation returned by
    `Result.Headers()` and accepted via `Options.Headers`.

## Usage

```go
package example

import "github.com/google/goonami-scanner/core/net/crawl"

func recordPage(url string, payload []byte) *crawl.Result {
  return crawl.New(crawl.Options{
    URL:         url,
    Content:     payload,
    ContentType: crawl.ContentTypeRaw,
  })
}
```
