# Package `http`

Package `http` provides Goonami's pluggable HTTP client abstraction, registry,
and request-handling utilities. Concrete client backends register factories via
`Register`, allowing callers to obtain metrics-instrumented and optionally
rate-limit-retriable clients through `NewClient` or `SharedClient` based on the
core scanner configuration. It also defines `ClientOptions` for per-client
cookie, TLS, redirect, authority-scope, and path-filtering policies, along with
helpers for bounded response-body reads and destructive URL path filtering.

## Services

-   **`Client` and `CreateHTTPClientFn`**: `Client` defines the common
    `Do(*http.Request) (*http.Response, error)` interface implemented by Goonami
    HTTP backends, and `CreateHTTPClientFn` is the factory signature
    `func(*config.Config, *ClientOptions) (Client, error)` used to construct
    them.
-   **`Register` and `CurrentClientName`**: `Register(name, factory)` registers
    a named `CreateHTTPClientFn` implementation in the package-level client
    registry. `CurrentClientName(cfg)` returns the active client backend name
    configured in `cfg.GlobalConfig().GetHttp().GetClient()`.
-   **`NewClient`, `SharedClient`, `InitSharedClient`, and
    `SharedClientAllowingForbiddenPaths`**: `NewClient(cfg, options)` resolves
    forbidden path patterns via `ForbiddenPaths(cfg)`, merges any
    `options.ExtraForbiddenPaths`, instantiates the registered client backend
    selected by `CurrentClientName(cfg)`, wraps it to record
    `metrics.HTTPRequests` and transport-level `metrics.HTTPRequestErrors`, adds
    HTTP 429 exponential-backoff/`Retry-After` retries when
    `options.RetryOnRateLimit` is enabled, and wraps direct `Do` calls in
    forbidden-path filtering unless `options.AllowForbiddenPaths` is true
    (redirects remain checked against `ForbiddenPaths`). `InitSharedClient(cfg)`
    lazily initializes the process-wide singleton `Client` once and returns any
    error; `SharedClient(cfg)` returns it (panicking on error);
    `SharedClientAllowingForbiddenPaths(cfg, disableFollowRedirects)` returns a
    shared client that bypasses direct `Do` forbidden-path filtering while
    preserving redirect checks.
-   **`ClientOptions` and `DefaultClientOptions`**: `ClientOptions` configures
    ephemeral client behavior (`StoreCookies`, `EnforceTLSCertVerification`,
    `DisableFollowRedirects`, `AllowedAuthorities`, `ForbiddenPaths`,
    `ExtraForbiddenPaths`, `AllowForbiddenPaths`, `AllowRedirect`, and
    `RetryOnRateLimit`). `DefaultClientOptions()` disables cookie storage, TLS
    verification, rate-limit retries, and `AllowForbiddenPaths`, enables
    redirects across any authority, and populates `ForbiddenPaths` from the
    default forbidden path patterns.
-   **`ClientOptions.LoadAuthorities`, `IsAuthorityAllowed`, and
    `IsRedirectAllowed`**: `LoadAuthorities(service)` populates
    `AllowedAuthorities` from a `NetworkService` endpoint via
    `netendpoint.ToURIAuthorities` (returning `nil` when no endpoint is set).
    `IsAuthorityAllowed(targetURL)` checks host and port scope (resolving
    default HTTP/HTTPS ports and IPv6 brackets), and
    `IsRedirectAllowed(targetURL)` combines redirect enablement, authority
    scope, `ForbiddenPaths`/`ExtraForbiddenPaths`, and any custom
    `AllowRedirect` predicate.
-   **`DefaultForbiddenPathPatterns`, `ForbiddenPaths`, and
    `IsURLPathForbidden`**: `DefaultForbiddenPathPatterns()` returns a cloned
    slice of case-insensitive, word-boundary-anchored regex strings that block
    destructive or lifecycle keywords (`abort`, `delete`, `drop`, `hup`,
    `kill`/`killall`, `quit`, `remove`) without matching benign substrings.
    `ForbiddenPaths(cfg)` compiles `globalcfg.http.forbidden_paths` or returns
    the defaults when empty/unset. `IsURLPathForbidden(targetURL, forbidden)`
    canonicalizes the URL path and unescapes the query string before matching
    against `forbidden`, ignoring the scheme and authority.
-   **`ReadBody`**: `ReadBody(resp, maxsize)` reads up to `maxsize` bytes from
    `resp.Body` using `io.LimitReader` so memory allocates proportionally to the
    actual response size (callers without a specific limit should pass
    `cfg.MaxHTTPResponseBodySizeBytes()`). It returns `nil, nil` if `resp` or
    `resp.Body` is `nil`, an empty slice and `nil` error on an empty body, the
    full payload when its length is at most `maxsize`, or the first `maxsize`
    bytes alongside `ErrPageTooBig` when the body exceeds `maxsize`.
-   **Sentinel Errors (`ErrPageTooBig`, `ErrRateLimited`, `ErrForbiddenPath`,
    `ErrInvalidForbiddenPath`)**: `ErrPageTooBig` is returned when a response
    body exceeds the maximum allowed byte size (such as in `ReadBody`).
    `ErrRateLimited` is returned when `RetryOnRateLimit` is enabled and HTTP 429
    responses persist across all configured attempts or return a `Retry-After`
    delay exceeding `globalcfg.http.max_retry_after_seconds`. `ErrForbiddenPath`
    is returned when a direct request targets a forbidden URL path, and
    `ErrInvalidForbiddenPath` is returned when a configured pattern fails to
    compile.

## Usage

```go
package example

import (
    "context"
    "errors"
    "net/http"

    "github.com/google/goonami-scanner/core/config"
    goohttp "github.com/google/goonami-scanner/core/net/http"

    nspb "github.com/google/tsunami-security-scanner/proto/go/network_service_go_proto"
)

func fetchBounded(
    ctx context.Context, cfg *config.Config, targetURL string,
) ([]byte, error) {
    req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
    if err != nil {
        return nil, err
    }

    resp, err := goohttp.SharedClient(cfg).Do(req)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()

    body, err := goohttp.ReadBody(resp, 4096)
    if errors.Is(err, goohttp.ErrPageTooBig) {
        return nil, nil
    }
    return body, err
}

func newScopedClient(
    cfg *config.Config, service *nspb.NetworkService,
) (goohttp.Client, error) {
    opts := goohttp.DefaultClientOptions()
    opts.StoreCookies = true
    opts.RetryOnRateLimit = true
    if err := opts.LoadAuthorities(service); err != nil {
        return nil, err
    }
    return goohttp.NewClient(cfg, opts)
}
```
