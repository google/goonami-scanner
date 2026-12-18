# Package `rabbitmqoauthproxy`

Package `rabbitmqoauthproxy` provides a Goonami vulnerability detector
(`dt/rabbitmqoauthproxy`) for GHSA-cfvg-5q96-8mhm (RabbitMQ Management Plugin
OAuth2 token proxy authentication bypass).

## Services

-   **`init` (Plugin Registration)**: Blank-importing the package registers the
    detector under `"dt/rabbitmqoauthproxy"` via `module.RegisterDetector`.
-   **`New`**: Constructs a new `*Module` implementing `module.VulnDetector`
    for the detector given `ctx context.Context` and `cfg *config.Config`.
-   **`(*Module).Advisories`**: Returns the static base vulnerability advisory
    (`GOOGLE` / `GHSA-cfvg-5q96-8mhm`, related `GHSA` / `GHSA-cfvg-5q96-8mhm`,
    `Severity_CRITICAL`) supported by the detector.
-   **`(*Module).Detect(ctx context.Context, service
    *netservice.NetworkService)`**:
    Probes web services (`netservice.IsWebService(service)`) port-agnostically
    by reading `/js/oidc-oauth/bootstrap.js`, testing `client_credentials`
    token minting at `/js/oidc-oauth/token-endpoint/:id`, validating JWS
    structure, and checking `/api/whoami` without logging or storing raw
    `access_token` values in `AdditionalDetail`.

## Usage

Blank-import the package to register the detector in a Goonami binary:

```go
import (
    _ "github.com/google/goonami-scanner/plugins/detectors/rabbitmqoauthproxy"
)
```

## Guidelines

-   Keep `Detect` port-agnostic via `netservice.IsWebService(service)` so
    RabbitMQ Management listeners on custom HTTP/HTTPS ports are evaluated.
-   Never log or store raw minted OAuth2 `access_token` values in
    `AdditionalDetail` reports; record only structural JWS metadata (`alg`,
    subject/client claim, resource server ID, and `/api/whoami` state).
-   Maintain table-driven unit tests with lowercase underscore case names
    covering vulnerable brokers, patched `unsupported_grant_type` brokers, scope
    fallbacks, echo-server rejection, and malformed JWT validation.
