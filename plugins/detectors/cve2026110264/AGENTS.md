# Package `cve2026110264`

Package `cve2026110264` provides a Goonami vulnerability detector
(`dt/cve2026110264`) for CVE-2026-110264 (GitLab CE/EE `org-ruby` Org-mode
`#+TODO:` keyword Onigmo 16-bit `MemNumType` range-repeat integer overflow
remote code execution).

## Services

-   **`init` (Plugin Registration)**: Blank-importing the package registers the
    detector under `"dt/cve2026110264"` via `module.RegisterDetector`.
-   **`New(ctx context.Context, cfg *config.Config) (module.VulnDetector,
    error)`**: Constructs a new `*Module`.
-   **`(*Module).Advisories`**: Returns the static base vulnerability advisory
    (`GOOGLE` / `CVE-2026-110264`, related `CVE` / `CVE-2026-110264`,
    `Severity_CRITICAL`) supported by the detector.
-   **`(*Module).Detect(ctx context.Context, service
    *netservice.NetworkService)`**:
    Verifies whether the target GitLab instance renders `.org` previews through
    an unescaped `Orgmode::Headline#parse_keywords` regex compiled by an
    unpatched Onigmo engine that overflows the signed 16-bit `MemNumType`
    (`reg->num_repeat`) counter past 32,767 range-repeat quantifiers.

## Usage

Blank-import the package to register the detector in a Goonami binary:

```go
import (
    _ "github.com/google/goonami-scanner/plugins/detectors/cve2026110264"
)
```
