# Package `sglangtensorrce`

Package `sglangtensorrce` provides a Goonami vulnerability detector
(`dt/sglangtensorrce`) for unauthenticated SGLang HTTP servers vulnerable to
unsafe Python pickle deserialization in `POST /update_weights_from_tensor`
(`CVE-2025-10164` and `CVE-2026-86793`).

## Services

-   **`init` (Plugin Registration)**: Blank-importing the package registers
    the detector under `"dt/sglangtensorrce"` via `module.RegisterDetector`.
-   **`New(ctx context.Context, cfg *config.Config) (module.VulnDetector,
    error)`**: Constructs a new `*Module`.
-   **`(*Module).Advisories`**: Returns the static base vulnerability advisory
    (`GOOGLE` / `SGLANG_UPDATE_WEIGHTS_FROM_TENSOR_RCE`, `Severity_CRITICAL`)
    with related CVE IDs `CVE-2026-86793` and `CVE-2025-10164`.
-   **`Module` / `(*Module).Detect(ctx context.Context, service
    *netservice.NetworkService)`**: Preflights `GET /model_info` (or legacy
    `GET /get_model_info`) and `GET /server_info` (or legacy
    `GET /get_server_info`), sends a non-destructive Protocol-2 pickle payload
    via `POST /update_weights_from_tensor` invoking `urllib.request.urlopen`
    inside a joined daemon `threading.Thread` toward the Tsunami Callback
    Server, and records a `finding.VulnTypeVerified` finding on `service`
    only when TCS confirms an out-of-band interaction.

## Usage

Blank-import the package to register the detector in a Goonami binary:

```go
import (
    _ "github.com/google/goonami-scanner/plugins/detectors/sglangtensorrce"
)
```
