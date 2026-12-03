# Package `cve202697229`

Package `cve202697229` implements the `dt/cve202697229` vulnerability detector
for the GitLab CI/CD Onigmo regular expression compiler signed 32-bit integer
overflow RCE vulnerability (`CVE-2026-97229`).

## Services

-   **`init` (Plugin Registration)**: Blank-importing the package registers the
    detector under `"dt/cve202697229"` via `module.RegisterDetector`.
-   **`Module` (`dt/cve202697229`)**: Implements `module.VulnDetector` for
    HTTP(S) services identified via `netservice.IsWebService`.
-   **`New`**: Constructs a `dt/cve202697229` detector instance honoring
    `EnableSelfRegistrationFlag` (`--cve_2026_97229_enable_self_registration`).
-   **Differential CI Lint Verification**: Confirms a GitLab web instance on
    `/users/sign_in`, authenticates via bounded well-known default credentials
    (or, when `EnableSelfRegistrationFlag` is enabled, creates and deletes an
    ephemeral private empty project when no writable project exists under
    default credentials or self-registers and deletes both an ephemeral user and
    private empty project when open sign-up is active), validates that a benign
    `rules:exists:regexp` CI configuration compiles cleanly on
    `/<project>/-/ci/lint`, and verifies whether a 64-byte absent-operator
    inline-comment quantifier pattern overflows 32-bit signed compilation length
    in Onigmo (`undefined error code`) without crashing or allocating unrolled
    bytecode.

## Usage

Import the package for side-effect registration in the scanner binary:

```go
import (
    _ "github.com/google/goonami-scanner/plugins/detectors/cve202697229"
)
```
