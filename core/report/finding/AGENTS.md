# Package `finding`

Package `finding` provides shared vulnerability finding types used across
Goonami's network service wrapper, detectors, and scan reports without
introducing circular dependencies between `netservice` and `report`.

## Services

-   **`Severity` (`SeverityUnspecified`, `SeverityMinimal`, `SeverityLow`,
    `SeverityMedium`, `SeverityHigh`, `SeverityCritical`)**: Impact severity
    enum with `ToProto()`, `SeverityFromProto(vulnpb.Severity)`, and `String()`.
-   **`ID` & `TextDetail`**: Structured vulnerability identifier (`Publisher`,
    `Value`, `Link`) and UTF-8 text evidence record (`Description`, `Text`).
-   **`Vulnerability` (`NewVulnerability`, `VulnerabilityFromProto`, `Clone`,
    `Proto`, `AddTextDetail`, `TextDetails`, accessors)**: Concurrency-safe,
    nil-safe wrapper around `*vulnpb.Vulnerability` constructed from
    `VulnerabilityOptions`.
-   **`VulnerabilityList` (`NewVulnerabilityList`, `VulnerabilityListFromProto`,
    `Add`, `Vulnerabilities`, `ToProto`)**: Concurrency-safe collection of
    `*Vulnerability` entries with protobuf list conversion.
-   **`VulnType` (`VulnTypeUnknown`, `VulnTypeSafe`, `VulnTypePresent`,
    `VulnTypeVerified`)**: Confidence classification for a recorded finding,
    with `IsFinding() bool`, `DetectionStatus(VulnType)`, and
    `VulnTypeFromDetectionStatus(dpb.DetectionStatus)` conversions at Tsunami
    proto boundaries.
-   **`Finding` (`New`, `Clone`, `IsFinding`)**: Vulnerability record combining
    a `*vulnpb.Vulnerability`, a `VulnType`, and a `time.Time` timestamp. `New`
    clones the vulnerability proto and records the current timestamp, and
    `Clone` deep-copies the underlying proto.

## Usage

```go
import (
  "github.com/google/goonami-scanner/core/net/netservice"
  "github.com/google/goonami-scanner/core/report/finding"

  vulnpb "github.com/google/tsunami-security-scanner/proto/go/vulnerability_go_proto"
)

func recordVerified(svc *netservice.NetworkService, v *vulnpb.Vulnerability) {
  svc.AddVulnerability(v, finding.VulnTypeVerified)
}
```
