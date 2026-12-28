# Package `report`

Package `report` provides Goonami's internal wrappers over Tsunami scan report
protobufs (`PortScanningReport`, `FingerprintingReport`, `DetectionReport`,
`DetectionReportList`, and `ScanResults`), isolating pipeline stages and
modules from raw proto construction and preserving safe conversion at proto
boundaries (`FromProto` / `ToProto`).

## Services

-   **`ScanStatus`**: Pipeline outcome enum (`ScanStatusUnknown`,
    `ScanStatusSucceeded`, `ScanStatusPartiallySucceeded`,
    `ScanStatusFailed`, `ScanStatusCancelled`) with `ToProto()` and
    `ScanStatusFromProto(...)`.
-   **`PortScan`**: Concurrency-safe wrapper around target metadata and
    discovered `*netservice.NetworkService` entries (`NewPortScan`,
    `PortScanFromProto`, `TargetInfo`, `SetTargetInfo`, `Services`,
    `AddService`, `ToProto`).
-   **`Fingerprint`**: Wrapper around fingerprinted
    `*netservice.NetworkService` slices (`NewFingerprint`,
    `FingerprintFromProto`, `Services`, `ToProto`).
-   **`Detection` & `DetectionList`**: Wrappers over individual detection
    findings (`NewDetection`, `DetectionFromFinding`, `DetectionsFromService`,
    `DetectionFromProto`, `IsFinding`, `ToProto`) and concurrency-safe
    detection lists (`NewDetectionList`, `DetectionListFromProto`,
    `Detections`, `Add`, `ToProto`).
-   **`ScanResults`**: Immutable scan summary holding status, timestamps,
    target metadata, reconnaissance services, and detections
    (`ScanResultsOptions`, `NewScanResults`, `ScanResultsFromProto`, `Findings`,
    `ToProto`). `Findings` and `ToProto` deduplicate `ScanFinding`s per port
    and vulnerability advisory across split endpoints or web contexts, while
    `ToProto` also backfills a unique resolved IP from `TargetInfo` onto
    hostname-only `ScanFinding` endpoints without mutating
    `FullDetectionReports`.

## Usage

```go
import (
  "github.com/google/goonami-scanner/core/net/netservice"
  "github.com/google/goonami-scanner/core/report/finding"
  "github.com/google/goonami-scanner/core/report"
)

func collectDetections(
    svc *netservice.NetworkService,
) *report.DetectionList {
  return report.NewDetectionList(report.DetectionsFromService(svc)...)
}

func recordType() finding.VulnType {
  return finding.VulnTypeVerified
}
```
