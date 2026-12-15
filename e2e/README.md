# Goonami End-to-End (E2E) Tests

This directory contains hermetic end-to-end tests that exercise the full Goonami
scanning pipeline (`portscan` -> `fingerprint` -> `detect`) against loopback
targets.

## Quick Map

- **Limits & Resource Budgets**: [limits/budgets.go](limits/budgets.go) — single
  source of truth for every max memory, max CPU, wall-duration, goroutine,
  per-module/detector duration, and live-watchdog OOM threshold.
- **Test Servers & Target Profiles**: [servers/](servers/) and
  [servers/profiles.go](servers/profiles.go) — all mock HTTP/HTTPS/TCP servers
  (vulnerable, benign, and adversarial) plus the declarative multi-port fleet
  profiles (3, 5, 13, 14, 28, 100, and 1,000 open ports).
- **Scan Execution Harness**: [runner/](runner/) — registers all public scanner
  plugins once and provides `Run`, `RunWatched`, `FullCatalogConfig`, fake
  `nmap`, and an in-process callback server.
- **Test Suites**: [tests/](tests/) — split by purpose into focused packages.

## Package Layout

```text
e2e/
├── limits/                 # All budgets (budgets.go), resource profiler, live watchdog
├── servers/                # Mock server fleet, vulnerable/benign/adversarial handlers, profiles
├── runner/                 # Scan harness, plugin registration, full-catalog config builder
└── tests/
    ├── inputs/             # Config precedence, target formats (IPv4/IPv6/host), cross-phase contracts
    ├── pipeline/           # Core pipelines: httpscan/nmap/noop, templated, weakcreds, OOB callback + cleanup
    ├── consistency/        # Closed ports, non-HTTP banners, fault isolation, status filtering, determinism
    ├── safeties/           # Crawler caps, HTTP limits, brute-force caps, RAM/CPU/leak bounds, watchdog tests
    └── scale/              # Full-catalog 3 / 100 / 1,000-port & adversarial scale profiles (sharded)
```

## Resource & Duration Limits

Every resource ceiling is declared in [limits/budgets.go](limits/budgets.go):

| Budget | Wall | CPU | Peak Heap | Live Heap Breaker | Retained Heap | Peak / Leak Goroutines | Max Module / Detector |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `NoisyLargePayloads` | — | 10s | 128 MiB | — | 32 MiB | — / 16 | — |
| `SlowAndTarpitTargets` | 20s | 2s (I/O-bound) | 64 MiB | — | 24 MiB | — / 16 | — |
| `RepeatedScansLeakCheck` | — | — | — | — | 32 MiB | — / 16 | — |
| `LowResponsivePorts` | 60s | 10s | 128 MiB | 192 MiB | 24 MiB | 200 / 24 | 10s / 5s |
| `HundredResponsivePorts` | 180s | 90s | 192 MiB | 256 MiB | 48 MiB | 1000 / 32 | 15s / 3s (5s live) |
| `ThousandOpenPorts` | 300s | 180s | 256 MiB | 384 MiB | 64 MiB | 1500 / 48 | 15s / 3s (5s live) |
| `LowSlowPorts` | 90s | 15s (I/O-bound) | 128 MiB | 192 MiB | 24 MiB | 250 / 24 | 15s / 5s |
| `HundredSlowAndTarpitPorts` | 240s | 60s (I/O-bound) | 256 MiB | 320 MiB | 48 MiB | 1000 / 32 | 20s / 8s |
| `AdversarialAllSafeties` | 150s | 30s | 128 MiB | 192 MiB | 32 MiB | 500 / 32 | 15s / 5s |
| `HTTPQPSLimit` | 60s | 15s | 128 MiB | 192 MiB | 24 MiB | 250 / 24 | 20s / 5s |
| `BruteForceTimeoutSafety` | 90s | 30s | 192 MiB | 256 MiB | 32 MiB | 400 / 32 | 15s / 6s |
| `MixedProtocolEnterpriseHost` | 120s | 30s | 192 MiB | 256 MiB | 32 MiB | 400 / 32 | 15s / 6s |

## Target Profiles

All scale test fleets are declared in [servers/profiles.go](servers/profiles.go):

| Profile | Ports | Composition |
| :--- | :---: | :--- |
| `StartLowResponsiveProfile` | 3 | HTTP Pinot, HTTP Grafana, clean HTTPS |
| `StartHundredResponsiveProfile` | 100 | 3 vulnerable (Pinot, Grafana, Node-RED), 15 HTTPS, 65 HTTP, 17 TCP banners |
| `StartThousandOpenProfile` | 1,000 | 4 vulnerable, 16 HTTPS, 80 HTTP, 900 TCP banners (incl. hostile Postgres frame) |
| `StartLowSlowProfile` | 5 | 25ms delayed HTTP: 1 Pinot + 4 benign |
| `StartHundredSlowAndTarpitProfile` | 100 | 20ms delayed HTTP (1 Pinot + 74 benign + 10 503-degraded) + 15 TCP tarpits |
| `StartAdversarialAllSafetiesProfile` | 14 | Spider trap, redirect loop, 2 MiB hose, 429 Retry-After, soft-404 SPA, flaky resets, artifacts, hardened Grafana, hostile Postgres banner, TCP tarpit, HTTP body tarpit, HTTP/TCP infinite streams, planted Pinot |
| `StartHTTPQPSProfile` | 3 | 1 Pinot + 2 benign HTTP under per-service 60 QPS cap |
| `StartBruteForceTimeoutProfile` | 13 | 12 slow-login hardened Grafana + 1 planted Pinot under 2s brute-force timeout |
| `StartMixedEnterpriseProfile` | 28 | 3 vulnerable (HTTP/HTTPS Pinot, Grafana), 10 HTTP, 10 HTTPS, SSH/SMTP/FTP banners, 2 TCP tarpits |

## Running the Tests

```sh
# Fast targeted E2E suites (inputs, pipeline, consistency, safeties)
go test ./e2e/limits/... ./e2e/servers/... ./e2e/tests/inputs/... ./e2e/tests/pipeline/... ./e2e/tests/consistency/... ./e2e/tests/safeties/...

# Full-catalog scale profiles (3, 100, and 1,000 open ports; skipped under -short)
go test -v ./e2e/tests/scale/...
```
