# Package `config`

Package `config` loads, validates, and manages runtime configuration and working
directories for the Goonami scanner. It wraps the root `goonami.proto.Config`
protocol buffer—covering global engine performance settings, module workflow
selection, shared client configurations, and plugin-specific options—and
supports mutating fields at startup via key-value CLI overrides. Core engine
components, clients, and plugins receive `*config.Config` to read typed settings
and allocate per-module artifact and cache directories.

## Services

-   **`Config`**: Central configuration handle holding the parsed
    `goonami.proto.Config` message alongside paths for the scan's working,
    temporary, artifacts, and cache directories.
-   **`FromFile` / `FromProto` / `Default`**: Constructors that initialize a
    `*Config` from a textproto file path, an existing `*cpb.Config` proto
    (`nil`-safe), or empty proto defaults respectively. Callers that need
    filesystem storage must still invoke `CreateDirectories` before using
    directory-dependent methods.
-   **`(*Config).CreateDirectories` / `(*Config).Close`**:
    `CreateDirectories(workdir)` validates an existing working directory and
    creates the `tempfiles`, `artifacts`, and `cache` subdirectories (`0700`).
    `Close(ctx)` removes `TempDirectory()` at the end of a scan and returns
    `ErrUninitialized` if `CreateDirectories` was not called.
-   **Directory Accessors (`WorkingDirectory`, `TempDirectory`,
    `ArtifactsDirectory`, `CacheDirectory`, `ArtifactsForModule`,
    `GetCacheForModule`)**: Return the configured runtime directory paths for
    scan outputs and temporary files. `ArtifactsForModule` and
    `GetCacheForModule` lazily create (`0700`) and return module-scoped
    subdirectories under `artifacts/` and `cache/`, returning `ErrUninitialized`
    if directories were not initialized.
-   **Section Accessors & Helpers (`GlobalConfig`, `ClientsConfig`,
    `PluginsConfig`, `WorkflowConfig`, `TimeoutPerRequest`,
    `HTTPTimeoutPerRequest`, `MaxHTTPResponseBodySizeBytes`,
    `BruteForceTimeout`, `ConfiguredBruteForceTimeout`, `RunBruteForce`,
    `PluginTimeout`, `ResolvePluginTimeout`, `RunPlugin`,
    `RunPluginWithModuleTimeout`)**: Return the typed sub-messages of the
    underlying `Config` proto for engine, client, plugin, and workflow settings.
    `TimeoutPerRequest()` converts
    `GlobalConfig().GetPerformance().GetTimeoutPerRequestSeconds()` into a
    `time.Duration`, `HTTPTimeoutPerRequest()` converts
    `GlobalConfig().GetHttp().GetTimeoutPerRequestSeconds()` with fallback to
    `TimeoutPerRequest()`, `MaxHTTPResponseBodySizeBytes()` returns
    `GlobalConfig().GetHttp().GetMaxResponseBodySizeBytes()` as an `int`, and
    `BruteForceTimeout()` converts
    `PluginsConfig().GetBruteforce().GetTimeoutSeconds()` into a `time.Duration`
    (`<= 0` disables the limit), while `ConfiguredBruteForceTimeout()` reports
    `(duration, true)` only when `timeout_seconds` is explicitly set.
    `RunBruteForce(ctx, fn)` enforces the scan-wide active wall-clock
    brute-force budget shared across all callers on the `*Config` instance,
    pausing when no brute-force call is active and wrapping
    `ErrBruteForceTimeout` with `context.DeadlineExceeded` on expiry.
    `ResolvePluginTimeout(moduleName, moduleTimeout)` resolves per-module
    runtime limits in precedence order: `plugin_timeout_seconds[moduleName]` >
    `moduleTimeout` > `default_plugin_timeout_seconds` (with `<= 0` at any tier
    disabling the limit), `PluginTimeout(moduleName)` resolves without a module
    fallback, and `RunPlugin` / `RunPluginWithModuleTimeout` enforce the
    per-module scan-wide active wall-clock budget, wrapping `ErrPluginTimeout`
    with `context.DeadlineExceeded` on expiry.
-   **`(*Config).ApplyOverrides`**: Mutates fields in the underlying `Config`
    proto via protobuf reflection using `"key=value"` dot-separated proto field
    paths, supporting strings, booleans, 32/64-bit signed and unsigned integers,
    enums (by name or number), comma-separated repeated fields (replacing
    prior elements, or clearing on `"key="`), and map entries
    (`"map_field.key=value"`, or clearing the map on `"map_field="`). Also
    resolves shorthand key
    aliases (`ports`, `http_client` -> `globalcfg.http.client`, `portscan`,
    `fingerprinters.require`, `fingerprinters.ignore`, `detectors.require`, and
    `detectors.ignore`).
-   **Configuration Proto (`config_go_proto`)**: Defines the root `Config`
    message composed of `GlobalConfig` (concurrency, global request timeout,
    packet rate limits, `default_plugin_timeout_seconds`, per-module
    `plugin_timeout_seconds` map, `http` settings via `GlobalConfig.Http` for
    client selection, HTTP timeout `timeout_per_request_seconds`, QPS,
    redirect/429 retry bounds, default max HTTP response body size
    `max_response_body_size_bytes`, and `forbidden_paths`, `ports_to_scan`, and
    `user_agent`), `WorkflowConfiguration`
    (`portscan` name plus ordered `ModuleFilter` `require`/`ignore` regex lists
    for `fingerprinters` and `detectors`), `ClientsConfig` (`nmap`,
    `http_crawler`, `llm`, `callback_server`, `ssh`, `mysql`, `postgres`,
    `ncrack`), and `PluginsConfig` (`webidentity`, `httpscan`, `bruteforce`).
-   **Sentinel Errors**: Exports `ErrUninitialized`, `ErrWorkDirEmpty`,
    `ErrWorkDirAccess`, and `ErrCreateDir` for directory lifecycle failures;
    `ErrConfigRead` and `ErrConfigUnmarshal` for file I/O, textproto parsing,
    and override value conversion errors; `ErrInvalidOverrideFormat`,
    `ErrFieldNotFound`, `ErrFieldNotMessage`, and `ErrUnsupportedFieldKind` for
    invalid override paths or unsupported proto field kinds;
    `ErrBruteForceTimeout` when the shared brute-force time limit is exceeded;
    and `ErrPluginTimeout` when a plugin's scan-wide active runtime limit is
    exceeded.

## Usage

Load a configuration file, apply CLI overrides, initialize scan directories, and
allocate a per-module artifact directory:

```go
import (
    "context"

    "github.com/google/goonami-scanner/core/config"
)

func initScannerConfig(ctx context.Context, cfgPath, outputDir string) error {
    cfg, err := config.FromFile(cfgPath)
    if err != nil {
        return err
    }

    overrides := []string{
        "ports=80,443",
        "globalcfg.performance.max_concurrency=10",
    }
    if err := cfg.ApplyOverrides(ctx, overrides); err != nil {
        return err
    }

    if err := cfg.CreateDirectories(outputDir); err != nil {
        return err
    }
    defer cfg.Close(ctx)

    timeout := cfg.TimeoutPerRequest()
    _ = timeout

    moduleArtifacts, err := cfg.ArtifactsForModule("fp/webidentity")
    if err != nil {
        return err
    }
    _ = moduleArtifacts
    return nil
}
```

Construct a `*config.Config` programmatically from a proto builder (commonly
used in tests and embedded callers):

```go
import (
    "google.golang.org/protobuf/proto"
    "github.com/google/goonami-scanner/core/config"
    cpb "github.com/google/goonami-scanner/core/config/config_go_proto"
)

func buildCustomConfig(workDir string) (*config.Config, error) {
    cfg := config.FromProto(cpb.Config_builder{
        Globalcfg: cpb.GlobalConfig_builder{
            UserAgent: proto.String("custom-scanner"),
        }.Build(),
        Workflowcfg: cpb.WorkflowConfiguration_builder{
            Portscan: proto.String("ps/nmap"),
        }.Build(),
    }.Build())

    if err := cfg.CreateDirectories(workDir); err != nil {
        return nil, err
    }
    return cfg, nil
}
```
