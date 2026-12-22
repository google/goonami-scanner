# Package `ncrack`

Package `ncrack` wraps the external `ncrack` network authentication cracking
binary and parses its normal (`-oN`) report output into typed Go structures. It
translates Goonami client configuration settings and per-invocation `Request`
parameters—covering timing templates, credentials, pairwise mode, stop-on-first
(`-f`), IPv6 targeting, service-specific options (`path`, `domain`, `db`,
`ssl`), and execution timeouts—into command-line arguments. Weak-credential
detector plugins such as `dt/wk/ncrack/*` use `Client` to test credentials
against target network services, while unit tests can substitute fake
implementations of `Client`.

## Services

-   **`Client`**: Interface exposing
    `Run(ctx context.Context, req *Request) (*OutputNormal, error)` and
    `IsTargetServiceExcluded(targetService string) bool` for executing an
    `ncrack` run against one or more endpoints and checking service exclusions.
-   **`SimpleClient` / `New`**: Concrete `Client` initialized via
    `New(cfg *config.Config)`, reading `cfg.ClientsConfig().GetNcrack()` when
    present or falling back to default `NcrackClientConfig` values.
-   **`(*SimpleClient).Run`**: Executes the configured `ncrack` binary
    (defaulting to `"ncrack"` on `PATH`) with usernames and passwords written to
    temporary files (`ncrack-users-*.txt` and `ncrack-passwords-*.txt` via `-U`
    and `-P`) and normal report output written to a temporary file
    (`ncrack-*.report` via `-oN`), all automatically removed on return, then
    parses the report via `ParseNormalOutput`. When `timeout_seconds > 0`, it
    wraps `ctx` with `context.WithTimeout` and joins any context deadline or
    cancellation error with `ErrNcrackExecution`.
-   **`(*SimpleClient).CommandLine`**: Returns the `ncrack` CLI argument slice
    built for a `*Request` (with empty `-oN`, `-U`, and `-P` paths), mapping
    `timing_template` (`-T0`–`-T5`, defaulting unspecified values to `-T3`),
    `-U` and `-P` credential files, `--pairwise`, `-f`, `-6` for IPv6 targets,
    `<service>://<authority>` target specifications with optional `,path=`,
    `,domain=`, `,db=`, and `,ssl` modifiers, and `-g` global options combining
    `plugins.bruteforce` concurrency (`CL=<max_concurrency>`) and rate limiting
    (`cd=<delay>ms` derived from `max_requests_per_second`) with optional
    `to=<max_time>`.
-   **`(*SimpleClient).IsTargetServiceExcluded`**: Reports whether a target
    service name is listed in `excluded_target_services` in the client config.
-   **`ParseNormalOutput`, `OutputNormal` & `DiscoveredCredential`**: Parses raw
    `ncrack` `-oN` bytes into discovered credentials with their
    `*netendpoint.Endpoint`, `Protocol`, `Service`, `Username`, and `Password`.
-   **Configuration Proto (`ncrack_client_config_go_proto`)**: Defines
    `goonami.proto.configs.clients.NcrackClientConfig` and its `TimingTemplate`
    enum (`PARANOID` through `INSANE`), configuring `binary_path`,
    `timeout_seconds` (default `300`), `timing_template` (default `NORMAL`),
    `max_time`, and `excluded_target_services`.
-   **Sentinel Errors**: Exports `ErrMissingTarget`, `ErrInvalidTargetService`,
    and `ErrMissingCredentials` for invalid `Request` inputs,
    `ErrNcrackTempFile` for temporary report file setup failures,
    `ErrNcrackExecution` for `ncrack` subprocess execution or timeout failures,
    `ErrNcrackOutputRead` for output file read errors, and
    `ErrNcrackOutputParse` for normal report parsing failures.
