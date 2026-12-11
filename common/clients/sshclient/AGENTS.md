# Package `sshclient`

Package `sshclient` provides a reusable SSH client for network service probing,
password authentication, and canonical error classification in Goonami plugins.
It wraps Go's `ssh` package with configurable per-attempt timeouts derived from
client-specific or global performance settings in `config.Config`. Connection
and handshake failures are normalized into sentinel errors so callers can
distinguish invalid credentials, unsupported password authentication, and
non-SSH endpoints.

## Services

-   **`Client` and `New(cfg *config.Config) *Client`**: Manages SSH TCP dialing
    and password authentication using timeout settings from
    `cfg.ClientsConfig().GetSsh()`, falling back to
    `cfg.GlobalConfig().GetPerformance().GetTimeoutPerRequestSeconds()` or
    `DefaultTimeout`. Passing `nil` initializes a client configured with
    `DefaultTimeout`.
-   **`(*Client).Connect(ctx, addr, username, password)`**: Dials `addr` within
    `Timeout()`, skips host key verification, and attempts a single password or
    single-prompt keyboard-interactive login for `username` (rejecting
    non-empty passwords on unchallenged `"none"` or zero-prompt logins with
    `ErrAuthFailed`). Returns an established `*ssh.Client` (which the caller
    must close) on success, or a classified sentinel error on failure.
-   **`(*Client).ConnectWithPasswords(ctx, addr, username, passwords...)`**:
    Dials `addr` within `Timeout()`, skips host key verification, and tries each
    password sequentially (using `"password"` authentication when advertised, or
    falling back to single-prompt `"keyboard-interactive"`) within a single SSH
    connection handshake for `username`. Non-empty passwords that were never
    challenged (such as RFC 4252 `"none"` or zero-prompt PAM
    `"keyboard-interactive"` logins) are rejected with `ErrAuthFailed`. Returns
    an established `*ssh.Client` on success, or a classified sentinel error on
    failure.
-   **`(*Client).ConnectAndReturnServerVersion(ctx, addr, username,
    passwords...)`**: Behaves like `ConnectWithPasswords` and additionally
    returns the peer's `SSH-*` identification banner whenever the SSH handshake
    reaches user authentication, even if authentication subsequently fails with
    `ErrAuthFailed` or `ErrPasswordAuthUnsupported` (including when the peer
    drops the TCP connection on a subsequent password attempt after explicitly
    rejecting an earlier prompt).
-   **`(*Client).ConnectPasswordOnlyAndReturnServerVersion(ctx, addr, username,
    passwords...)`**: Behaves like `ConnectAndReturnServerVersion` but
    restricts authentication strictly to `"password"` without falling back to
    `"keyboard-interactive"`, returning `ErrPasswordAuthUnsupported` when the
    server does not advertise `"password"` authentication.
-   **`(*Client).Timeout()` and `DefaultTimeout`**: `Timeout()` returns the
    active connection and authentication `time.Duration`, defaulting to
    `DefaultTimeout` (`5s`) when no positive timeout is configured.
-   **`SleepContext(ctx context.Context, d time.Duration) error`**: Pauses for
    `d` or returns `ctx.Err()` immediately if `ctx` is canceled, providing a
    shared backoff helper for SSH penalty cooldown loops.
-   **`ClassifyError(err error) error`**: Wraps raw network, EOF, banner, and
    SSH authentication errors into `ErrAuthFailed`,
    `ErrPasswordAuthUnsupported`, or `ErrNotSSHService` while returning `nil`,
    context errors, and unrecognized errors unchanged (wrapping bare
    `ErrConnectionDropped` with `ErrNotSSHService`). Pre-authentication
    `ErrConnectionDropped` classification is applied by `Client.Connect*`.
-   **Sentinel Errors (`ErrAuthFailed`, `ErrPasswordAuthUnsupported`,
    `ErrConnectionDropped`, `ErrNotSSHService`)**: Classify connection outcomes
    via `errors.Is` into rejected credentials (`ErrAuthFailed`), servers
    disallowing password and keyboard-interactive login
    (`ErrPasswordAuthUnsupported`), peers closing or resetting an established
    TCP connection before SSH user authentication (`ErrConnectionDropped`,
    emitted by `Client.Connect*` wrapped alongside `ErrNotSSHService` and
    excluding timeouts and connection refusals; non-SSH peers such as HTTP that
    close after non-`SSH-` banners also satisfy it, so callers must confirm SSH
    before retrying and check `ErrConnectionDropped` before `ErrNotSSHService`),
    or unreachable/non-SSH targets (`ErrNotSSHService`).
-   **`SSHClientConfig` (`ssh_client_config.proto`)**: Protobuf configuration
    message (`goonami.proto.configs.clients.SSHClientConfig`) defining
    `timeout_seconds` (default `5`) for SSH connection and authentication
    attempts.

## Usage

```go
package example

import (
    "context"
    "errors"

    "github.com/google/goonami-scanner/common/clients/sshclient"
    "github.com/google/goonami-scanner/core/config"
)

func checkCredentials(
    ctx context.Context, cfg *config.Config, addr, user, pass string,
) (bool, error) {
    client := sshclient.New(cfg)
    conn, err := client.Connect(ctx, addr, user, pass)
    if err != nil {
        if errors.Is(err, sshclient.ErrAuthFailed) {
            return false, nil
        }
        // E.g. ErrPasswordAuthUnsupported or ErrNotSSHService.
        return false, err
    }
    _ = conn.Close()
    return true, nil
}
```
