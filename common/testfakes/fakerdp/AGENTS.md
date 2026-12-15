# Package `fakerdp`

Package `fakerdp` provides an in-process fake Remote Desktop Protocol (RDP)
server listening on `127.0.0.1` for hermetic unit and integration testing of RDP
clients and plugins in Goonami. It performs X.224 Connection Request/Confirm
negotiation over TPKT, TLS 1.2 upgrades backed by a self-signed loopback test
certificate, NLA/CredSSP v6 (NTLMv2) credential and `pubKeyAuth` binding
handshakes, and non-NLA TLS desktop logon (`PDUTYPE2_SAVE_SESSION_INFO`) or
interactive greeter (`RDPELE` license request) flows.

## Services

-   **`Server`, `Options`, `Mode`, and `New(opts Options) (*Server, error)`**:
    Starts a local TCP listener on `127.0.0.1:0` and serves RDP handshakes in
    tracked background goroutines according to `opts` (`ModeCredSSP`,
    `ModeNoAuthTLS`, or `ModeXrdpGreeter`).
-   **`NewWithPasswordAuth(user, password string) (*Server, error)`**: Starts a
    CredSSP v6 `Server` accepting only the specified `user` and `password` pair.
-   **`(*Server).Addr() string` and `(*Server).Port() int`**: Return the bound
    `127.0.0.1:<port>` TCP address string and integer port number.
-   **`(*Server).NetworkService() *nspb.NetworkService`**: Constructs a Tsunami
    `NetworkService` protobuf message (`service_name: "ms-wbt-server"`, TCP,
    IPv4 `127.0.0.1`, and `Port()`) targeting the running fake server.
-   **`(*Server).EmptyUsernameAttempts() int64`**: Returns the number of CredSSP
    NTLMv2 authenticate messages received with an empty username so tests can
    assert skip invariants on the test goroutine.
-   **`(*Server).Close() error`**: Closes the TCP listener and all active client
    connections and waits for all handler goroutines to exit cleanly.

## Usage

```go
package example_test

import (
    "testing"

    "github.com/google/goonami-scanner/common/clients/rdpclient"
    "github.com/google/goonami-scanner/common/testfakes/fakerdp"
)

func TestRDPProbe(t *testing.T) {
    srv, err := fakerdp.NewWithPasswordAuth("admin", "secret")
    if err != nil {
        t.Fatalf("fakerdp.NewWithPasswordAuth() failed: %v", err)
    }
    t.Cleanup(func() { _ = srv.Close() })

    client := rdpclient.New(nil)
    probe, err := client.Probe(t.Context(), srv.Addr(), "probe-user", "invalid")
    if err != nil {
        t.Fatalf("Probe(%q) unexpected error: %v", srv.Addr(), err)
    }
    if err := client.Authenticate(t.Context(), srv.Addr(), probe.Mode, "admin", "secret"); err != nil {
        t.Fatalf("Authenticate(%q) unexpected error: %v", srv.Addr(), err)
    }
}
```
