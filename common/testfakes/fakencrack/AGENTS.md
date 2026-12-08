# Package `fakencrack`

Package `fakencrack` provides a fake implementation of the `ncrack.Client`
interface for unit testing components that consume `ncrack` results without
executing the `ncrack` binary.

## Services

-   **`Client`**: Fake implementation of `ncrack.Client` that stores a
    preconfigured `*ncrack.OutputNormal`, `error`, optional `RunFunc` callback,
    and excluded target service list.
-   **`New`**: Constructs a `*Client` returning the given `*ncrack.OutputNormal`
    and `error`.
-   **`NewWithFunc`**: Constructs a `*Client` that delegates `Run` calls to a
    custom `RunFunc` callback.
-   **`FromFile`**: Reads an `ncrack` normal (`-oN`) report file and parses it
    via `ncrack.ParseNormalOutput`.
-   **`(*Client).WithExcludedServices` & `(*Client).IsTargetServiceExcluded`**:
    Configures and queries excluded target service names in unit tests.
