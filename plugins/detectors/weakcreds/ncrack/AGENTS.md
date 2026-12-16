# Package `ncrack` (`dt/wk/ncrack/*`)

Package `ncrack` implements weak-credential vulnerability detectors
(`dt/wk/ncrack/<service>`) for the services actively scanned by Tsunami's
`NcrackCredentialTester` (excluding `imap` and `wordpress`, which Tsunami
excludes via `--ncrack-excluded-target-services`, and `ssh`, which Goonami
already covers via `dt/wk/ssh`), built on Goonami's generic brute-force
framework
([`common/bruteforce`](/common/bruteforce/bruteforce.go))
and the shared
[`common/clients/ncrack`](/common/clients/ncrack/ncrack.go)
client.

## Registered Detectors

On package initialization (`init()`), one detector is registered for each of the
16 enabled service names (noting the Ncrack CLI target module when it differs
from the registered service name):

-   `dt/wk/ncrack/cassandra` (default credential `cassandra:cassandra`)
-   `dt/wk/ncrack/cvspserver` (Ncrack target `cvs`)
-   `dt/wk/ncrack/dicom`
-   `dt/wk/ncrack/ftp`
-   `dt/wk/ncrack/microsoft-ds` (Ncrack target `smb2`)
-   `dt/wk/ncrack/mongod` (Ncrack target `mongodb`; default credential
    `myUserAdmin:""`)
-   `dt/wk/ncrack/mongodb` (default credential `myUserAdmin:""`)
-   `dt/wk/ncrack/mqtt`
-   `dt/wk/ncrack/ms-sql-s` (Ncrack target `mssql`; default credential `sa:""`)
-   `dt/wk/ncrack/netbios-ssn` (Ncrack target `smb`)
-   `dt/wk/ncrack/pop3`
-   `dt/wk/ncrack/redis` (default credential `default:""`)
-   `dt/wk/ncrack/sip`
-   `dt/wk/ncrack/telnet`
-   `dt/wk/ncrack/vnc`
-   `dt/wk/ncrack/winrm`

## Key Symbols

-   `SupportedServices() []ServiceSpec` and
    `LookupService(serviceName string) (ServiceSpec, bool)`: Inspect supported
    service names, their Ncrack CLI target module mappings, and service-specific
    default credentials.
-   `NewForService(ctx context.Context, cfg *config.Config, serviceName
    string) (module.VulnDetector, error)` and `NewForServiceWithOptions`: Create
    a brute-force detector for a given supported service name.
-   `Handler`, `NewHandler`, and `NewHandlerWithClient`: Implement
    `bruteforce.BatchHandler` and `bruteforce.Worker` for a single Ncrack
    service, passing deduplicated username and password lists in a single
    `ncrack` execution per service.
