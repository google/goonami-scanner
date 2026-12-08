# Package `ncrack` (`dt/wk/ncrack/*`)

Package `ncrack` implements weak-credential vulnerability detectors
(`dt/wk/ncrack/<service>`) for all services supported by Tsunami's
`NcrackCredentialTester`, built on Goonami's generic brute-force framework
([`common/bruteforce`](/common/bruteforce/bruteforce.go))
and the shared
[`common/clients/ncrack`](/common/clients/ncrack/ncrack.go)
client.

## Registered Detectors

On package initialization (`init()`), one detector is registered per supported
Ncrack target service:

-   `dt/wk/ncrack/cassandra` (`cassandra`; default credential
    `cassandra:cassandra`)
-   `dt/wk/ncrack/cvs` (`cvspserver`, `cvs`)
-   `dt/wk/ncrack/dicom` (`dicom`)
-   `dt/wk/ncrack/ftp` (`ftp`)
-   `dt/wk/ncrack/imap` (`imap`)
-   `dt/wk/ncrack/mongodb` (`mongod`, `mongodb`; default credential
    `myUserAdmin:""`)
-   `dt/wk/ncrack/mqtt` (`mqtt`)
-   `dt/wk/ncrack/mssql` (`ms-sql-s`, `mssql`; default credential `sa:""`)
-   `dt/wk/ncrack/pop3` (`pop3`)
-   `dt/wk/ncrack/redis` (`redis`; default credential `default:""`)
-   `dt/wk/ncrack/sip` (`sip`)
-   `dt/wk/ncrack/smb` (`netbios-ssn`, `smb`)
-   `dt/wk/ncrack/smb2` (`microsoft-ds`, `smb2`)
-   `dt/wk/ncrack/ssh` (`ssh`)
-   `dt/wk/ncrack/telnet` (`telnet`)
-   `dt/wk/ncrack/vnc` (`vnc`)
-   `dt/wk/ncrack/winrm` (`winrm`)
-   `dt/wk/ncrack/wordpress` (`wordpress`; default credential `admin:password`)

## Key Symbols

-   `SupportedServices() []ServiceSpec` and
    `LookupService(targetOrNetworkService string) (ServiceSpec, bool)`: Inspect
    supported Ncrack target services, network service name mappings, and
    service-specific default credentials.
-   `NewForService(ctx context.Context, cfg *config.Config, targetService
    string) (module.VulnDetector, error)` and `NewForServiceWithOptions`: Create
    a brute-force detector for a given Ncrack target service.
-   `Handler`, `NewHandler`, and `NewHandlerWithClient`: Implement
    `bruteforce.BatchHandler` and `bruteforce.Worker` for a single Ncrack target
    service, passing deduplicated username and password lists in a single
    `ncrack` execution per service.
