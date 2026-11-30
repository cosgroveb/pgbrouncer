# Authentication and backend connections

A frontend is a client connection to the pooler. A backend is a pooler connection to PostgreSQL. The runtime checks frontend credentials against its local authentication data, then logs in to the selected backend with that route's credentials. The INI validator accepts `session`, `transaction`, and `statement` as pool modes, but this runtime serves `transaction` mode only.

## Listener and frontend encryption

INI configuration defaults to TCP address `127.0.0.1`, port `6432`, and a Unix socket in `/tmp` with mode `0700`. An empty `listen_addr` disables TCP. An empty `unix_socket_dir` disables the Unix socket. At least one listener must remain enabled. TCP listener addresses must be loopback addresses.

The transaction TOML form sets `auth_type=trust` and disables the Unix socket. It requires loopback addresses for both the listener and backend. It admits only the configured login user.

**Can**

- Clients can connect through a Unix socket or a loopback TCP listener.

**Cannot**

- Clients cannot negotiate Transport Layer Security (TLS) or Generic Security Service (GSS) encryption with the pooler. It replies `N` to either request. A client that requires encryption cannot complete startup.

`client_tls_sslmode` accepts only `disable`. The daemon accepts only empty values or the literal `<empty>` for `client_tls_ca_file`, `client_tls_cert_file`, `client_tls_key_file`, `client_tls_ciphers`, `client_tls13_ciphers`, `client_tls_dheparams`, and `client_tls_ecdhcurve`. The parser also accepts `client_tls_protocols=all` with frontend TLS disabled.

A host-based authentication (HBA) rule with type `hostssl` is rejected because frontend TLS is unavailable. `host` and `hostnossl` both match TCP clients. A Unix socket client matches `local` rules.

## Frontend authentication

`auth_file` holds quoted login names and passwords, one entry per line. A password can be plaintext, an MD5 password hash, or a SCRAM verifier. A SCRAM verifier stores a salt and derived keys instead of the plaintext password. Lines whose first nonblank character is a semicolon are comments. Paths resolve relative to the main configuration file.

INI configuration defaults to `auth_type=md5`. The compact transaction TOML form uses `trust` and creates one empty-password entry for its configured user. The daemon recognizes the following authentication methods.

| Method | Frontend behavior |
| --- | --- |
| `trust` | Accepts a login with an entry in `auth_file` without a password exchange. An unknown login still fails. |
| `plain` | Requests a cleartext password and checks it against the configured plaintext password, MD5 hash, or SCRAM verifier. |
| `md5` | Uses an MD5 challenge and response. Plaintext passwords and MD5 hashes work. A SCRAM verifier switches the exchange to SCRAM-SHA-256. |
| `scram-sha-256` | Advertises the `SCRAM-SHA-256` mechanism. It accepts plaintext passwords or SCRAM verifiers. A missing or invalid entry receives a random verifier and fails proof validation. |
| `hba` | Selects a method from the first matching rule in `auth_hba_file`. |

SCRAM-SHA-256 is a password challenge and response method that uses SHA-256. The `scram_iterations` setting defaults to `4096` and controls secrets derived from plaintext passwords. A stored SCRAM verifier keeps its own salt and iteration count. The accepted range is `1` through `1,000,000`.

`auth_type=hba` requires a non-empty HBA file and at least one `auth_file` entry. Rules take one of the following forms.

```text
local database-list user-list method
host database-list user-list address method
hostnossl database-list user-list address method
```

A selector matches an exact database or user name, or `all`. Selectors can contain comma-separated names. An address is `all`, an IP address, or an IP network prefix. The runtime checks rules in file order. The first rule that matches the connection type, database, user, and source IP decides the method. If no rule matches, the daemon rejects the login. Supported methods are `trust`, `reject`, `md5`, and `scram-sha-256`. `trust` also requires an `auth_file` entry. Fields are whitespace-separated. `#` starts a comment outside a quoted field. Double quotes can quote a field, and doubled double quotes encode one quote.

The parser recognizes `auth_query`, but transaction authentication does not run it. If the login has no `auth_file` entry and a non-empty `auth_query` applies, the runtime returns `auth_query is not supported by transaction pooling`. The configuration file also accepts `auth_ident_file`, `auth_ldap_options`, `auth_user`, and `auth_dbname`, but the transaction runtime does not use those settings.

The INI loader stores an unknown `auth_type` value and rejects it when a client logs in. The admin console `SET auth_type` accepts the five supported values and checks HBA requirements before it changes the setting.

## Backend authentication

The runtime chooses an exact `[databases]` entry before the `*` wildcard. A database entry's `user` setting forces the backend user. Without that setting, the frontend login name becomes the backend user. The database entry's `password` takes precedence over the backend user's `auth_file` password. An empty password in `auth_file` produces no backend password.

The runtime responds to PostgreSQL's backend authentication request. It supports cleartext password, MD5 challenge and response, and SCRAM-SHA-256. It rejects other authentication requests. It verifies the backend SCRAM server signature before it accepts `AuthenticationOk`.

**Can**

- A route can use a plaintext PostgreSQL password for outgoing SCRAM authentication.
- A login that used SCRAM can supply proof keys for the same PostgreSQL role when the pooler holds the matching verifier and the route omits `user=`.

**Cannot**

- A route that sets `user=` cannot reuse a client's proof keys, even when both usernames match.
- An MD5 hash or a verifier with a different salt cannot produce the required backend SCRAM proof.

The pooler does not copy a password received from a frontend client into the backend route. The [admin console](admin.md#access) has a separate local-owner rule for the reserved database.

## Backend TLS

`server_tls_sslmode` controls TLS on TCP backend connections. The default is `prefer`. The runtime sends a PostgreSQL SSL request for every mode except `disable`.

| Mode | Behavior |
| --- | --- |
| `disable` | Connects without a TLS request. |
| `allow` | Tries TLS first and accepts plaintext if PostgreSQL refuses TLS. |
| `prefer` | Tries TLS first and accepts plaintext if PostgreSQL refuses TLS. |
| `require` | Requires TLS but does not verify the certificate. |
| `verify-ca` | Requires TLS and verifies the certificate chain. It does not verify the backend hostname. |
| `verify-full` | Requires TLS, verifies the certificate chain, and checks the backend hostname. |

`verify-ca` and `verify-full` use `server_tls_ca_file` when configured. Otherwise they use the system certificate roots. `server_tls_cert_file` and `server_tls_key_file` provide a client identity when both files are configured. The runtime validates either file when it appears alone, but it does not send a client identity without both files.

The default `server_tls_protocols=secure` permits TLS 1.2 and TLS 1.3. The setting also accepts individual versions from `tlsv1.0` through `tlsv1.3`. A comma separates tokens and `!` excludes a version, as in `all,!tlsv1.0,!tlsv1.1`. `all` and `tlsv1` permit TLS 1.0 through TLS 1.3. The runtime applies `server_tls_ciphers` to TLS 1.0 through 1.2 and `server_tls13_ciphers` to TLS 1.3.

Backend Unix sockets do not use TLS. The `server_tls_sslmode` setting affects TCP connections only. For TCP, the configured backend hostname remains the TLS server name even when DNS resolves it to an IP address.

## Backend addresses and target selection

An INI database entry defaults to backend host `/tmp` and port `5432`. A host that starts with `/` names a Unix socket directory. The runtime connects to `.s.PGSQL.<port>` in that directory. Other hosts use TCP. A comma-separated host list keeps its order and applies one configured port to each host. The INI form does not restrict backend hosts to loopback addresses.

`load_balance_hosts` accepts `round-robin` or `disable`. It defaults to `round-robin`. Round-robin selects the next host for each new backend connection attempt. `disable` keeps the current host until an attempt fails, then advances to the next host. A backend login failure can delay another attempt according to `server_login_retry`, which defaults to 15 seconds.

`target_session_attrs` accepts `any`, `read-write`, `read-only`, `primary`, or `standby`. It defaults to `any`. A database entry can override the global host-selection and target settings.

The runtime checks target attributes after backend authentication and after any configured `connect_query`. PostgreSQL reports startup settings in `ParameterStatus` messages. The daemon uses the reported `in_hot_standby` and `default_transaction_read_only` values to decide whether the backend qualifies.

| Value | Backend condition |
| --- | --- |
| `any` | Accepts any backend. |
| `read-write` | Requires both values to be `off`. |
| `read-only` | Requires either value to be `on`. |
| `primary` | Requires `in_hot_standby=off`. |
| `standby` | Requires `in_hot_standby=on`. |

A missing or unrecognized status value fails every condition that needs that value. PostgreSQL 14 and later report `in_hot_standby` at login. Without that status, a backend cannot satisfy `primary`, `standby`, or `read-write`.

## DNS

The daemon resolves backend hostnames through the operating system's configured name services. Numeric IP addresses bypass DNS. Unix socket paths do not use DNS.

The shared Domain Name System (DNS) cache defaults to a positive time to live (TTL) of 15 seconds, a negative TTL of 15 seconds, and no check of the zone's start-of-authority (SOA) record. The runtime applies the negative TTL to resolver errors and empty results as well as NXDOMAIN. `dns_max_ttl=0` disables positive result caching. `dns_nxdomain_ttl=0` disables negative result caching.

A non-zero `dns_zone_check_period` enables periodic checks of the zone serial. For a hostname such as `db.example.test`, the runtime queries the SOA record for `example.test`. A newer serial triggers a fresh lookup for active hostnames in that derived zone. The setting defaults to `0`, which disables those checks.

After a refresh removes an address, the runtime marks backend connections to that address stale. A stale connection cannot return to the idle pool after its transaction ends. Numeric IP addresses do not need these DNS leases.

The parser recognizes `resolv_conf` as a restart-only setting. The transaction DNS implementation uses the platform resolver and does not read that setting.

## Reload behavior

`RELOAD` reads the main configuration, `auth_file`, and `auth_hba_file` again. New logins use the reloaded authentication data. A reload that fails validation or cannot reopen the configured log leaves the current configuration in place.

A reload keeps startup-only listener settings, including `listen_addr`, `listen_port`, Unix socket settings, and `resolv_conf`. It logs a warning when a changed startup-only value needs a process restart.

On reload, the daemon rereads the TLS settings and certificate files. A change to the backend TLS configuration retires the old pool. Existing transactions can finish on the old pool. New checkouts use the new route. DNS TTL changes update the shared DNS cache policy during pool reconciliation.
