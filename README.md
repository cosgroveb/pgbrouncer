# pgbrouncer

`pgbrouncer` is a PostgreSQL transaction pooler written in Rust. The pool assigns a PostgreSQL connection to a client for each transaction. It releases that connection after the transaction ends and PostgreSQL answers all outstanding requests. An idle client stays connected to the pooler while another client uses that backend.

## Documentation

| To look up | Reference |
| --- | --- |
| Command-line options, listener settings, file formats and route overrides | [Daemon configuration](docs/reference/configuration.md) |
| Client credentials, host-based authentication rules, backend TLS, DNS and target selection | [Authentication and backend connections](docs/reference/connections.md) |
| Pool sizes, client and server limits, timeouts and maintenance | [Pool settings](docs/reference/pooling.md) |
| Client startup, transaction boundaries, session parameters and prepared statements | [PostgreSQL client protocol](docs/reference/protocol.md) |
| Console commands, statistics, signals and shutdown | [Administration](docs/reference/admin.md) |
| Test inventories, runner options and report files | [Test commands and reports](docs/reference/tests.md) |

**Operate the pooler**

- [Authenticate local clients with SCRAM](docs/how-to/access.md)
- [Route writes and reporting queries to different servers](docs/how-to/route.md)
- [Diagnose clients waiting for a backend](docs/how-to/capacity.md)
- [Change a database route without cutting off transactions](docs/how-to/change-route.md)
- [Replace a running pooler](docs/how-to/restart.md)

**Develop and test**

- [Verify a pooler change](docs/how-to/test.md)
- [Add a transaction pooling regression test](docs/how-to/regression.md)

**Understand the design**

- [Transaction ownership and session state](docs/design/transactions.md)
- [Client and backend identity](docs/design/identity.md)
- [Backend selection and retirement](docs/design/routing.md)
- [Client admission and PostgreSQL capacity](docs/design/capacity.md)

## Connect local clients to PostgreSQL

This example gives a local application two database names. Both point to the same PostgreSQL cluster. The `app` route selects a writable server. The `reports` route selects a standby. Both routes require the standby status that PostgreSQL reports at login in version 14 and later. Replace the example hostnames and certificate authority (CA) file with those for your cluster.

```ini
[databases]
app = host=pg-a.example.org,pg-b.example.org port=5432 dbname=app user=app_user target_session_attrs=read-write
reports = host=pg-a.example.org,pg-b.example.org port=5432 dbname=app user=report_user target_session_attrs=standby

[pgbouncer]
listen_addr =
listen_port = 6432
unix_socket_dir = sockets
unix_socket_mode = 0770
auth_type = trust
auth_file = userlist.txt
server_tls_sslmode = verify-full
server_tls_ca_file = postgres-ca.pem
default_pool_size = 10
```

Save the file as `pgbrouncer.ini`. Create the socket directory next to it. Grant directory access to the daemon and the OS users permitted to use the application. If the socket needs a specific group, set `unix_socket_group` to that group and grant the daemon permission to use it. Put each permitted PostgreSQL login in `userlist.txt` as a pair of double-quoted fields, for example `"local_app" ""` for a trust-only frontend role. For a route with a fixed backend user, put that user's PostgreSQL credential in the file as well. For backend MD5 authentication, the daemon can use the role's PostgreSQL MD5 verifier. Restrict the credential file to the daemon's OS user.

Install the `pgbrouncer` executable on the daemon host. From the directory containing `pgbrouncer.ini`, start the daemon with:

```sh
pgbrouncer pgbrouncer.ini
```

To install a downloaded or locally built Debian package file, run this command from a directory with exactly one matching `.deb` file:

```sh
sudo apt install ./pgbrouncer_*.deb
```

This command installs the local file. Installing by package name requires a configured Debian archive that provides `pgbrouncer`.

To run from a Rust checkout, build the release binary and invoke it directly from the checkout root:

```sh
cargo build --release
./target/release/pgbrouncer pgbrouncer.ini
```

From another terminal in the same directory, connect to the application. To open the admin console with the daemon owner's implicit local access, run the second command as the same OS user that runs the daemon.

```sh
psql -X "host=$PWD/sockets port=6432 dbname=app user=app_user"
psql -X "host=$PWD/sockets port=6432 dbname=pgbouncer user=pgbouncer"
```

**Can**

- A local OS user with access to the socket can claim a listed role without a password under `auth_type = trust`.
- The daemon can verify the PostgreSQL server's certificate chain and hostname with `verify-full` before sending credentials.

**Cannot**

- A client cannot connect over TCP while `listen_addr` is empty. Enabling a loopback TCP listener allows local processes to reach it without the Unix socket directory permissions.

## License

pgbrouncer's original code, tests, documentation, and Debian packaging use the [ISC license](LICENSE).
The tests copied from PgBouncer retain [PgBouncer's ISC notice](COPYRIGHT).
The documentation font uses the [SIL Open Font License 1.1](site/static/fonts/LICENSE.txt).
