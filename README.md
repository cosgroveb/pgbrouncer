# pgbrouncer

`pgbrouncer` accepts PostgreSQL wire protocol 3.0 clients and supports session and transaction pooling. A TOML file without `pool_mode` starts the original session runtime. A TOML file with `pool_mode = "transaction"` or a PgBouncer INI file starts the transaction runtime.

## Run transaction pooling

Create a local PostgreSQL database named `app` and a login role named `app_user`. Configure PostgreSQL's client authentication file (`pg_hba.conf`) to trust `app_user` from `127.0.0.1`. The TOML form uses trust authentication for clients and unencrypted TCP. Transport Layer Security (TLS) is not supported by the transaction runtime.

Can:

- A local process that reaches the loopback listener can connect as `app_user` without a password.
- PostgreSQL can accept connections from the pooler when `pg_hba.conf` trusts `app_user` from `127.0.0.1`.

Cannot:

- The pooler cannot verify a client's identity with trust authentication.
- The runtime cannot encrypt either TCP connection.

Keep the listener on loopback and use this setup only on a trusted machine.

Save this configuration as `pgbrouncer.toml`:

```toml
listen = "127.0.0.1:6432"
backend = "127.0.0.1:5432"
database = "app"
user = "app_user"
pool_size = 1
pool_mode = "transaction"
```

Start the pooler in the foreground:

```sh
cargo run -- pgbrouncer.toml
```

The `backend` value selects PostgreSQL's address. A backend connection is one physical PostgreSQL connection. `pool_size = 1` allows one backend connection for this database and user.

Run this command in terminal A and again in terminal B:

```sh
psql -X 'host=127.0.0.1 port=6432 dbname=app user=app_user'
```

In terminal A, start a transaction and read its backend PID:

```sql
BEGIN;
SELECT pg_backend_pid();
```

In terminal B, request a backend PID:

```sql
SELECT pg_backend_pid();
```

The query in B waits because A holds the only backend. Commit in A:

```sql
COMMIT;
```

The query in B then returns the same PID. The pooler assigns a backend connection when a client sends work. It keeps the connection while PostgreSQL reports an open transaction or the client has requests without replies. After PostgreSQL sends an idle `ReadyForQuery` message with status `I` and the pooler has received every reply, the pooler returns the connection to the idle pool for that database and user. Both clients stay connected while the pooler hands the backend from A to B.

The pooler closes a backend when protocol state becomes uncertain. It tracks named prepared statements and client settings across backend assignments. PostgreSQL still executes queries on the assigned backend.

The transaction runtime also accepts PgBouncer INI files. Set global `pool_mode = transaction` or set it on each database or user entry that the runtime should serve. An empty `listen_addr` disables TCP. `unix_socket_dir` controls the Unix socket directory, which defaults to `/tmp`. The daemon accepts Unix connections only from the same operating system user that owns the socket.

Send the daemon a `SIGHUP` process signal or issue the admin `RELOAD` command to reload the configuration and reconcile backend pools. The daemon keeps startup-only listener settings until restart. It retires pools whose connection settings change.

## Run session pooling

For session pooling, omit `pool_mode` from the TOML file. Restart the daemon to apply configuration changes.

```toml
listen = "127.0.0.1:6432"
backend = "127.0.0.1:5432"
database = "app"
user = "app_user"
pool_size = 5
```

Use the same foreground command and client connection string from the transaction example. Configure PostgreSQL to trust the backend role from loopback. The client keeps one PostgreSQL connection for its whole session, across transactions and commits. After a clean disconnect, the pooler sends `DISCARD ALL` and waits for PostgreSQL to confirm the reset before it reuses the connection. The reset removes session state such as temporary tables and prepared statements. The pooler closes the backend if the client leaves a transaction open or streams `COPY` data.

The session runtime supports `application_name` and `client_encoding` at startup. It reuses a connection only when both settings match. It rejects other startup settings. PostgreSQL handles later `SET` commands. `pool_size` limits the PostgreSQL connections held by the pooler. Clients can wait up to 30 seconds for a slot.

If a client disconnects during a query, the pooler closes its connection. PostgreSQL can keep running the query until it detects the disconnect.

## Runtime limits

The transaction runtime serves database and user pairs set to transaction mode. Its TCP listener binds to loopback. The daemon rejects TLS modes that require encryption. It does not route query cancellation or replication connections. Its INI parser and admin console support a subset of PgBouncer settings and commands. The runtime reports errors for unsupported client authentication methods.

Transaction mode limits the number of backend connections for each database and backend user pair. It uses `pool_size` when set and `default_pool_size` otherwise. It does not enforce `max_client_conn`, `max_db_connections`, `max_db_client_connections`, `max_user_connections`, or `max_user_client_connections`. The pool also ignores reserve and minimum pool sizes and the `server_reset_query` and `server_reset_query_always` settings.

A client that uses `LISTEN` to receive notifications needs a persistent backend connection. Use session pooling for that listener. A client that only sends `NOTIFY` can use transaction pooling.

If a database route uses `connect_query` to initialize each backend, the query must leave PostgreSQL outside a transaction. The pooler closes a new backend that still has an open or failed transaction after initialization.

The session runtime serves one database and one login role. It uses trust authentication and plaintext TCP. Its startup packets can be up to 64 KiB. PostgreSQL message lengths can be up to 16 MiB. The pooler closes a session if it cannot finish writing a message within 30 seconds. Queries can run longer.

## Run the session regression tests

Install Rust with Cargo, Python 3.10 or later, `uv`, and PostgreSQL server tools. The test runner needs `pg_config`, `initdb`, and `pg_ctl` on `PATH`. Run it as a regular user because PostgreSQL refuses to initialize a cluster as root.

```sh
./test/run-integration.sh
```

The script builds `pgbrouncer`, creates a disposable PostgreSQL cluster, runs the Python session tests, and stops the cluster. The tests cover session pinning and reset, queued clients, startup rejection, `COPY`, prepared queries, and backend failure handling.

## Run the selected upstream transaction tests

The transaction runner stages 71 selected test cases from PgBouncer commit `ac3bb6d748cefc9470c2c66e061549a59a072ce3`. The node list is in [`test/transaction_upstream_nodes.txt`](test/transaction_upstream_nodes.txt). The runner uses the bundled test sources, builds the Rust binary when `--build` is present, creates a disposable PostgreSQL cluster, and writes reports under `target/transaction-upstream/`.

Install the Python test dependencies and run the Rust cases:

```sh
uv sync --locked --extra test
.venv/bin/python -I test/run_upstream_transaction.py --target rust --build
```

The runner needs Python 3.10 or later, PostgreSQL tools including `pg_config`, `initdb`, `pg_ctl`, and `psql`, OpenSSL for the upstream certificate fixtures, and the Python packages installed by `uv sync --extra test`. It runs the Rust executable against real PostgreSQL connections. It does not run the full PgBouncer suite.

Some selected tests need extra tools. Two server-check cases need Linux `socat`. The prepared statement `Close` cases need psycopg 3.2 or later linked to libpq, PostgreSQL's client library, version 17 or later. The fixture uses OpenSSL to create certificates. Four TLS reload cases check pool invalidation with plaintext connections. The Rust runtime does not negotiate TLS.

To run the pipeline latency test without a skip, install Linux `tc` and run the suite inside a disposable network namespace, an isolated network stack, with `sudo` access. The fixture adds and removes a delay rule on that namespace's loopback interface. Run:

```sh
USE_SUDO=1 .venv/bin/python -I test/run_upstream_transaction.py --target rust
```

To compare with the PgBouncer C reference, use a checkout at the pinned commit with its C executable built with TLS support:

```sh
.venv/bin/python -I test/run_upstream_transaction.py --target reference --upstream-root ../pgbouncer
```

The Rust target needs no PgBouncer C build. Use `--bouncer-exe` with `--target reference` when the C executable is elsewhere. Cases with missing optional tools or client library support skip, so a run can report fewer than 71 passes.
