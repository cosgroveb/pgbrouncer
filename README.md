# pgbrouncer

`pgbrouncer` is a PostgreSQL transaction pooler written in Rust. The pool assigns a PostgreSQL connection to a client for each transaction. It releases that connection after the transaction ends and PostgreSQL answers all outstanding requests. An idle client stays connected to the pooler while another client uses that backend.

## Connect local clients to PostgreSQL

This example gives a local application two database names. Both point to the same PostgreSQL cluster. The `app` route selects a writable server. The `reports` route selects a standby. Replace the example hostnames and CA file with those for your cluster.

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

Save the file as `pgbrouncer.ini`. Create the socket directory next to it. Grant directory access to the daemon and the OS users permitted to use the application. If the socket needs a specific group, set `unix_socket_group` to that group and grant the daemon permission to use it. Put each permitted PostgreSQL login name in `userlist.txt`. For a route with a fixed backend user, put that user's PostgreSQL credential in the file as well. For backend MD5 authentication, the daemon can use the role's PostgreSQL MD5 verifier. Restrict the credential file to the daemon's OS user.

```sh
cargo run -- pgbrouncer.ini
```

From another terminal in the same directory, connect to the application. To open the admin console with the daemon owner's implicit local access, run the second command as the same OS user that runs the daemon.

```sh
psql -X "host=$PWD/sockets port=6432 dbname=app user=app_user"
psql -X "host=$PWD/sockets port=6432 dbname=pgbouncer user=pgbouncer"
```

With `auth_type = trust`, anyone who can reach the socket can claim a listed role without a password. The filesystem permissions control who can reach it. The empty `listen_addr` turns off the TCP listener. To enable TCP, set it to a loopback IP address. On the backend connection, `verify-full` verifies the certificate chain and the selected hostname before sending PostgreSQL credentials.

## Route and reuse connections

Each database and backend user has a separate pool. `default_pool_size` limits backend connections per pool. `max_client_conn` limits clients across the daemon. `client_login_timeout` limits the time to complete a login. A five-key TOML configuration with `listen`, `backend`, `database`, `user`, and `pool_size` also uses transaction pooling. Use the INI format above to supply backend credentials or configure multiple routes.

When importing a PgBouncer INI file, check the effective `pool_mode` for each database and user. The daemon accepts logins only on routes that resolve to `transaction`.

Use `default_pool_size` or a route's `pool_size` for backend capacity, and `max_client_conn` for client admission. The daemon accepts PgBouncer configuration files that contain reserve-pool, minimum-pool, and per-user or per-database connection limits. Only the pool-size and global client limits above enforce capacity. Supply credentials through the user list or the database route.

`load_balance_hosts = round-robin` rotates through the host list when opening backends. `disable` keeps using a successful host and advances after a failure. `target_session_attrs` accepts `any`, `primary`, `standby`, `read-only`, and `read-write`. A primary with read-only transactions can satisfy `primary` and `read-only`. Eligibility depends on the status PostgreSQL reports after authentication and any `connect_query`. PostgreSQL 14 and later report the status needed for role selection. If a server reports insufficient information, use `any` or select a different server. [PgBouncer target selection proposal](https://github.com/pgbouncer/pgbouncer/pull/1534)

A `connect_query` must leave PostgreSQL outside a transaction. The pooler retires an unusable connection. It keeps an open or failed client transaction on its backend until commit, rollback, or disconnect. Applications that need persistent backend state, such as a `LISTEN` subscription, need a dedicated PostgreSQL connection.

For hostnames, `dns_max_ttl` controls the interval between address checks, including retries after a failed lookup. When an address disappears, the pooler retires its connections after their current transactions finish.

| Global setting | Effect |
| --- | --- |
| `query_wait_timeout` | Limit how long a query can wait for an available backend. The default is 120 seconds. |
| `query_timeout` | Limit elapsed time from query arrival, including the wait for a backend. A nonzero global value also applies while the query waits. |
| `server_connect_timeout`, `server_login_retry` | Bound the connection attempt and the delay before retrying a failed login. |
| `server_lifetime`, `server_idle_timeout` | Retire backends based on age or time spent idle. An active transaction can finish. |
| `server_check_delay`, `server_check_query` | Check a backend before reuse after the configured idle interval. |
| `server_reset_query_always`, `server_reset_query` | Enable a reset after each transaction and choose the SQL to run. The default reset query is `DISCARD ALL`. If a reset fails, the daemon discards the backend. |
| `track_extra_parameters` | Track additional settings that PostgreSQL reports to the client and restore their values on the next backend. |

## Control the daemon

Run these commands in the `pgbouncer` admin database. Use `SHOW CONFIG` to inspect global settings, `SHOW DATABASES` to see the configured routes and `SHOW POOLS` to inspect the pools in use. An optional `db` argument selects a logical database from the INI file. Omit it for a daemon-wide operation.

To grant console access to another login, list its name in `admin_users` and in the credential file. With trust authentication, anyone who can reach the listener can claim that name.

| Command | Effect |
| --- | --- |
| `SET key = value` | Change a runtime setting. `SHOW CONFIG` lists which settings accept changes. |
| `PAUSE [db]`, `RESUME [db]` | Stop new work, wait for active transactions to release their backends, and close the backends. Resume lets waiting clients proceed. |
| `DISABLE db`, `ENABLE db` | Reject or permit new logins to a database. Existing clients continue. |
| `RECONNECT [db]`, `WAIT_CLOSE [db]` | Mark existing backends for retirement when released. New backends can open immediately. Wait for marked backends to close. |
| `KILL [db]` | Drop the selected application clients and backends. After `KILL`, use `RESUME db` for each database that should accept work again. |
| `KILL_CLIENT id` | Close the connection identified by `SHOW CLIENTS` and its assigned backend, if any. |
| `RELOAD` | Reread the configuration and authentication files. Retire backends whose connection settings changed. |
| `SHUTDOWN` | Exit immediately. |
| `SHUTDOWN WAIT_FOR_SERVERS` | Stop accepting application connections and exit after active transactions release their servers. |
| `SHUTDOWN WAIT_FOR_CLIENTS` | Stop accepting application connections and let existing clients continue until disconnect. |

`SIGHUP` reloads. `SIGUSR1` pauses and `SIGUSR2` resumes. `SIGINT` waits for servers. `SIGTERM` waits for clients. `SIGQUIT`, or a second `SIGINT` or `SIGTERM` during shutdown, exits immediately. Use the instance's Unix admin socket to inspect it while it drains.

## Restart without interrupting active transactions

Give each process its own socket directory and PID file. For Linux TCP listeners that share one port, set `so_reuseport = 1` on every instance. For Unix clients, configure a stable directory symlink as the client's `host`. Start the replacement in its own directory and verify a connection through it. Atomically switch the symlink to the replacement, then send `SIGTERM` to the old process. Clients connected to the old process can finish their work. It exits once they disconnect.

If a process crashed, confirm it has stopped before removing a stale socket or PID file from its instance directory. A new process requires unused paths.

Cancellation uses the pooler process that owns the client. During a rolling restart, a cancellation request can reach the other process and miss an old query. Send cancellation requests to the instance that accepted the client when its address is available.

## Run local tests

Build the daemon with Rust, `pkg-config`, and the OpenSSL development headers and libraries. Run the integration tests as a regular OS user with Python 3.10 or later, `uv`, the `openssl` command, and PostgreSQL server tools including `pg_config`, `initdb`, `pg_ctl`, `psql`, and `pg_basebackup`. Install the locked Python dependencies and run the local suite.

```sh
uv sync --locked --extra test
cargo test --locked
./test/run-integration.sh
.venv/bin/python -I test/run_upstream_transaction.py --target rust --build
```

The upstream runner stages selected test cases in a temporary directory and writes its case-by-case results to `target/transaction-upstream/`. Some cases need Linux `socat` or libpq 17 or later. The latency test installs a temporary loopback delay. Run it only inside an isolated Linux network namespace with `tc`, `sudo`, and `USE_SUDO=1`. For the full run, provide IPv6 loopback connectivity in that namespace and pass `--require-no-skips` to the upstream runner. The three inventories identify each selected upstream case. [Transaction regressions](test/transaction_upstream_nodes.txt) · [Deployment tests](test/deployment_upstream_nodes.txt) · [Target selection tests](test/target_session_attrs_nodes.txt)
