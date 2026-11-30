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

## Authenticate with SCRAM

Set `auth_type = scram-sha-256` to authenticate clients with the Salted Challenge Response Authentication Mechanism (SCRAM). The client proves that it knows the password without sending it to the pooler. Put each role's password or PostgreSQL SCRAM verifier in `auth_file`. A verifier includes the salt and iteration count that PostgreSQL used to derive it. With `auth_type = md5`, a role whose credential is a SCRAM verifier also uses SCRAM. For different methods by client, use `auth_type = hba` and select `scram-sha-256` on the matching rule in `auth_hba_file`.

For an outgoing SCRAM connection, supply the PostgreSQL role's password in the credential file or database route. To keep only a verifier in the pooler, omit `user=` from the database route, let the client authenticate with SCRAM as the PostgreSQL role, and copy that role's exact PostgreSQL verifier into the credential file. Independently generating a verifier from the same password gives a different salt. If the route specifies a backend user, supply that user's password.

The `scram_iterations` setting controls verifiers the pooler derives from plaintext for client authentication. The pooler accepts 1 through 1,000,000 iterations. The default is 4096.

## Route and reuse connections

Each database and backend user has a separate pool. `default_pool_size` limits backend connections per pool. `max_client_conn` limits clients across the daemon. `client_login_timeout` limits the time to complete a login. The five-key TOML configuration accepts `listen`, `backend`, `database`, `user`, and `pool_size`. Both socket addresses must be loopback addresses. Use the INI format above to supply backend credentials or configure multiple routes.

When importing a PgBouncer INI file, check the effective `pool_mode` for each database and user. The daemon accepts logins only on routes that resolve to `transaction`.

Client and server connections have separate limits. The four database and user limits below default to zero, which leaves the corresponding count uncapped. A positive database or user override takes precedence over its global setting.

| Limit | Connections counted |
| --- | --- |
| `max_client_conn` | All accepted client sockets across the process. Zero rejects all application logins. The admin database remains reachable at the process limit. |
| `max_db_client_connections`, `max_user_client_connections` | Clients for the requested database or login role, including clients waiting for a server. |
| `max_db_connections`, `max_user_connections` | PostgreSQL connections across pools for one logical database or backend role. For example, two clients routed through the same forced user share that user's server allowance. |
| `default_pool_size` | PostgreSQL connections in one database and backend-user pool. Set `pool_size` on a database or user to override the default of 20. Zero removes the per-pool ceiling. |

PostgreSQL uses a separate connection to cancel a query. For a pool with a positive `pool_size`, a cancellation can open a connection while the combined server and cancellation count is below twice that size. This can take the database or backend role over its connection limit. Open cancellation sockets count toward those limits when the pooler tries to open a normal connection.

When all normal connections are busy, `reserve_pool_size` allows extra servers after a client waits `reserve_pool_timeout` seconds. Setting either value to zero disables the reserve. Database and user caps still apply. Set `min_pool_size` to retain idle backends. With a positive pool size, the pooler also opens backends up to the minimum for a fixed backend user or a pool with a connected client. Use `SHOW DATABASES`, `SHOW USERS` and `SHOW POOLS` to inspect limits and occupancy.

`load_balance_hosts = round-robin` rotates through the host list when opening backends. `disable` keeps using a successful host and advances after a failure. `target_session_attrs` accepts `any`, `primary`, `standby`, `read-only`, and `read-write`. A primary with read-only transactions can satisfy `primary` and `read-only`. Eligibility depends on the status PostgreSQL reports after authentication and any `connect_query`. PostgreSQL 14 and later report the status needed for role selection. If a server reports insufficient information, use `any` or select a different server. [PgBouncer target selection proposal](https://github.com/pgbouncer/pgbouncer/pull/1534)

A `connect_query` must leave PostgreSQL outside a transaction. The pooler retires an unusable connection. It keeps an open or failed client transaction on its backend until commit, rollback, or disconnect. Applications that need persistent backend state, such as a `LISTEN` subscription, need a dedicated PostgreSQL connection.

For hostnames, `dns_max_ttl` sets the time to live (TTL) for successful DNS lookups. `dns_nxdomain_ttl` controls how long it caches failed lookups. Both default to 15 seconds. Set `dns_zone_check_period` to poll the zone's DNS start-of-authority (SOA) record. When its serial advances, the pooler checks the cached addresses in that zone again. A connection to a removed address closes after its current transaction finishes. Zone checks default to off.

### Set timeouts

Durations use seconds unless the table specifies a different unit. Use `SHOW CONFIG` for the current global values and defaults. Changes to client login and query deadlines apply to work already in progress. Elapsed time counts from the start of the login or request.

| Setting | Effect |
| --- | --- |
| `client_login_timeout`, `client_idle_timeout` | Bound the time to complete login or the time a connected client can remain idle. |
| `idle_transaction_timeout`, `transaction_timeout` | Bound time idle inside a transaction or total time in a transaction. |
| `query_wait_timeout`, `query_wait_notify` | Disconnect after the queue deadline or send one notice per wait. The defaults are 120 and 5 seconds, respectively. Zero disables the corresponding behavior. A database or user can override the wait timeout. An override of `-1` inherits the next wider setting. |
| `query_timeout` | Limit elapsed time from query arrival, including time waiting for a backend. |
| `cancel_wait_timeout` | Bound the time to forward a cancellation request. The default is 10 seconds. Zero disables the forwarding deadline. |
| `server_connect_timeout`, `server_login_retry` | Bound the connection attempt and the delay before retrying a failed login. |
| `server_lifetime`, `server_idle_timeout` | Retire a backend when it reaches its age or idle limit. An active transaction can finish. A global lifetime of zero closes the backend after one use. |
| `server_check_delay`, `server_check_query` | Check a backend before reuse after the configured idle interval. |
| `pool_idle_timeout`, `autodb_idle_timeout` | Free an empty database/user pool or a database created from a `*` route after its last client and server connections close. Its statistics expire with it. The pooler retains a fixed-user pool with a positive minimum size. Individual pool cleanup defaults to off. Wildcard database cleanup defaults to one hour. |
| `tcp_user_timeout` | On Linux, limit how long transmitted data can remain unacknowledged, in milliseconds. Zero selects the OS default. |
| `tcp_keepalive`, `tcp_keepidle`, `tcp_keepintvl`, `tcp_keepcnt` | Enable TCP keepalive and set its idle time, retry interval and probe count. A zero in any of the three tuning fields keeps the OS value. |

On Linux, `tcp_defer_accept` delays acceptance until the client sends data. `client_login_timeout` starts when the pooler accepts the socket. `listen_backlog` sets the kernel queue size for pending connections at startup.

Use `server_reset_query_always` with `server_reset_query` to reset a backend after each transaction. The default reset query is `DISCARD ALL`. If a reset fails, the pooler discards the backend. Use `track_extra_parameters` to restore additional settings that PostgreSQL reports to the client.

## Control the daemon

Run these commands in the `pgbouncer` admin database. Use `SHOW CONFIG` to inspect global settings, `SHOW DATABASES` to see the configured routes and `SHOW POOLS` to inspect the pools in use. An optional `db` argument selects a logical database from the INI file. Omit it for a daemon-wide operation.

To grant console access to another login, list its name in `admin_users` and in the credential file. For read-only console access, use `stats_users`. With trust authentication, anyone who can reach the listener can claim a listed name.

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

The upstream runner stages selected test cases in a temporary directory and writes its case-by-case results to `target/transaction-upstream/`. Some cases need Linux `socat` or libpq 17 or later. The network tests change loopback traffic with `tc` and `iptables`. Run them inside an isolated Linux network namespace with both tools, `sudo`, and `USE_SUDO=1`. For the full run, provide IPv6 loopback connectivity in that namespace and pass `--require-no-skips` to the upstream runner. The inventories identify each selected upstream case. [Transaction regressions](test/transaction_upstream_nodes.txt) · [Deployment tests](test/deployment_upstream_nodes.txt) · [Limits and authentication tests](test/limits_upstream_nodes.txt) · [Target selection tests](test/target_session_attrs_nodes.txt)
