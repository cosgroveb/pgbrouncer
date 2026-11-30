# Admin console and process control

pgbrouncer accepts PostgreSQL simple queries on the special `pgbouncer` database. The console returns command status or a PostgreSQL result table.

## Access

The admin console uses the reserved database name `pgbouncer`. Roles in `admin_users` or `stats_users` authenticate with the configured client method.

**Can**

- An administrator can issue all supported commands.
- A statistics user can issue all supported `SHOW` commands, including `SHOW CONFIG`. The result includes unredacted global settings, user lists and file paths.

**Cannot**

- A statistics user cannot change configuration or control clients, servers, or the daemon. The console returns `admin access needed`.
- A role outside both lists cannot log in over TCP.

On a Unix socket, a client that connects as `pgbouncer` with the daemon's OS user ID receives administrator access without a password. The pooler stores credentials from `auth_file` separately from global settings. They do not appear in `SHOW CONFIG`.

The default values for `admin_users` and `stats_users` are empty. The default TCP listener is `127.0.0.1:6432`. The listener accepts loopback addresses only. The default Unix socket path is under `/tmp` with mode `0700`.

## Query syntax

The console accepts one simple query at a time. Command names, setting keys, and `SHOW` items are case-insensitive. The tokenizer accepts ASCII whitespace, `=`, quoted identifiers, quoted strings, and one optional trailing semicolon. It rejects multiple statements, SQL comments, and other syntax.

`SET` accepts either of the following forms.

```sql
SET max_client_conn = 200
SET max_client_conn TO 200
```

The console does not accept the extended query protocol. Parse, Bind, and Execute packets cause an error and close the console connection. `SELECT` receives an explicit unsupported-command error. Other commands outside the parser's command list fail as invalid commands.

## Commands

| Command | Effect |
| --- | --- |
| `SHOW item` | Returns a supported admin table. Supported items appear in the [SHOW tables](#show-tables) section. |
| `SET key = value` or `SET key TO value` | Validates a supported global option and changes its in-memory value. A successful reload restores the file value or default. |
| `PAUSE [database]` | Blocks backend checkout for one database or all databases. Existing work drains, backend server slots close, and the command waits for that closure. New frontend logins can connect and wait for checkout. |
| `RESUME [database]` | Allows backend checkout for one database or all databases. |
| `SHUTDOWN` | Stops the process without waiting for clients or backend servers. |
| `SHUTDOWN WAIT_FOR_CLIENTS` | Stops new TCP accepts and waits until registered frontend connections end. Existing sessions can continue to use backend servers during the drain. |
| `SHUTDOWN WAIT_FOR_SERVERS` | Stops new backend work, pauses every pool, and waits for active work and all backend server slots to close. |
| `RECONNECT [database]` | Marks current backend connections obsolete. Idle connections close. Active transactions retain their backend until release. The pool remains available for new backend connections. |
| `DISABLE database` | Rejects new frontend logins to the database with SQLSTATE `3D000`. Existing sessions remain connected. |
| `ENABLE database` | Allows new frontend logins after `DISABLE`. |
| `KILL [database]` | Pauses checkout, closes backend servers, closes frontend sessions, and waits for them to leave the registries. The database remains paused until `RESUME database`. The no-argument form builds a pause list from configured names and currently realized wildcard names, then closes all registered pools and non-admin frontend sessions. A wildcard template alone does not pause future names realized from that template. |
| `KILL_CLIENT id` | Closes the frontend with the matching `SHOW CLIENTS.id`. The command waits for removal, except when it closes its own admin session. |
| `WAIT_CLOSE [database]` | Waits until no backend marked `close_needed` remains in the selected database or in any database. It does not wait for healthy backend slots. |
| `RELOAD` | Reads the original configuration and credentials again. A successful reload replaces changes made with `SET`. |

Database arguments for `PAUSE`, `RESUME`, `RECONNECT`, `DISABLE`, `ENABLE`, `KILL`, and `WAIT_CLOSE` must name a configured or realized database. The admin database `pgbouncer` cannot be paused, resumed, reconnected, disabled, enabled, killed, or used as a wait target. `DISABLE` and `ENABLE` require a database argument.

`KILL` waits until selected frontend sessions and backend slots leave the registries. It leaves each affected database paused. An operator resumes each database with `RESUME database`. A whole-pool pause blocks `KILL`.

`WAIT_CLOSE` observes only backend slots marked `close_needed`. `RECONNECT` and route changes during reload mark old connections for closure. An active transaction can therefore delay `WAIT_CLOSE` for its own database. A healthy connection on another database does not delay a database-specific wait.

## SHOW tables

`SHOW` supports `VERSION`, `CONFIG`, `DATABASES`, `USERS`, `POOLS`, `CLIENTS`, `SERVERS`, `STATS`, and `STATS_TOTALS`. It does not implement `SHOW PEERS`.

| Command | Columns |
| --- | --- |
| `SHOW VERSION` | `version` |
| `SHOW CONFIG` | `key`, `value`, `default`, `changeable` |
| `SHOW DATABASES` | `name`, `host`, `port`, `database`, `force_user`, `pool_size`, `min_pool_size`, `reserve_pool_size`, `server_lifetime`, `pool_mode`, `load_balance_hosts`, `max_connections`, `current_connections`, `max_client_connections`, `current_client_connections`, `paused`, `disabled`, `target_session_attrs` |
| `SHOW USERS` | `name`, `pool_size`, `reserve_pool_size`, `pool_mode`, `max_user_connections`, `current_connections`, `max_user_client_connections`, `current_client_connections` |
| `SHOW POOLS` | `database`, `user`, `cl_active`, `cl_waiting`, `sv_active`, `sv_idle`, `sv_login`, `maxwait`, `maxwait_us`, `pool_mode`, `load_balance_hosts`, `target_session_attrs` |
| `SHOW CLIENTS` and `SHOW SERVERS` | `type`, `user`, `database`, `replication`, `state`, `addr`, `port`, `local_addr`, `local_port`, `connect_time`, `request_time`, `wait`, `wait_us`, `close_needed`, `ptr`, `link`, `remote_pid`, `tls`, `application_name`, `prepared_statements`, `id` |
| `SHOW STATS` | `database`, `total_server_assignment_count`, `total_xact_count`, `total_query_count`, `total_received`, `total_sent`, `total_xact_time`, `total_query_time`, `total_wait_time`, `total_client_parse_count`, `total_server_parse_count`, `total_bind_count`, `total_client_login_count`, `avg_server_assignment_count`, `avg_xact_count`, `avg_query_count`, `avg_recv`, `avg_sent`, `avg_xact_time`, `avg_query_time`, `avg_wait_time`, `avg_client_parse_count`, `avg_server_parse_count`, `avg_bind_count`, `avg_client_login_count` |
| `SHOW STATS_TOTALS` | `database`, `server_assignment_count`, `xact_count`, `query_count`, `bytes_received`, `bytes_sent`, `xact_time`, `query_time`, `wait_time`, `client_parse_count`, `server_parse_count`, `bind_count`, `client_login_count` |

The statistics views use 64-bit integers for counts, times and byte totals.

`SHOW CONFIG` lists configured options in key order. `default` is NULL when the option has no entry in the runtime's declared default map. `changeable` is `no` for startup-only options and `yes` for every other configured option. A `yes` value does not guarantee that `SET` accepts the option.

`SHOW DATABASES` adds a synthetic `pgbouncer` row. The view omits the wildcard `*` entry and includes realized wildcard routes. The current connection fields count backend server slots and frontend client sessions. The view includes each database's pause and disable state.

`SHOW USERS` includes configured users, users in active pools or sessions, forced backend users, and names from `admin_users` and `stats_users`. `SHOW POOLS` lists registered database and user pools. It counts active clients, waiting clients, active backend servers, idle backend servers, and servers logging in. `maxwait` reports whole seconds. `maxwait_us` reports the fractional microseconds.

`SHOW CLIENTS` reports type `C` and states `idle`, `waiting`, or `active`. `SHOW SERVERS` reports type `S` and states `new`, `idle`, or `active`. The server `remote_pid` is the PostgreSQL backend PID. The client `wait` fields report time in the waiting state. The server `close_needed` field is `1` for an obsolete server or a server with stale DNS. Client `close_needed` and `remote_pid` are `0`. The views report empty strings for `ptr`, `link`, and `tls`, and `none` for `replication`.

`SHOW STATS` returns per-database totals and derived averages. Time totals use microseconds. `avg_*` count and byte fields are rates per elapsed process second. The time average fields are mean microseconds per server assignment, transaction, or query. `SHOW STATS_TOTALS` returns the unaveraged totals. Both views aggregate counters by database across backend users.

Statistics remain in process memory. The runtime has no `RESET STATS` command. Pool idle expiration forgets that pool's counters. Wildcard auto-database expiration forgets its route counters.

## Runtime configuration

`SET` changes shared global options in memory. It does not change an admin session's local state. The console accepts the following global keys.

The limit settings are `autodb_idle_timeout`, `cancel_wait_timeout`, `client_idle_timeout`, `client_login_timeout`, `default_pool_size`, `dns_max_ttl`, `dns_nxdomain_ttl`, `dns_zone_check_period`, `idle_transaction_timeout`, `max_client_conn`, `max_db_client_connections`, `max_db_connections`, `max_user_client_connections`, `max_user_connections`, `min_pool_size`, `pool_idle_timeout`, `query_timeout`, `query_wait_notify`, `query_wait_timeout`, `reserve_pool_size`, `reserve_pool_timeout`, `scram_iterations`, `server_check_delay`, `server_connect_timeout`, `server_idle_timeout`, `server_lifetime`, `server_login_retry`, `tcp_defer_accept`, `tcp_keepalive`, `tcp_keepcnt`, `tcp_keepidle`, `tcp_keepintvl`, `tcp_user_timeout`, and `transaction_timeout`.

The additional settings are `pool_mode`, `max_prepared_statements`, `server_check_query`, `server_reset_query`, `server_reset_query_always`, `load_balance_hosts`, `target_session_attrs`, `auth_type`, `admin_users`, `stats_users`, `client_tls_sslmode`, `server_tls_sslmode`, `server_tls_ca_file`, `server_tls_cert_file`, `server_tls_key_file`, `ignore_startup_parameters`, and `verbose`. The transaction runtime accepts only `pool_mode=transaction`.

The startup-only settings are `disable_pqexec`, `job_name`, `listen_addr`, `listen_backlog`, `listen_port`, `pidfile`, `pkt_buf`, `resolv_conf`, `so_reuseport`, `track_extra_parameters`, `unix_socket_dir`, `unix_socket_group`, `unix_socket_mode`, and `user`. `SET` rejects these options with a `requires a restart` error. During reload, the runtime keeps the current value and logs a warning when the file changes one.

Reload reads the same configuration file. It loads the new configuration and log file before replacing shared state. A parse or log file open failure leaves the old configuration and log sink active. The runtime reconciles pools after a successful reload. Changed and removed routes retire old pools. Active transactions keep old backend connections until release. New checkouts use current route configuration.

## Signals and shutdown

| Signal | Action |
| --- | --- |
| `SIGHUP` | Reload configuration. |
| `SIGUSR1` | Pause all pools and close their backend servers. |
| `SIGUSR2` | Resume all pools. |
| `SIGTERM` | Stop accepting TCP clients and wait for frontend connections to end. |
| `SIGINT` | Stop new backend work and wait for backend servers to close. |
| `SIGQUIT` | Stop immediately. |

A second `SIGINT` or `SIGTERM` during drain changes the mode to immediate. `SIGUSR2` has no effect during shutdown. The Unix listener remains open for admin-only access while the process drains.

`SHUTDOWN WAIT_FOR_CLIENTS` lets existing sessions finish their work while the listener rejects new normal connections. `SHUTDOWN WAIT_FOR_SERVERS` refuses new backend work, closes idle backend connections, and waits for active transactions to finish before exit. A login waiting for its first backend receives SQLSTATE `57P01` and message `server shutting down`.

## Process restart and peer support

The admin console has no `RESTART` command. `RELOAD` changes runtime configuration. `RECONNECT` rotates backend connections. Startup-only listener settings require a new process.

Unix socket handoff uses distinct socket directories. Each instance binds `.s.PGSQL.<listen_port>` under its resolved `unix_socket_dir`. It rejects an existing socket path and removes only the socket inode that it created. The replacement can accept new clients through its own directory while the original process drains existing clients after `SIGTERM`.

On Linux, `so_reuseport` allows two TCP listeners to bind one address. Each process keeps its own clients, backends, and cancellation keys.

The configuration parser accepts `peer_id`, but the runtime has no peer connection management or `SHOW PEERS` view. The `addr` and `port` fields in `SHOW CLIENTS` and `SHOW SERVERS` report frontend and backend socket endpoints.

## Logs

Each log line contains the UTC timestamp, process ID, severity and message. The daemon writes to standard error unless started with `--quiet`. If `logfile` has a nonempty path, the daemon also appends each line there. The logger ignores write errors. By default, `log_connections` logs the remote endpoint when the pooler opens a PostgreSQL connection. Setting it to zero suppresses that message.

The configuration parser accepts `log_stats`, `stats_period`, `syslog`, `syslog_facility`, and `syslog_ident`. The runtime has no periodic statistics logger or syslog sink.
