# Daemon configuration

The daemon runs in the foreground and serves transaction pools. The daemon reads one configuration file from its command line.

## Command line

| Option | Effect |
| --- | --- |
| `--help`, `-h` | Print command help and exit. |
| `--version`, `-V` | Print the program version and exit. |
| `--quiet`, `-q` | Suppress log copies to standard error. A configured `logfile` still receives log lines. |
| `--` | Stop parsing options. The next argument is treated as the configuration path. |

The command requires one configuration file and has no default path. Unknown options, a missing path, or a second path cause an error with exit status 64. Configuration and `logfile` errors use status 78. Listener and signal-handler setup errors use status 71. PID-file creation errors use status 73.

See [signals and shutdown](admin.md#signals-and-shutdown) for process control.

## Pool mode

The global default is `pool_mode=transaction`. A database entry can override the global value. A setting on the backend user takes precedence over both.

The INI parser accepts session, transaction, and statement as `pool_mode` values. The runtime rejects a route whose effective mode is session or statement. The parser accepts these values, but login rejects a route with either mode.

The flat TOML format accepts only transaction mode. It defaults to transaction when `pool_mode` is omitted.

## Configuration formats

The daemon supports PgBouncer-style INI and a restricted flat TOML format. The file extension does not select the format. The format detector sends a TOML document with tables to the INI parser. A flat TOML document uses the transaction TOML schema.

### INI grammar

Each setting occupies one line under a section header.

```ini
[pgbouncer]
listen_addr = 127.0.0.1

[databases]
app = host=127.0.0.1 dbname=app user=app_user

[users]
app_user = pool_size=4
```

The supported sections are `[pgbouncer]`, `[databases]`, and `[users]`. The parser rejects other sections, including `[peers]`. A setting outside a section is invalid. Names are case-sensitive. Unknown setting names are errors.

The parser ignores blank lines and lines whose first nonblank character is a hash or semicolon. Inline comments are not stripped from values. A setting uses `key = value`. A section key can also use `'quoted key' = value`. Unquoted keys contain ASCII letters or digits, underscore, period, hyphen, or asterisk. Later duplicate entries replace earlier entries with the same key.

The parser processes a %include path line at that point in the file. The included file path is relative to the file that contains the include. The parser keeps the active section across the include and permits at most ten nested includes.

Database and user values use space-separated name=value pairs. Single quotes group a value with spaces. Two adjacent single quotes inside a quoted value represent one quote. Values cannot be empty.

Paths for `logfile`, `pidfile`, `auth_file`, `auth_hba_file`, `unix_socket_dir`, and backend TLS files are relative to the main configuration file when they are not absolute.

### Global settings

The `[pgbouncer]` section contains global settings in `name = value` form. It recognizes listener, authentication, TLS, pool, timeout, `host`-selection, DNS, TCP socket, and logging options. It rejects unknown setting names.

The daemon accepts some global keys that have no runtime effect. See [Accepted settings without runtime behavior](#accepted-settings-without-runtime-behavior).

### Database entries

Each `[databases]` key names a logical database. Its value supplies the backend connection parameters.

```ini
[databases]
app = host=primary,standby port=5432 dbname=app user=app_user
```

A database entry accepts `host`, `port`, `dbname`, `user`, `password`, `auth_user`, `auth_dbname`, `auth_query`, `client_encoding`, `datestyle`, `timezone`, `pool_size`, `min_pool_size`, `reserve_pool`, `reserve_pool_size`, `query_wait_timeout`, `max_db_connections`, `max_db_client_connections`, `server_lifetime`, `load_balance_hosts`, `target_session_attrs`, `pool_mode`, `connect_query`, and `application_name`.

All hosts in the comma-separated `host` list share one `port`. The default destination is a Unix socket in `/tmp` on port 5432. PostgreSQL receives the logical database name unless the route sets `dbname`, and the login role unless it sets `user`.

The connection parameters `client_encoding`, `datestyle`, `timezone`, and `application_name` set values in the backend startup packet. If the route specifies `connect_query`, the pooler runs it after PostgreSQL accepts the login. The query must leave the backend outside a transaction.

The name `*` is a wildcard route for logical database names without an exact entry. An exact entry takes precedence. The parser reserves the name pgbouncer for the admin database and rejects it as a configured database entry.

Single quotes allow spaces in a database name.

```ini
[databases]
'reports archive' = host=reporting dbname=reports
```

### User entries

Each `[users]` key names a PostgreSQL login role. Its value sets limits or pool behavior for that role.

```ini
[users]
app_user = pool_size=4 max_user_connections=8
```

A user entry accepts `pool_mode`, `pool_size`, `reserve_pool_size`, `max_user_connections`, `transaction_timeout`, `idle_transaction_timeout`, `query_timeout`, `query_wait_timeout`, `client_idle_timeout`, and `max_user_client_connections`.

The daemon uses different user lookups for different settings. Pool settings such as `pool_size` and `pool_mode` use the resolved backend user. If the database entry sets `user=`, that value names the backend role. Otherwise, the client login role names the backend role. Client timeouts and `max_user_client_connections` use the submitted login role. `max_db_client_connections` uses the logical database. For `query_wait_timeout`, the daemon checks the login role first, then the database entry, then the global setting. See [client and backend limits](pooling.md).

### Peer entries

The INI parser has no `[peers]` section. A file with `[peers]` fails with an invalid-section error.

## Flat transaction TOML

A flat TOML file describes one route.

```toml
listen = "127.0.0.1:6432"
backend = "127.0.0.1:5432"
database = "app"
user = "app_user"
pool_size = 5
pool_mode = "transaction"
```

The required fields are `listen`, `backend`, `database`, `user`, and `pool_size`. The optional field is `pool_mode`. The parser rejects unknown fields. Both socket addresses must use loopback IP addresses. The database and user values must be nonempty and cannot contain NUL bytes. The parser reserves the database name pgbouncer. The TOML loader creates one database route, disables the Unix socket, and sets client authentication to trust.

## Defaults

| Setting | Default |
| --- | --- |
| `listen_addr` | 127.0.0.1 |
| `listen_port` | 6432 |
| `unix_socket_dir` | /tmp |
| `unix_socket_mode` | 0700 |
| `listen_backlog` | 128 |
| backend `host` | /tmp |
| backend `port` | 5432 |
| `pool_mode` | transaction |
| `default_pool_size` | 20 |
| `max_client_conn` | 100 |
| `auth_type` for INI | md5 |
| `auth_type` for flat TOML | trust |
| `load_balance_hosts` | round-robin |
| `target_session_attrs` | any |
| `server_reset_query` | DISCARD ALL |
| `server_reset_query_always` | 0 |
| `server_check_query` | `<empty>` (sends an empty query) |
| `server_tls_sslmode` | prefer |
| `client_login_timeout` | 60 seconds |
| `server_login_retry` | 15 seconds |

The INI defaults enable both TCP and Unix listeners. The Unix socket name is `.s.PGSQL.<listen_port>`. The TCP listener binds to the loopback address only.

An empty `listen_addr` disables TCP. An empty `unix_socket_dir` disables the Unix socket. At least one listener must remain enabled. The Unix socket directory must already exist. The daemon does not create it.

`unix_socket_group` sets the group on the socket file. If the setting is absent, the daemon leaves the group from socket creation unchanged. `unix_socket_mode` controls the socket file mode. An existing socket or other file at the target path causes listener startup to fail. The daemon removes the socket file it created when the listener stops.

`so_reuseport` defaults to false. On Linux, instances that enable this option can bind to the same TCP address and `port`. The daemon returns an error on other operating systems when this option is enabled.

The daemon sets TCP_NODELAY on accepted TCP connections. `tcp_keepalive` defaults to enabled. `tcp_keepidle`, `tcp_keepintvl`, and `tcp_keepcnt` default to zero, which leaves those values to the operating system. `tcp_user_timeout` defaults to zero and uses milliseconds. `tcp_defer_accept` defaults to enabled on Linux and disabled on other systems. On Linux, the enabled defer interval is 45 seconds.

The daemon creates a configured `pidfile` exclusively and writes the process ID to it. An existing path causes startup to fail. The daemon removes the `pidfile` when the process exits normally.

## Reload behavior

SIGHUP and the admin RELOAD command reload the original configuration file. During reload, the daemon retains the current values for the settings below and logs a warning when the file changes one.

The daemon retains these values across reload: `disable_pqexec`, `job_name`, `listen_addr`, `listen_backlog`, `listen_port`, `pidfile`, `pkt_buf`, `resolv_conf`, `so_reuseport`, `track_extra_parameters`, `unix_socket_dir`, `unix_socket_group`, `unix_socket_mode`, and user. The daemon does not apply `disable_pqexec`, `job_name`, `pkt_buf`, `resolv_conf`, or user. Listener changes do not rebind listener sockets during reload. Changes to TCP options for accepted connections can apply to new connections. Existing accepted connections keep their socket options.

## Accepted settings without runtime behavior

The INI parser accepts the global settings below. Changing them has no effect on the running daemon.

- `application_name_add_host`
- `auth_dbname`
- `auth_ident_file`
- `auth_ldap_options`
- `auth_user`
- `conffile`
- `disable_pqexec`
- `job_name`
- `log_disconnections`
- `log_pooler_errors`
- `log_stats`
- `login_notify_message`
- `max_packet_size`
- `peer_id`
- `pkt_buf`
- `resolv_conf`
- `sbuf_loopcnt`
- `server_fast_close`
- `server_round_robin`
- `stats_period`
- `syslog`
- `syslog_facility`
- `syslog_ident`
- `tcp_socket_buffer`
- `user`
- `verbose`

The `[databases]` entries also accept `auth_dbname` and `auth_user`, but the route loader does not use those values. The admin SET command accepts verbose, but changing it does not alter runtime behavior.

See [frontend encryption](connections.md#listener-and-frontend-encryption) for the accepted client TLS values and authentication boundaries.
