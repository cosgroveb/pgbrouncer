# pgbrouncer

`pgbrouncer` shares PostgreSQL connections between successive client sessions. Each client keeps one PostgreSQL connection across queries, transactions, and commits. When all connections are in use, the next client waits at login. Before it reuses an idle connection, the pooler runs `DISCARD ALL` and waits for PostgreSQL to confirm the reset. This removes session state such as temporary tables and prepared statements.

## Run locally

Use a local PostgreSQL database and a dedicated login role. Configure PostgreSQL to accept that role with `trust` from loopback. Any process that can reach the pooler can connect as the configured role without a password. Both network connections use plaintext.

Save this configuration as `pgbrouncer.toml`. Set `database` and `user` to names that exist in your PostgreSQL cluster.

```toml
listen = "127.0.0.1:6432"
backend = "127.0.0.1:5432"
database = "app"
user = "app_user"
pool_size = 5
```

Start the pooler in the foreground.

```sh
cargo run -- pgbrouncer.toml
```

Run these commands from a second terminal. Each command opens a new client session. With no other clients, both should print the same PostgreSQL process ID.

```sh
psql -X 'host=127.0.0.1 port=6432 dbname=app user=app_user' -Atc 'SELECT pg_backend_pid()'
psql -X 'host=127.0.0.1 port=6432 dbname=app user=app_user' -Atc 'SELECT pg_backend_pid()'
```

## Scope

The pool serves one database and one role using PostgreSQL wire protocol 3.0. Clients can use PostgreSQL prepared statements within a session because the backend stays assigned until disconnect. The pooler supports `application_name` and `client_encoding` at startup. The pooler reuses an idle connection only when both settings match. It rejects other startup settings. PostgreSQL handles later `SET` commands.

`pool_size` limits the PostgreSQL connections the pooler holds. A client can wait up to 30 seconds for a slot. If a client disconnects during a query, the pooler closes that connection. PostgreSQL can continue running the query until it detects the disconnect, even after the pooler opens a replacement.

The pooler also closes a backend after an unfinished transaction or a session that streamed data with `COPY FROM STDIN` or `COPY TO STDOUT`. It accepts startup packets up to 64 KiB. After login, the limit on the PostgreSQL message length field is 16 MiB. If the pooler cannot finish writing a message within 30 seconds, it closes the session. Queries can take longer to execute.

Transaction pooling, statement pooling, TLS, password authentication, query cancellation, replication, the PgBouncer admin console, and configuration reload are outside this first port. Restart the process to change its configuration.

## Run the integration tests

Install Rust with Cargo, Python 3.10 or later, uv, and the PostgreSQL server tools. Run the tests as a regular user. The test runner builds the Rust executable. The Python fixtures find `initdb` and `pg_ctl` through `pg_config`, start a disposable PostgreSQL cluster, and stop it after the run.

```sh
./test/run-integration.sh
```

The Python suite includes ported PgBouncer tests for `COPY`, prepared queries, startup settings, and the global pool size. Additional tests check which PostgreSQL process serves each session and what state survives a disconnect. The source revision is `ac3bb6d748cefc9470c2c66e061549a59a072ce3`. [Upstream tests](https://github.com/cosgroveb/pgbouncer/tree/ac3bb6d748cefc9470c2c66e061549a59a072ce3/test)
