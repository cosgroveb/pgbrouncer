# Connection pools, queues, timeouts, and maintenance

A frontend connection is the client socket that the pooler accepts. A backend connection is the PostgreSQL socket that the pooler opens. In transaction pooling, a frontend keeps its connection while the pooler assigns a backend only for a transaction. The pooler releases a backend after PostgreSQL reports that the transaction is idle and the protocol exchange has finished.

A pool serves one logical database name and one effective backend user. A database entry with `user=` selects that backend user. Otherwise the client login user is the backend user. Pools use the logical database name even when several names connect to the same PostgreSQL database.

## Pool size and backend connection caps

A backend slot counts one PostgreSQL connection while it is connecting, active, or idle. The pool reserves the slot before it starts the connection. An idle backend still uses capacity.

| Setting | Default | Scope | Effect |
|---|---:|---|---|
| `default_pool_size` | 20 | Global | Sets a route's `pool_size` when no user or database value exists. |
| `pool_size` | Inherits `default_pool_size` | Database and backend user | Sets the regular backend limit for one pool. A user value takes precedence over a database value. |
| `reserve_pool_size` | 0 | Global, database, and backend user | Adds temporary backend capacity after `reserve_pool_timeout`. The database alias `reserve_pool` sets this value. |
| `reserve_pool_timeout` | 5 seconds | Global | Sets how long a checkout waits before it can use reserve capacity. |
| `min_pool_size` | 0 | Global and database | Sets the target count of idle and active backends to maintain. It cannot be set per user. |
| `max_db_connections` | 0 | Global and database | Caps backend slots across pools for one logical database name. |
| `max_user_connections` | 0 | Global and backend user | Caps backend slots across pools for one effective backend user. |

Connection counts range from zero through 2,147,483,647. Where a database or user accepts `pool_size`, `reserve_pool_size`, or `min_pool_size`, a value of `-1` inherits the next wider setting. Duration values use finite, nonnegative seconds and can include fractions. `query_wait_notify` is the exception. It uses whole seconds.

A `pool_size` of 0 disables the local pool limit. A global `max_db_connections` or `max_user_connections` value of 0 disables that aggregate cap. A scoped aggregate value of 0 inherits the global value.

A regular checkout can use reserve capacity only after the pool has a PostgreSQL welcome, `reserve_pool_size` is nonzero, `reserve_pool_timeout` is nonzero, and the checkout has waited at least the configured delay. The local limit then becomes `pool_size` plus `reserve_pool_size`. Initial backend login and minimum-pool warm-up do not use reserve capacity. `pool_size=0` disables reserve acquisition.

`max_db_connections` applies to the logical database name. `max_user_connections` applies to the effective backend user. The pooler checks these aggregate limits before opening a backend. If a matching aggregate cap is full, it can close the oldest idle backend charged to that database or user. If no idle backend can free capacity, checkout waits. Local pool pressure can also evict an idle backend from that pool.

Changing a pool limit does not interrupt an active transaction. A smaller limit closes idle backends until the pool fits. Active backend slots remain allocated, and new checkout work waits until capacity becomes available.

## Frontend connection limits

| Setting | Default | Scope | Effect |
|---|---:|---|---|
| `max_client_conn` | 100 | Global | Caps accepted frontend connections for normal application clients. |
| `max_db_client_connections` | 0 | Global and logical database | Caps frontend clients by logical database name. |
| `max_user_client_connections` | 0 | Global and login user | Caps frontend clients by submitted login user. |

The pooler counts a socket as soon as it accepts it, before it reads the startup packet. `max_client_conn` is checked after a normal startup packet arrives. A silent socket therefore consumes process-wide capacity. A login to the admin database or a cancellation request bypasses the global application login limit. An admin socket still contributes to the process-wide count while it is open.

The pooler reserves database and user client slots before authentication. A login waiting for a password therefore counts against those limits. The reservation lasts for the frontend session. Administrators bypass the scoped limits. A read-only console user must satisfy them.

A global `max_client_conn` of 0 rejects normal application clients. A zero global database or user cap leaves that count uncapped. A zero database or user override inherits its global cap.

## Checkout queue and request timeouts

When no backend is available, the frontend remains connected and its request waits for capacity. The request clock starts when the pooler reads the first message for that request. It starts before checkout and continues after the pool assigns a backend.

| Setting | Default | Scope | Effect |
|---|---:|---|---|
| `query_wait_timeout` | 120 seconds | Global, database, and login user | Limits time waiting for a backend. The login user's value takes precedence over the database value, which takes precedence over the global value. Zero disables the deadline. |
| `query_timeout` | 0, disabled | Global and login user | Limits a request from its first frontend message. While checkout waits, only the global value applies. After assignment, a login-user value overrides global. |
| `query_wait_notify` | 5 whole seconds | Global | Sends one `NOTICE` for a backend wait after the configured whole-second threshold plus one second. Zero disables notices. A later wait can produce another notice. |
| `client_login_timeout` | 60 seconds | Global | Starts at socket acceptance and covers startup, authentication, and the first backend login. Zero disables this timer. While the pooler waits for its first PostgreSQL startup reply, the global `query_timeout` and effective `query_wait_timeout` also apply. |
| `client_idle_timeout` | 0, disabled | Global and login user | Closes a frontend with no backend, no checkout, and no outstanding request after the client has been idle. |
| `idle_transaction_timeout` | 0, disabled | Global and login user | Closes a frontend that has an open transaction and no outstanding server request. |
| `transaction_timeout` | 0, disabled | Global and login user | Limits an open transaction. The timer starts when PostgreSQL reports an open or failed transaction and continues across queries in that transaction. |

The login role supplies the session timeout overrides even if a database forces a different backend role. A database or user `query_wait_timeout` of `-1` inherits the next wider setting. A zero user override for the other session timeouts inherits the global value. Changing a login or request deadline keeps the original start time. Elapsed time counts toward the new deadline.

A session timeout sends a PostgreSQL error with SQLSTATE `08P01` and closes the frontend connection. If the login timer expires while the pooler writes the startup reply, the connection can close without a final error message. `query_wait_timeout=0` disables only the wait deadline. `query_timeout=0` disables the query deadline.

`SHOW POOLS` reports waiting clients, active and idle backends, backend logins, and the longest wait. The `cl_waiting` column gives the number of waiting clients. The `maxwait` and `maxwait_us` columns give the longest wait in whole seconds and fractional microseconds.

## Backend timers and connection health

| Setting | Default | Scope | Effect |
|---|---:|---|---|
| `server_connect_timeout` | 15 seconds | Global | Limits a new backend DNS, connect, TLS, and startup attempt. Zero disables this deadline. |
| `server_login_retry` | 15 seconds | Global | Sets the retry interval for retryable backend login failures. |
| `server_check_delay` | 30 seconds | Global | Sets how long a backend must be idle before the pooler runs the check query during checkout. |
| `server_idle_timeout` | 600 seconds | Global | Retires an idle backend after the configured time since last use. Zero disables this timer. |
| `server_lifetime` | 3600 seconds | Global and database | Retires a backend by age at an idle boundary. An active transaction can finish. An effective global value of 0 retires a backend after it has been used. |

The pooler checks idle socket liveness every second. It removes a backend when its lifetime or idle timer expires, its DNS address becomes stale, the socket closes or has unexpected data, or the pool is paused, retired, or over capacity.

The default `server_check_query` is `<empty>`. The pooler sends an empty SQL query when it checks the backend. A literal empty setting disables the check. A check must finish with `ReadyForQuery` status `I` (idle) and no extra buffered data. A check error or a check that takes longer than five seconds makes the backend unusable. The check runs during checkout after `server_check_delay`. Idle maintenance checks socket liveness but does not run the SQL check query.

`server_idle_timeout` measures time since last use. `server_lifetime` measures time since connection creation. Both act when the backend is idle. They do not interrupt an active transaction. A zero `server_lifetime` at global scope is a special case. The pooler retires the backend after its first use. A zero database override inherits the global lifetime.

## Minimum pools and pool cleanup

`min_pool_size` defaults to 0. For a forced backend user, the pooler opens minimum-pool connections before the first application login. Maintenance restores the target. For a non-forced route, the pooler maintains a minimum only while clients use that pool. The target is the lower of `min_pool_size` and `pool_size`. If `pool_size=0`, the warm-up target is 0. The minimum still protects existing connections from the idle timeout. For example, `pool_size=0` with `min_pool_size=1` preserves one backend once a client opens it.

| Setting | Default | Effect |
|---|---:|---|
| `pool_idle_timeout` | 0, disabled | Removes a pool after it has no clients and no connected backend servers. An idle backend keeps the pool alive. |
| `autodb_idle_timeout` | 3600 seconds | Removes an idle wildcard-created database after it has no clients or servers and is not paused. The cleanup removes all pools and statistics for that database name. |

A pool with a fixed backend user and positive minimum stays registered even when it has no backend. The pooler checks for unused pools and wildcard databases every second. Pool-local maintenance also runs when a backend returns or a server or DNS deadline expires.

## Reset and backend reuse

`server_reset_query` defaults to `DISCARD ALL`. `server_reset_query_always` defaults to 0, so the pooler does not run the reset query after every transaction. If enabled, a reset runs before backend reuse. A reset error or timeout discards the backend. Background reset work keeps the backend slot allocated until reset completes.

The pooler restores tracked client parameters when it attaches a backend. With the default reset policy, untracked session state can remain on the backend. See [session parameters](protocol.md#session-parameters).

The pool stores prepared statement state on each backend. The pooler clears that cache if a statement in the reset query equals `DISCARD ALL` or `DEALLOCATE ALL`, ignoring case and surrounding whitespace. See [prepared statements](protocol.md#prepared-statements).

## Cancellation and protocol boundaries

Each frontend receives a random cancellation key. The pooler maps it to that frontend's current request and backend assignment. It does not expose the PostgreSQL backend's cancellation key. An idle frontend has no assigned request to cancel. If a request waits for a backend, the pooler records the cancellation and sends it after it assigns a backend and writes the request bytes.

An active cancel opens a separate connection to the selected PostgreSQL endpoint, applies the route's TLS settings, and sends PostgreSQL's 16-byte `CancelRequest` with the backend key. `cancel_wait_timeout` defaults to 10 seconds. It bounds cancellation capacity and network waits. `server_connect_timeout` also bounds cancellation connection setup. When `cancel_wait_timeout` is zero, only connection setup has a deadline, and only if `server_connect_timeout` is positive. A cancel connection can wait for a slot when cancellation capacity is full.

With a positive `pool_size`, a new cancellation can open when the combined number of backend and cancellation connections is below twice the pool size. Later reserve backends can raise the combined count above that threshold. A cancellation slot also increments the current database and user backend counts. For nonzero `pool_size`, the cancellation path does not check aggregate `max_db_connections` or `max_user_connections`. A `pool_size=0` cancellation slot does check those aggregate caps.

If a cancellation might have reached PostgreSQL but the pooler cannot confirm the result, the pooler discards the backend instead of reusing it. COPY, extended-protocol batching, tracked parameters, and prepared statements affect when a backend is idle and how the pooler restores client state. See the [client protocol](protocol.md).
