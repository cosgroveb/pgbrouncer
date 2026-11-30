# How to diagnose clients waiting for a backend

Find the pool that holds the waiting clients before you change a limit. An application can reach a database or user cap even when its own pool has room for another PostgreSQL connection.

1. Connect to the `pgbouncer` admin database. Use a statistics role for inspection or an administrator role to change settings. See [console access](../reference/admin.md#access). Run `SHOW POOLS` and find the database and user with a positive `cl_waiting` count. Compare `sv_active`, `sv_idle`, and `sv_login` to distinguish busy, idle, and connecting backends.

2. Run `SHOW DATABASES`, `SHOW USERS`, and `SHOW CONFIG`. Compare the affected pool size with the corresponding database and user server limits. The backend user can differ from the login user when the database entry sets `user=`. If an application receives a client limit error during login, inspect the client counts instead. See the [limit definitions and defaults](../reference/pooling.md).

3. Run `SHOW SERVERS`. For a busy PostgreSQL connection, use its `remote_pid` to look up the transaction in `pg_stat_activity` on the corresponding PostgreSQL host. Check for a long query or a transaction that a client left open. If `sv_login` stays high, check PostgreSQL reachability and the pooler log before increasing capacity.

4. If PostgreSQL can accept more connections and the per-pool size is the binding limit, increase `pool_size` on the affected route and run `RELOAD`. If a database or user limit binds first, changing the pool size alone cannot open another backend. Reserve capacity also counts toward those limits.

5. Repeat `SHOW POOLS` under the same workload. Confirm that waiting clients receive backends and the database and user totals stay within the intended PostgreSQL connection budget.
