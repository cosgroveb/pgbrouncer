# How to add a transaction pooling regression test

Reproduce the failure through the same PostgreSQL client operation that exposed it. For a change to public behavior, use the configurable daemon fixture in the local integration suite.

1. Add the case to the matching module under `test/`. Use `transaction_pooler` when the case needs an INI setting, multiple hosts, a Unix listener, or a specific pool size. The fixture starts the daemon against a temporary PostgreSQL cluster. If the first login is what the test needs to observe, set `wait_ready=False` to skip the fixture's readiness query.

2. For a case that depends on connection reuse, start one pool with one backend. Keep both client connections open so the test can distinguish a client disconnect from a backend handoff. Check a client-visible result, such as the PostgreSQL process ID.

   ```python
   def test_idle_clients_can_share_one_backend(transaction_pooler):
       with transaction_pooler(pool_size=1) as pool:
           with pool.conn() as first, pool.conn() as second:
               first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
               second_pid = second.execute("SELECT pg_backend_pid()").fetchone()[0]
               assert first_pid == second_pid
   ```

3. If the failure depends on an open transaction, issue `BEGIN` on the client that should retain the backend. Observe the competing operation from another connection. Use `pool.admin_conn()` for pooler state and `postgres.admin()` for PostgreSQL state. While waiting for a state change, use a bounded wait with a diagnostic that identifies the missing state.

4. Run the case by its pytest name with `./test/run-integration.sh -k test_idle_clients_can_share_one_backend`, substituting your test's name. Confirm the case fails for the original behavior and passes with the change. Then run the [related suites](test.md).
