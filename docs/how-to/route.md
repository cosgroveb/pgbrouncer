# How to route writes and reporting queries to different servers

Give applications separate database names for writes and standby reads. Use PostgreSQL 14 or later for the backend role status. Keep the existing client authentication settings and the CA configuration for `server_tls_sslmode = verify-full`.

1. Add both routes to the existing `[databases]` section. Replace the hostnames and database name. PostgreSQL must accept the client's backend role on the eligible hosts.

   ```ini
   writes = host=pg-a.example.org,pg-b.example.org dbname=app target_session_attrs=read-write
   reports = host=pg-a.example.org,pg-b.example.org dbname=app target_session_attrs=standby
   ```

2. In the pooler's admin console, run `RELOAD` and then `SHOW DATABASES`. Check the host list and target setting for both rows. If a changed route already had active transactions, run `WAIT_CLOSE writes` or `WAIT_CLOSE reports` to wait for the old connections to finish.

3. Connect to each logical database as an application user. Run the following query through each connection.

   ```sql
   SELECT pg_is_in_recovery(), current_setting('default_transaction_read_only')
   ```

   Through `writes`, expect `false` and `off`. Through `reports`, expect `true` for recovery.

4. If a route cannot open a backend, check hostname resolution, certificate names, and the login credentials for each candidate. Check any `connect_query` that changes the session's read-only setting. A primary can default to read-only transactions. It then qualifies for `primary` but fails the `read-write` check. See [backend target selection](../reference/connections.md).

Direct the application's writes and reports to their respective **logical database names**. The pooler selects a backend when it opens the connection. It does not classify SQL statements as reads or writes.
