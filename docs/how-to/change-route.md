# How to change a database route without cutting off transactions

Reload the route and wait for its old PostgreSQL connections to close. Keep the old destination and credentials usable until the old transactions finish.

1. Connect to the `pgbouncer` admin database as an administrator. Run `SHOW DATABASES` to identify the exact logical database name. Run `SHOW SERVERS` to see its current backend processes.

2. Update the route in the configuration file and issue `RELOAD` in the console. If the console reports an error, correct the file and retry. For a backend TLS change, check the CA, key, and certificate files before retrying.

3. Run `SHOW DATABASES` again. From a new application connection, run a query that confirms the new destination and identity.

   ```sql
   SELECT current_database(), current_user, inet_server_addr(), pg_is_in_recovery()
   ```

   PostgreSQL returns a null server address for a Unix socket connection.

4. For a route named `app`, run `WAIT_CLOSE app`. While the command waits, run `SHOW SERVERS` from a second console. A value of 1 in `close_needed` identifies an old backend marked for retirement. An open transaction can keep it there. If the route needs fresh connections but its settings did not change, issue `RECONNECT app` before `WAIT_CLOSE app`.

5. Once the wait returns, confirm that the application can still query the new destination. The old credentials or destination can now be retired for this route. Check other routes or pooler instances that share them before retiring either.
