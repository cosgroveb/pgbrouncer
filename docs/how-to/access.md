# How to authenticate local clients with SCRAM

Configure a local application to authenticate as its own PostgreSQL role. SCRAM stands for Salted Challenge Response Authentication Mechanism. Use a filesystem socket for the client connection and a verified TLS connection to PostgreSQL.

**Can**

- SCRAM can authenticate the role without sending its password.

**Cannot**

- SCRAM cannot encrypt the application's SQL or results. Restrict access to the Unix socket directory.

1. Create a socket directory next to the configuration file. Grant access to the daemon and the OS users who should reach the pooler. Set the directory group and `unix_socket_group` if the daemon and application use different groups. Give the daemon permission to create the socket with that group.

2. Configure a route without a fixed backend user. Replace the example hostname and database name. Put the certificate authority (CA) certificate that issued the PostgreSQL server certificate in `postgres-ca.pem`. The PostgreSQL server certificate must cover the hostname in the route.

   ```ini
   [databases]
   app = host=pg-a.example.org port=5432 dbname=app

   [pgbouncer]
   listen_addr =
   listen_port = 6432
   unix_socket_dir = sockets
   unix_socket_mode = 0770
   auth_type = scram-sha-256
   auth_file = userlist.txt
   server_tls_sslmode = verify-full
   server_tls_ca_file = postgres-ca.pem
   ```

3. In `userlist.txt`, enter the login role and its **exact PostgreSQL SCRAM verifier** as two double-quoted fields on one line. Restrict read access to the daemon's OS user. A verifier derived separately from the same password can have a different salt. If the route specifies `user=`, supply that backend role's password for outgoing SCRAM authentication. See [credentials and authentication](../reference/connections.md).

4. Start the daemon with the configuration file. If the daemon already uses the configured listeners, reload it from its admin console. Changes to the listener address or socket directory require a restart.

   ```sh
   cargo run -- pgbrouncer.ini
   ```

5. From the configuration directory, connect through the socket as the application. Enter the password at the prompt. Replace `app_user` with the PostgreSQL role.

   ```sh
   psql -X -W "host=$PWD/sockets port=6432 dbname=app user=app_user" -c 'SELECT current_user, current_database()'
   ```

   Confirm that the query returns the intended PostgreSQL role and database. Make a fresh connection with an incorrect password and confirm that the pooler rejects it.
