# How to replace a running pooler

Move new clients to a replacement daemon while established clients finish on the original daemon. Give each instance a Unix socket directory and PID file of its own. Keep the original instance address available during the handoff. A cancellation must reach the process that accepted the client.

1. Arrange for Unix clients to use a stable directory symlink as their connection `host`. In each daemon's configuration, set `unix_socket_dir` to its own instance directory. Set `pidfile` to a distinct file. Both instances must use the port that clients request. On Linux, if both instances also listen on the same TCP address and port, set `so_reuseport = 1` on both **before** they bind.

2. Start the replacement. Connect to its instance directory and run an application query before changing the client address. In these commands, set `socket_root` to the absolute path of the directory containing `old`, `new`, and the client symlink `current`. Replace the port, database, and user with your own values.

   ```sh
   psql -X "host=$socket_root/new port=6432 dbname=app user=app_user" -c 'SELECT 1'
   ```

3. On Linux, create a temporary symlink beside `current` and rename it into place. Use an unused name for the temporary link. Verify that a fresh application connection succeeds through `current`.

   ```sh
   ln -s new "$socket_root/current.next"
   mv -Tf "$socket_root/current.next" "$socket_root/current"
   psql -X "host=$socket_root/current port=6432 dbname=app user=app_user" -c 'SELECT 1'
   ```

4. Through the original instance's **own directory**, issue `SHUTDOWN WAIT_FOR_CLIENTS`. For implicit owner access, run the command as the daemon's OS user. Use a separate terminal for monitoring.

   ```sh
   psql -X "host=$socket_root/old port=6432 dbname=pgbouncer user=pgbouncer" -c 'SHUTDOWN WAIT_FOR_CLIENTS'
   ```

5. Inspect `SHOW CLIENTS` through the original instance's Unix admin socket while it drains. Arrange for applications with persistent client connections to reconnect. A new cancellation sent through the switched symlink can miss work on the original process. Clients that need cancellation throughout the drain require a path back to that process.

6. Confirm that the original process exits and its socket disappears. Run the application query through `current` again. If a crash left a socket or PID file behind, confirm its owner process stopped before removing the stale path.
