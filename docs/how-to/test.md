# How to verify a pooler change

Run the Rust tests and exercise the affected PostgreSQL behavior through a client. Run the following commands from the project root as a regular OS user. The integration fixtures start a temporary PostgreSQL cluster and require permission to bind local sockets.

1. Use a Rust toolchain with support for edition 2024, `pkg-config`, and the OpenSSL development headers and libraries. For integration tests, provide Python 3.10 or later, `uv`, the `openssl` command, and the PostgreSQL programs `pg_config`, `initdb`, `pg_ctl`, `psql`, and `pg_basebackup`. Install the locked test dependencies in the project environment.

   ```sh
   uv sync --locked --extra test
   ```

2. Run the unit tests. To check a change to backend limits, run the integration file below. For a different change, use a pytest keyword that matches its test module or case.

   ```sh
   cargo test --locked
   ./test/run-integration.sh -k test_backend_limits
   ```

3. Run the full local integration suite after the focused tests pass.

   ```sh
   ./test/run-integration.sh
   ```

4. If the change affects compatibility with PgBouncer, run the relevant upstream inventory. For example, the following commands collect and execute the target selection cases. These tests need PostgreSQL 14 or later for the role status parameters.

   ```sh
   .venv/bin/python -I test/run_upstream_transaction.py --collect --nodes test/target_session_attrs_nodes.txt
   .venv/bin/python -I test/run_upstream_transaction.py --target rust --build --nodes test/target_session_attrs_nodes.txt --require-no-skips
   ```

5. For all four upstream inventories, use a disposable Linux environment with its own network namespace. Some tests change the loopback traffic controls and firewall rules. Provide IPv6 loopback, `socat`, libpq 17 or later, and a test user with permission to run `tc` and `iptables` through `sudo` inside that environment. Run the full selection there.

   ```sh
   USE_SUDO=1 .venv/bin/python -I test/run_upstream_transaction.py --target rust --build --require-no-skips
   ```

6. Check the exit status and open `target/transaction-upstream/rust/manifest.json`. Confirm that the report lists the intended inventories, all selected cases passed, and the skip count is zero. For a failed case, look up its ID in `pytest.log`. To compare runs, select a separate report directory for each. See the [runner options and report files](../reference/tests.md).
