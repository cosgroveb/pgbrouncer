import select
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from queue import Queue
from threading import Barrier, Event

import psycopg
from psycopg.rows import dict_row


def _startup_packet() -> bytes:
    parameters = b"user\0pooler_test\0database\0pooler_test\0\0"
    body = struct.pack("!I", 196608) + parameters
    return struct.pack("!I", len(body) + 4) + body


def _connect_raw(pooler) -> socket.socket:
    if Path(pooler.host).is_dir():
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.settimeout(3)
        client.connect(str(Path(pooler.host) / f".s.PGSQL.{pooler.port}"))
        return client
    return socket.create_connection((pooler.host, pooler.port), timeout=3)


def _unused_tcp_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _recv_exact(client: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = client.recv(size - len(data))
        if not chunk:
            raise EOFError("pooler closed the connection before the frame completed")
        data.extend(chunk)
    return bytes(data)


def _error_fields(body: bytes) -> dict[str, str]:
    fields = {}
    offset = 0
    while body[offset] != 0:
        name = chr(body[offset])
        offset += 1
        end = body.index(0, offset)
        fields[name] = body[offset:end].decode()
        offset = end + 1
    return fields


def _wait_for_pg_sleep(postgres, pid: int, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with postgres.admin() as admin:
            row = admin.execute(
                "SELECT state, query FROM pg_stat_activity WHERE pid = %s", (pid,)
            ).fetchone()
        if (
            row is not None
            and row[0] == "active"
            and row[1]
            and "pg_sleep" in row[1].lower()
        ):
            return
        time.sleep(0.02)
    raise TimeoutError(f"PostgreSQL backend {pid} did not start pg_sleep")


def _change_database_option(pooler, name: str, value: str) -> None:
    config = pooler.config_path.read_text()
    lines = config.splitlines()
    database_prefix = f"{pooler.database} = "
    for index, line in enumerate(lines):
        if line.startswith(database_prefix):
            lines[index] = f"{line} {name}={value}"
            break
    else:
        raise AssertionError(f"no route for {pooler.database} in config")
    pooler.config_path.write_text("\n".join(lines) + "\n")
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


def _wait_for_client_state(pooler, database: str, state: str, timeout: float = 3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with pooler.admin_conn(row_factory=dict_row) as admin:
            clients = admin.execute("SHOW CLIENTS").fetchall()
        matching = next(
            (
                client
                for client in clients
                if client["database"] == database and client["state"] == state
            ),
            None,
        )
        if matching is not None:
            return matching
        time.sleep(0.02)
    raise TimeoutError(f"no client for {database} entered state {state}")


def test_cancel_request_stops_query_and_backend_is_reused(postgres, transaction_pooler):
    with transaction_pooler(pool_size=1, settings={"max_client_conn": 1}) as pooler:
        with pooler.conn() as conn:
            backend_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
            started = Event()

            def sleep_until_canceled() -> str | None:
                started.set()
                try:
                    conn.execute("SELECT pg_sleep(30)")
                except psycopg.Error as error:
                    return error.sqlstate
                return None

            with ThreadPoolExecutor(max_workers=1) as executor:
                query = executor.submit(sleep_until_canceled)
                assert started.wait(timeout=1)
                _wait_for_pg_sleep(postgres, backend_pid)

                # The cancellation socket must bypass the full client limit.
                conn.cancel()
                assert query.result(timeout=5) == "57014"

        with pooler.conn() as next_client:
            assert next_client.execute("SELECT pg_backend_pid()").fetchone() == (
                backend_pid,
            )


def test_idle_clients_cancel_does_not_interrupt_another_clients_query(
    postgres, transaction_pooler
):
    with transaction_pooler(pool_size=1) as pooler:
        with pooler.conn() as idle_client, pooler.conn() as active_client:
            backend_pid = idle_client.execute("SELECT pg_backend_pid()").fetchone()[0]
            assert active_client.execute("SELECT pg_backend_pid()").fetchone() == (
                backend_pid,
            )
            started = Event()

            def sleep_to_completion() -> int:
                started.set()
                return active_client.execute("SELECT pg_sleep(3), 1").fetchone()[1]

            with ThreadPoolExecutor(max_workers=1) as executor:
                query = executor.submit(sleep_to_completion)
                assert started.wait(timeout=1)
                _wait_for_pg_sleep(postgres, backend_pid)

                # The idle frontend has no assigned backend to cancel.
                idle_client.cancel()
                assert query.result(timeout=5) == 1


def test_cancel_while_waiting_for_backend_is_delivered_after_checkout(
    transaction_pooler,
):
    with transaction_pooler(pool_size=1) as pooler:
        with pooler.conn() as holder, pooler.conn() as waiter:
            holder.execute("BEGIN")
            started = Event()

            def sleep_until_canceled() -> str | None:
                started.set()
                try:
                    waiter.execute("SELECT pg_sleep(10)")
                except psycopg.Error as error:
                    return error.sqlstate
                return None

            with ThreadPoolExecutor(max_workers=1) as executor:
                query = executor.submit(sleep_until_canceled)
                assert started.wait(timeout=1)
                try:
                    deadline = time.monotonic() + 3
                    while time.monotonic() < deadline:
                        with pooler.admin_conn(row_factory=dict_row) as admin:
                            pools = admin.execute("SHOW POOLS").fetchall()
                        if any(
                            row["database"] == pooler.database
                            and row["cl_waiting"] == 1
                            for row in pools
                        ):
                            break
                        time.sleep(0.02)
                    else:
                        raise TimeoutError("client did not wait for the only backend")
                finally:
                    try:
                        waiter.cancel()
                    finally:
                        holder.execute("COMMIT")
                assert query.result(timeout=5) == "57014"


def test_cancel_uses_backend_pool_before_and_after_route_reload(
    postgres, transaction_pooler
):
    with transaction_pooler(pool_size=1) as pooler:
        with pooler.conn() as conn, ThreadPoolExecutor(max_workers=1) as executor:
            conn.execute("BEGIN")

            def sleep_until_canceled() -> str | None:
                try:
                    conn.execute("SELECT pg_sleep(5)")
                except psycopg.Error as error:
                    return error.sqlstate
                return None

            old_backend_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
            old_query = executor.submit(sleep_until_canceled)
            _wait_for_pg_sleep(postgres, old_backend_pid)

            # Changing the connect query retires the current pool while this
            # transaction still owns its backend. Cancellation must use that
            # backend's capacity record after the registry creates a new pool.
            _change_database_option(
                pooler, "connect_query", "'SET application_name TO retired_test'"
            )
            conn.cancel()
            assert old_query.result(timeout=8) == "57014"

            conn.execute("ROLLBACK")
            assert conn.execute("SELECT 1").fetchone() == (1,)
            new_backend_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
            assert new_backend_pid != old_backend_pid
            new_query = executor.submit(sleep_until_canceled)
            try:
                _wait_for_pg_sleep(postgres, new_backend_pid)
                conn.cancel()
                assert new_query.result(timeout=8) == "57014"
            finally:
                if not new_query.done():
                    conn.cancel()


def test_cancel_connection_uses_backend_tls_and_hostname_verification(
    postgres_tls, transaction_pooler
):
    with transaction_pooler(
        pool_size=1,
        server_hosts="localhost",
        server_ports=postgres_tls.port,
        settings={
            "server_tls_sslmode": "verify-full",
            "server_tls_ca_file": str(postgres_tls.ca_file),
        },
    ) as pooler:
        with pooler.conn() as conn:
            backend_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
            started = Event()

            def sleep_until_canceled() -> str | None:
                started.set()
                try:
                    conn.execute("SELECT pg_sleep(30)")
                except psycopg.Error as error:
                    return error.sqlstate
                return None

            with ThreadPoolExecutor(max_workers=1) as executor:
                query = executor.submit(sleep_until_canceled)
                assert started.wait(timeout=1)
                _wait_for_pg_sleep(postgres_tls, backend_pid)

                conn.cancel()
                assert query.result(timeout=5) == "57014"


def test_client_login_timeout_starts_when_socket_is_accepted(transaction_pooler):
    with transaction_pooler(
        settings={"client_login_timeout": 1, "tcp_defer_accept": 0}
    ) as pooler:
        started = time.monotonic()
        with socket.create_connection((pooler.host, pooler.port), timeout=2) as client:
            client.settimeout(3)
            readable, _, _ = select.select([client], [], [], 3)
            assert readable
            assert _recv_exact(client, 1) == b"E"
            length = struct.unpack("!I", _recv_exact(client, 4))[0]
            fields = _error_fields(_recv_exact(client, length - 4))
            assert fields["C"] == "08P01"
            assert fields["M"] == "client_login_timeout"
            assert client.recv(1) == b""
        assert time.monotonic() - started < 3


def test_client_login_timeout_covers_authentication(transaction_pooler, tmp_path):
    auth_file = tmp_path / "userlist.txt"
    auth_file.write_text('"pooler_test" "test-password"\n')
    with transaction_pooler(
        settings={
            "auth_type": "plain",
            "auth_file": str(auth_file),
            "client_login_timeout": 1,
        },
        wait_ready=False,
    ) as pooler:
        started = time.monotonic()
        with _connect_raw(pooler) as client:
            client.sendall(_startup_packet())
            assert _recv_exact(client, 1) == b"R"
            message_length = struct.unpack("!I", _recv_exact(client, 4))[0]
            assert _recv_exact(client, message_length - 4) == struct.pack("!I", 3)
            readable, _, _ = select.select([client], [], [], 3)
            assert readable
            assert _recv_exact(client, 1) == b"E"
            length = struct.unpack("!I", _recv_exact(client, 4))[0]
            fields = _error_fields(_recv_exact(client, length - 4))
            assert fields["C"] == "08P01"
            assert fields["M"] == "client_login_timeout"
            assert client.recv(1) == b""
        assert time.monotonic() - started < 3


def test_client_login_timeout_reports_backend_login_expiry(transaction_pooler):
    port = _unused_tcp_port()
    with transaction_pooler(
        server_hosts="127.0.0.1,localhost",
        server_ports=port,
        settings={
            "client_login_timeout": 1,
            "server_login_retry": 5,
        },
        wait_ready=False,
    ) as pooler:
        with _connect_raw(pooler) as client:
            client.settimeout(3)
            client.sendall(_startup_packet())
            assert _recv_exact(client, 1) == b"E"
            message_length = struct.unpack("!I", _recv_exact(client, 4))[0]
            fields = _error_fields(_recv_exact(client, message_length - 4))
            assert fields["C"] == "08P01"
            assert fields["M"] == "client_login_timeout (server down)"


def test_client_login_timeout_covers_a_paused_first_welcome(transaction_pooler):
    with transaction_pooler(settings={"client_login_timeout": 1}) as pooler:
        with pooler.admin_conn() as admin:
            admin.execute(f"PAUSE {pooler.database}")

        with _connect_raw(pooler) as client:
            client.settimeout(3)
            client.sendall(_startup_packet())
            assert _recv_exact(client, 1) == b"E"
            message_length = struct.unpack("!I", _recv_exact(client, 4))[0]
            fields = _error_fields(_recv_exact(client, message_length - 4))
            assert fields["C"] == "08P01"
            assert fields["M"] == "client_login_timeout (server down)"


def test_kill_cancels_first_welcome_waiter_and_later_login_waits_for_resume(
    transaction_pooler,
):
    backend = socket.socket()
    backend.bind(("127.0.0.1", 0))
    backend.listen()
    backend_port = backend.getsockname()[1]
    try:
        with transaction_pooler(
            server_hosts="127.0.0.1",
            server_ports=backend_port,
            settings={
                "client_login_timeout": 2,
                "server_connect_timeout": 30,
            },
            wait_ready=False,
        ) as pooler:
            with _connect_raw(pooler) as waiter:
                waiter.sendall(_startup_packet())
                _wait_for_client_state(pooler, pooler.database, "waiting")

                with pooler.admin_conn() as admin:
                    admin.execute(f"KILL {pooler.database}")

                readable, _, _ = select.select([waiter], [], [], 3)
                assert readable
                assert waiter.recv(1) == b""

            with _connect_raw(pooler) as future_client:
                future_client.settimeout(4)
                future_client.sendall(_startup_packet())
                _wait_for_client_state(pooler, pooler.database, "waiting")
                assert not select.select([future_client], [], [], 0.1)[0]

                with pooler.admin_conn() as admin:
                    admin.execute(f"RESUME {pooler.database}")

                assert _recv_exact(future_client, 1) == b"E"
                message_length = struct.unpack("!I", _recv_exact(future_client, 4))[0]
                fields = _error_fields(_recv_exact(future_client, message_length - 4))
                assert fields["M"] == "client_login_timeout (server down)"
    finally:
        backend.close()


def test_kill_client_cancels_first_welcome_waiter(transaction_pooler):
    backend = socket.socket()
    backend.bind(("127.0.0.1", 0))
    backend.listen()
    backend_port = backend.getsockname()[1]
    try:
        with transaction_pooler(
            server_hosts="127.0.0.1",
            server_ports=backend_port,
            settings={"client_login_timeout": 5},
            wait_ready=False,
        ) as pooler:
            with _connect_raw(pooler) as waiter:
                waiter.sendall(_startup_packet())
                client = _wait_for_client_state(pooler, pooler.database, "waiting")

                with pooler.admin_conn() as admin:
                    admin.execute(f"KILL_CLIENT {client['id']}")

                readable, _, _ = select.select([waiter], [], [], 3)
                assert readable
                assert waiter.recv(1) == b""
    finally:
        backend.close()


def test_shutdown_wait_for_servers_drops_first_welcome_waiter(transaction_pooler):
    backend = socket.socket()
    backend.bind(("127.0.0.1", 0))
    backend.listen()
    backend_port = backend.getsockname()[1]
    try:
        with transaction_pooler(
            server_hosts="127.0.0.1",
            server_ports=backend_port,
            settings={"client_login_timeout": 5},
            wait_ready=False,
        ) as pooler:
            with _connect_raw(pooler) as waiter:
                waiter.sendall(_startup_packet())
                _wait_for_client_state(pooler, pooler.database, "waiting")

                with pooler.admin_conn() as admin:
                    admin.execute("SHUTDOWN WAIT_FOR_SERVERS")

                waiter.settimeout(3)
                assert _recv_exact(waiter, 1) == b"E"
                message_length = struct.unpack("!I", _recv_exact(waiter, 4))[0]
                fields = _error_fields(_recv_exact(waiter, message_length - 4))
                assert fields["C"] == "57P01"
                assert fields["M"] == "server shutting down"
            assert pooler.process.wait(timeout=5) == 0
    finally:
        backend.close()


def test_max_client_conn_excludes_admin_and_rejects_excess_frontend_sessions(
    transaction_pooler, tmp_path
):
    with transaction_pooler(
        settings={"max_client_conn": 1},
        unix_socket_dir=str(tmp_path),
    ) as pooler:
        with pooler.conn():
            with pooler.admin_conn() as admin:
                assert admin.execute("SHOW VERSION").fetchone()
            with _connect_raw(pooler) as client:
                client.sendall(_startup_packet())
                assert _recv_exact(client, 1) == b"E"
                message_length = struct.unpack("!I", _recv_exact(client, 4))[0]
                fields = _error_fields(_recv_exact(client, message_length - 4))
                assert fields["C"] == "53300"
                assert fields["M"] == "max_client_conn limit reached"


def test_max_client_conn_admits_only_one_simultaneous_frontend(transaction_pooler):
    with transaction_pooler(settings={"max_client_conn": 1}) as pooler:
        start = Barrier(3)
        release = Event()
        outcomes: Queue[bool] = Queue()

        def connect_and_hold() -> None:
            start.wait(timeout=3)
            try:
                with pooler.conn():
                    outcomes.put(True)
                    release.wait(timeout=3)
            except psycopg.Error:
                outcomes.put(False)

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(connect_and_hold)
            second = executor.submit(connect_and_hold)
            start.wait(timeout=3)
            admitted = [outcomes.get(timeout=3), outcomes.get(timeout=3)]
            release.set()
            first.result(timeout=5)
            second.result(timeout=5)

        assert sorted(admitted) == [False, True]
