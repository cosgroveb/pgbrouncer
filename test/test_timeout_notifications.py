import re
import select
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import psycopg
import pytest
from psycopg.rows import dict_row


_WAIT_NOTICE = "No server connection available in postgres backend, client being queued"


def _wait_for_waiting(pooler, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with pooler.admin_conn(row_factory=dict_row) as admin:
            pools = admin.execute("SHOW POOLS").fetchall()
        if any(
            row["database"] == pooler.database and row["cl_waiting"] == 1
            for row in pools
        ):
            return
        time.sleep(0.02)
    raise TimeoutError("client did not wait for the held backend")


def _wait_for_active(pooler, expected: int, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with pooler.admin_conn(row_factory=dict_row) as admin:
            pools = admin.execute("SHOW POOLS").fetchall()
        if (
            sum(row["sv_active"] for row in pools if row["database"] == pooler.database)
            >= expected
        ):
            return
        time.sleep(0.02)
    raise TimeoutError(f"fewer than {expected} backends are active")


def _shrink_default_pool_size(pooler, previous_size: int, new_size: int) -> None:
    config = pooler.config_path.read_text()
    config, count = re.subn(
        rf"(?m)^(default_pool_size\s*=\s*){previous_size}(\s*)$",
        rf"\g<1>{new_size}\g<2>",
        config,
        count=1,
    )
    assert count == 1
    pooler.config_path.write_text(config)
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


def _recv_exact(client: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = client.recv(size - len(data))
        if not chunk:
            raise EOFError("pooler closed the connection before the frame completed")
        data.extend(chunk)
    return bytes(data)


def _read_frame(client: socket.socket) -> tuple[bytes, bytes]:
    kind = _recv_exact(client, 1)
    length = struct.unpack("!I", _recv_exact(client, 4))[0]
    return kind, _recv_exact(client, length - 4)


def _startup_packet() -> bytes:
    params = b"user\0pooler_test\0database\0pooler_test\0\0"
    body = struct.pack("!I", 196608) + params
    return struct.pack("!I", len(body) + 4) + body


def _raw_client(pooler) -> tuple[socket.socket, tuple[int, int]]:
    client = socket.create_connection((pooler.host, pooler.port), timeout=3)
    client.sendall(_startup_packet())
    cancel_key = None
    while True:
        kind, frame_body = _read_frame(client)
        if kind == b"K":
            cancel_key = struct.unpack("!II", frame_body)
        if kind == b"Z":
            break
    if cancel_key is None:
        client.close()
        raise AssertionError("pooler did not send BackendKeyData")
    client.settimeout(None)
    return client, cancel_key


def _query_packet(query: str) -> bytes:
    body = query.encode() + b"\0"
    return b"Q" + struct.pack("!I", len(body) + 4) + body


def _cancel_packet(key: tuple[int, int]) -> bytes:
    return struct.pack("!IIII", 16, 80_877_102, *key)


def _set_user_timeouts(pooler, user: str, settings: str) -> None:
    config = pooler.config_path.read_text().rstrip()
    if "[users]" in config:
        config = config[: config.index("[users]")].rstrip()
    pooler.config_path.write_text(f"{config}\n\n[users]\n{user} = {settings}\n")
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


def test_query_wait_notify_repeats_for_each_backend_wait(transaction_pooler):
    with transaction_pooler(
        pool_size=1,
        settings={"query_wait_notify": 1},
    ) as pooler:
        with (
            pooler.conn() as holder,
            pooler.conn() as waiter,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            notices: list[str] = []
            notified = Event()

            def collect_notice(diag) -> None:
                notices.append(diag.message_primary)
                notified.set()

            waiter.add_notice_handler(collect_notice)
            for count in (1, 2):
                holder.execute("BEGIN")
                query = executor.submit(lambda: waiter.execute("SELECT 1").fetchone())
                try:
                    _wait_for_waiting(pooler)
                    assert not notified.wait(timeout=1.1)
                    assert notified.wait(timeout=2)
                    assert notices == [_WAIT_NOTICE] * count
                    time.sleep(0.1)
                    assert notices == [_WAIT_NOTICE] * count
                finally:
                    notified.clear()
                    holder.execute("COMMIT")
                assert query.result(timeout=3) == (1,)


def test_query_wait_notify_zero_disables_notices(transaction_pooler):
    with transaction_pooler(
        pool_size=1,
        settings={"query_wait_notify": 0},
    ) as pooler:
        with (
            pooler.conn() as holder,
            pooler.conn() as waiter,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            notices: list[str] = []
            waiter.add_notice_handler(lambda diag: notices.append(diag.message_primary))
            holder.execute("BEGIN")
            query = executor.submit(lambda: waiter.execute("SELECT 1").fetchone())
            try:
                _wait_for_waiting(pooler)
                time.sleep(1.2)
                assert notices == []
            finally:
                holder.execute("COMMIT")
            assert query.result(timeout=3) == (1,)


def test_transaction_timeout_interrupts_query_inside_transaction(
    transaction_pooler,
):
    with transaction_pooler(
        settings={"query_timeout": 0, "transaction_timeout": 1},
    ) as pooler:
        with pooler.conn() as conn:
            conn.execute("BEGIN")
            started = Event()

            def run_query() -> tuple[str | None, str | None] | None:
                started.set()
                try:
                    conn.execute("SELECT pg_sleep(5)")
                except Exception as error:
                    return error.sqlstate, error.diag.message_primary
                return None

            with ThreadPoolExecutor(max_workers=1) as executor:
                query = executor.submit(run_query)
                assert started.wait(timeout=1)
                assert query.result(timeout=3) == ("08P01", "transaction timeout")


def test_login_user_timeout_overrides_apply_to_forced_user_route(
    transaction_pooler, tmp_path
):
    auth_file = tmp_path / "users.txt"
    auth_file.write_text('"pooler_test" ""\n"alice" ""\n')
    with transaction_pooler(
        settings={
            "auth_file": auth_file,
            "client_idle_timeout": 1,
            "query_wait_timeout": 1,
        },
        backend_user="pooler_test",
    ) as pooler:
        _set_user_timeouts(
            pooler,
            "alice",
            "client_idle_timeout=5 query_wait_timeout=5",
        )
        with (
            pooler.conn() as holder,
            pooler.conn(user="alice") as waiter,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            holder.execute("BEGIN")
            query = executor.submit(lambda: waiter.execute("SELECT 1").fetchone())
            try:
                _wait_for_waiting(pooler)
                time.sleep(1.2)
                assert not query.done()
            finally:
                holder.execute("COMMIT")
            assert query.result(timeout=3) == (1,)

            time.sleep(1.2)
            assert waiter.execute("SELECT 1").fetchone() == (1,)


def test_set_client_idle_timeout_applies_to_existing_session(transaction_pooler):
    with transaction_pooler(settings={"client_idle_timeout": 0}) as pooler:
        client = pooler.conn()
        try:
            assert client.execute("SELECT 1").fetchone() == (1,)
            with pooler.admin_conn() as admin:
                admin.execute("SET client_idle_timeout=1")
            time.sleep(2.2)
            with pytest.raises(psycopg.OperationalError):
                client.execute("SELECT 1")
        finally:
            client.close()


def test_client_login_timeout_zero_disables_startup_expiry(transaction_pooler):
    with transaction_pooler(settings={"client_login_timeout": 0}) as pooler:
        client = socket.create_connection((pooler.host, pooler.port), timeout=3)
        try:
            time.sleep(1.2)
            readable, _, _ = select.select([client], [], [], 0)
            assert not readable

            client.sendall(_startup_packet())
            kinds = []
            while True:
                kind, _ = _read_frame(client)
                kinds.append(kind)
                if kind == b"Z":
                    break
            assert b"E" not in kinds
        finally:
            client.close()


def test_cancel_while_waiting_for_backend_acks_socket_and_cancels_after_checkout(
    transaction_pooler,
):
    with transaction_pooler(
        pool_size=1,
        settings={"cancel_wait_timeout": 0},
    ) as pooler:
        client, cancel_key = _raw_client(pooler)
        cancel = socket.create_connection((pooler.host, pooler.port), timeout=3)
        try:
            with pooler.conn() as holder:
                holder.execute("BEGIN")
                client.sendall(_query_packet("SELECT pg_sleep(5)"))
                _wait_for_waiting(pooler)
                cancel.sendall(_cancel_packet(cancel_key))
                readable, _, _ = select.select([cancel], [], [], 1)
                assert readable
                assert cancel.recv(1) == b""

                holder.execute("COMMIT")
                kinds = []
                sqlstates = []
                error_bodies = []
                while True:
                    kind, body = _read_frame(client)
                    kinds.append(kind)
                    if kind == b"E":
                        error_bodies.append(body)
                        for field in body.split(b"\0")[:-1]:
                            if field.startswith(b"C"):
                                sqlstates.append(field[1:].decode())
                    if kind == b"Z":
                        break
                assert b"E" in kinds
                assert "57014" in sqlstates, error_bodies
        finally:
            client.close()
            cancel.close()


def test_cancel_wait_timeout_positive_bounds_socket_while_capacity_is_full(
    transaction_pooler,
):
    with transaction_pooler(
        pool_size=3,
        settings={"cancel_wait_timeout": 1},
    ) as pooler:
        clients = [pooler.conn(), pooler.conn()]
        raw, cancel_key = _raw_client(pooler)
        cancel = socket.create_connection((pooler.host, pooler.port), timeout=3)
        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                queries = [
                    executor.submit(
                        lambda client=client: client.execute(
                            "SELECT pg_sleep(8)"
                        ).fetchone()
                    )
                    for client in clients
                ]
                raw.sendall(_query_packet("SELECT pg_sleep(5)"))
                _wait_for_active(pooler, 3)
                _shrink_default_pool_size(pooler, 3, 1)

                cancel.sendall(_cancel_packet(cancel_key))
                readable, _, _ = select.select([cancel], [], [], 0.2)
                assert not readable
                readable, _, _ = select.select([cancel], [], [], 2)
                assert readable
                assert cancel.recv(1) == b""

                retry = socket.create_connection((pooler.host, pooler.port), timeout=3)
                try:
                    retry.sendall(_cancel_packet(cancel_key))
                    readable, _, _ = select.select([retry], [], [], 0.2)
                    assert not readable
                    readable, _, _ = select.select([retry], [], [], 2)
                    assert readable
                    assert retry.recv(1) == b""
                finally:
                    retry.close()

                kinds = []
                while True:
                    kind, _ = _read_frame(raw)
                    kinds.append(kind)
                    if kind == b"Z":
                        break
                assert b"D" in kinds
                assert b"E" not in kinds
                assert [query.result(timeout=10) for query in queries] == [("",), ("",)]
        finally:
            cancel.close()
            raw.close()
            for client in clients:
                client.close()


def test_cancel_wait_timeout_zero_waits_for_request_completion_when_capacity_is_full(
    transaction_pooler,
):
    with transaction_pooler(
        pool_size=3,
        settings={"cancel_wait_timeout": 0},
    ) as pooler:
        clients = [pooler.conn(), pooler.conn()]
        raw, cancel_key = _raw_client(pooler)
        cancel = socket.create_connection((pooler.host, pooler.port), timeout=3)
        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                queries = [
                    executor.submit(
                        lambda client=client: client.execute(
                            "SELECT pg_sleep(8)"
                        ).fetchone()
                    )
                    for client in clients
                ]
                raw.sendall(_query_packet("SELECT pg_sleep(5)"))
                _wait_for_active(pooler, 3)
                _shrink_default_pool_size(pooler, 3, 1)

                cancel.sendall(_cancel_packet(cancel_key))
                time.sleep(1.2)
                readable, _, _ = select.select([cancel], [], [], 0)
                assert not readable

                kinds = []
                while True:
                    kind, _ = _read_frame(raw)
                    kinds.append(kind)
                    if kind == b"Z":
                        break
                assert b"D" in kinds
                assert b"E" not in kinds
                # The reference pooler can acknowledge a stale cancel once a
                # cancel connection becomes available. Every query must finish.
                assert [query.result(timeout=10) for query in queries] == [("",), ("",)]
                readable, _, _ = select.select([cancel], [], [], 3)
                assert readable
                assert cancel.recv(1) == b""
        finally:
            cancel.close()
            raw.close()
            for client in clients:
                client.close()


def test_login_timeout_change_applies_after_socket_accept(transaction_pooler):
    with transaction_pooler(settings={"client_login_timeout": 0}) as pooler:
        with socket.create_connection((pooler.host, pooler.port), timeout=3) as client:
            client.sendall(struct.pack("!II", 8, 80877103))
            assert client.recv(1) == b"N"
            with pooler.admin_conn() as admin:
                admin.execute("SET client_login_timeout=1")
            kind, body = _read_frame(client)
            assert kind == b"E"
            assert b"Mclient_login_timeout\x00" in body
            assert client.recv(1) == b""


@pytest.mark.parametrize("setting", ["query_wait_timeout", "query_timeout"])
def test_timeout_change_applies_during_first_backend_login(transaction_pooler, setting):
    with socket.create_server(("127.0.0.1", 0)) as backend:
        backend.settimeout(4)
        with transaction_pooler(
            server_ports=backend.getsockname()[1],
            settings={
                "client_login_timeout": 10,
                "server_connect_timeout": 10,
                "query_wait_timeout": 0,
                "query_timeout": 0,
            },
            wait_ready=False,
        ) as pooler:
            with socket.create_connection(
                (pooler.host, pooler.port), timeout=4
            ) as client:
                client.sendall(_startup_packet())
                server, _ = backend.accept()
                with server, pooler.admin_conn() as admin:
                    admin.execute(f"SET {setting}=1")
                    kind, body = _read_frame(client)
                    assert kind == b"E"
                    assert setting.encode() in body
