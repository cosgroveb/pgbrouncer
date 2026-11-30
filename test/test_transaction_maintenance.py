import time
from concurrent.futures import ThreadPoolExecutor
import socket
import struct
from threading import Event

import psycopg
import pytest
from psycopg.rows import dict_row


@pytest.mark.parametrize("always", [False, True])
def test_configured_reset_runs_only_when_enabled(transaction_pooler, always):
    settings = {
        "server_reset_query": "DISCARD TEMP",
        "server_reset_query_always": int(always),
    }
    with transaction_pooler(pool_size=1, settings=settings) as pooler:
        with pooler.conn() as first:
            (pid,) = first.execute("SELECT pg_backend_pid()").fetchone()
            first.execute("CREATE TEMP TABLE reset_probe (id int)")
        with pooler.conn() as second:
            next_pid, exists = second.execute(
                "SELECT pg_backend_pid(), to_regclass('pg_temp.reset_probe') IS NOT NULL"
            ).fetchone()
            assert next_pid == pid
            assert exists == (not always)


def test_failed_reset_discards_backend(transaction_pooler):
    settings = {"server_reset_query": "SELECT 1/0", "server_reset_query_always": 1}
    with transaction_pooler(pool_size=1, settings=settings) as pooler:
        with pooler.conn() as client:
            (first,) = client.execute("SELECT pg_backend_pid()").fetchone()
            (second,) = client.execute("SELECT pg_backend_pid()").fetchone()
            assert first != second


def test_slow_reset_does_not_block_client_or_kill_client(transaction_pooler, postgres):
    settings = {
        "server_reset_query": "SELECT pg_sleep(3)",
        "server_reset_query_always": 1,
    }
    with transaction_pooler(settings=settings, wait_ready=False) as pooler:
        with (
            pooler.conn() as client,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            started = time.monotonic()
            backend_pid = client.execute("SELECT pg_backend_pid()").fetchone()[0]
            assert time.monotonic() - started < 1

            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                with postgres.admin() as admin:
                    activity = admin.execute(
                        "SELECT state, query FROM pg_stat_activity WHERE pid = %s",
                        (backend_pid,),
                    ).fetchone()
                if (
                    activity is not None
                    and activity[0] == "active"
                    and "pg_sleep" in activity[1].lower()
                ):
                    break
                time.sleep(0.01)
            else:
                raise TimeoutError("the backend reset query did not start")

            with pooler.admin_conn(row_factory=dict_row) as admin:
                server = next(
                    row
                    for row in admin.execute("SHOW SERVERS")
                    if row["remote_pid"] == backend_pid
                )
                assert server["state"] == "active"

                def query_waiting_for_reset():
                    with pooler.conn() as waiting_client:
                        return waiting_client.execute(
                            "SELECT pg_backend_pid()"
                        ).fetchone()

                waiting = executor.submit(query_waiting_for_reset)
                deadline = time.monotonic() + 2
                client_id = None
                while time.monotonic() < deadline:
                    clients = admin.execute("SHOW CLIENTS").fetchall()
                    waiting_client = next(
                        (
                            row
                            for row in clients
                            if row["database"] == pooler.database
                            and row["state"] == "waiting"
                        ),
                        None,
                    )
                    if waiting_client is not None:
                        client_id = waiting_client["id"]
                        break
                    time.sleep(0.01)
                assert client_id is not None

                started = time.monotonic()
                admin.execute(f"KILL_CLIENT {client_id}")
                assert time.monotonic() - started < 1

            with pytest.raises(psycopg.Error):
                waiting.result(timeout=2)

            assert client.execute("SELECT pg_backend_pid()").fetchone() == (
                backend_pid,
            )


def test_idle_backend_expires_without_a_checkout(transaction_pooler, postgres):
    with transaction_pooler(settings={"server_idle_timeout": 1}) as pooler:
        with pooler.conn() as client:
            (first,) = client.execute("SELECT pg_backend_pid()").fetchone()
            postgres.wait_backend_exit(first)
            (second,) = client.execute("SELECT pg_backend_pid()").fetchone()
            assert first != second


def _change_timer(pooler, operation, setting, initial, changed):
    if operation == "SET":
        with pooler.admin_conn() as admin:
            admin.execute(f"SET {setting} = {changed}")
        return

    config = pooler.config_path.read_text()
    old = f"{setting} = {initial}\n"
    assert old in config
    pooler.config_path.write_text(config.replace(old, f"{setting} = {changed}\n", 1))
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


@pytest.mark.parametrize("operation", ["SET", "RELOAD"])
@pytest.mark.parametrize(
    ("setting", "initial", "changed"),
    [
        ("server_lifetime", 60, 61),
        ("server_idle_timeout", 60, 61),
        ("server_check_delay", 30, 31),
        ("server_connect_timeout", 15, 16),
        ("query_wait_timeout", 30, 31),
    ],
)
def test_live_timer_change_keeps_healthy_backend_pid(
    transaction_pooler, operation, setting, initial, changed
):
    with transaction_pooler(settings={setting: initial}) as pooler:
        with pooler.conn() as client:
            (pid,) = client.execute("SELECT pg_backend_pid()").fetchone()

        _change_timer(pooler, operation, setting, initial, changed)

        with pooler.conn() as client:
            assert client.execute("SELECT pg_backend_pid()").fetchone() == (pid,)


@pytest.mark.parametrize("operation", ["SET", "RELOAD"])
@pytest.mark.parametrize("setting", ["server_idle_timeout", "server_lifetime"])
def test_shorter_server_timer_reaps_existing_backend(
    transaction_pooler, postgres, operation, setting
):
    with transaction_pooler(
        settings={"server_idle_timeout": 60, "server_lifetime": 60}
    ) as pooler:
        with pooler.conn() as client:
            (pid,) = client.execute("SELECT pg_backend_pid()").fetchone()
        time.sleep(1.2)

        _change_timer(pooler, operation, setting, 60, 1)

        postgres.wait_backend_exit(pid)


@pytest.mark.parametrize("operation", ["SET", "RELOAD"])
def test_query_wait_timeout_preserves_waiting_request_deadline(
    transaction_pooler, operation
):
    with transaction_pooler(pool_size=1, settings={"query_wait_timeout": 10}) as pooler:
        with (
            pooler.conn() as holder,
            pooler.conn() as waiter,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            holder.execute("BEGIN")
            started = Event()

            def run_query():
                started.set()
                try:
                    waiter.execute("SELECT 1")
                except psycopg.Error as error:
                    return error.sqlstate, error.diag.message_primary
                return None

            query = executor.submit(run_query)
            assert started.wait(timeout=1)

            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                with pooler.admin_conn(row_factory=dict_row) as admin:
                    pools = admin.execute("SHOW POOLS").fetchall()
                if any(
                    row["database"] == pooler.database and row["cl_waiting"] == 1
                    for row in pools
                ):
                    break
                time.sleep(0.02)
            else:
                raise TimeoutError("query did not wait for the held backend")

            time.sleep(0.65)
            _change_timer(pooler, operation, "query_wait_timeout", 10, 1)
            try:
                outcome = query.result(timeout=0.7)
            finally:
                if not query.done():
                    waiter.cancel()
                holder.execute("COMMIT")

            assert outcome == ("08P01", "query_wait_timeout")


def test_server_connect_timeout_change_applies_to_inflight_login(transaction_pooler):
    with socket.create_server(("127.0.0.1", 0)) as backend:
        backend.settimeout(4)
        with transaction_pooler(
            server_ports=backend.getsockname()[1],
            settings={
                "client_login_timeout": 10,
                "server_connect_timeout": 10,
            },
            wait_ready=False,
        ) as pooler:
            with socket.create_connection(
                (pooler.host, pooler.port), timeout=3
            ) as client:
                parameters = (
                    f"user\0{pooler.user}\0database\0{pooler.database}\0\0"
                ).encode()
                startup_body = struct.pack("!I", 196608) + parameters
                client.sendall(struct.pack("!I", len(startup_body) + 4) + startup_body)
                server, _ = backend.accept()
                with server, pooler.admin_conn() as admin:
                    server.settimeout(3)
                    admin.execute("SET server_connect_timeout=1")
                    while server.recv(4096):
                        pass


@pytest.mark.parametrize("pool_size", [0, 1])
def test_min_pool_reuses_healthy_backend_past_idle_timeout(
    transaction_pooler, pool_size
):
    with transaction_pooler(
        pool_size=pool_size,
        settings={"min_pool_size": 1, "server_idle_timeout": 0.1},
    ) as pooler:
        with pooler.conn() as client:
            (pid,) = client.execute("SELECT pg_backend_pid()").fetchone()
        time.sleep(0.3)

        with pooler.conn() as client:
            assert client.execute("SELECT pg_backend_pid()").fetchone() == (pid,)


def test_lifetime_allows_active_transaction_to_finish(transaction_pooler, postgres):
    with transaction_pooler(settings={"server_lifetime": 1}) as pooler:
        with pooler.conn() as client:
            client.execute("BEGIN")
            (first,) = client.execute("SELECT pg_backend_pid()").fetchone()
            time.sleep(1.2)
            assert client.execute("SELECT pg_backend_pid()").fetchone() == (first,)
            client.execute("COMMIT")
            postgres.wait_backend_exit(first)
            (second,) = client.execute("SELECT pg_backend_pid()").fetchone()
            assert first != second


def test_admin_set_updates_max_client_conn(transaction_pooler):
    with transaction_pooler(settings={"max_client_conn": 1}) as pooler:
        with pooler.conn() as first:
            with pooler.admin_conn() as admin:
                admin.execute("SET max_client_conn = 2")

            with pooler.conn() as second:
                assert second.execute("SELECT 1").fetchone() == (1,)

            with pooler.admin_conn() as admin:
                admin.execute("SET max_client_conn = 1")

            with pytest.raises(
                psycopg.OperationalError, match="max_client_conn limit reached"
            ):
                pooler.conn()
            assert first.execute("SELECT 1").fetchone() == (1,)


def test_admin_set_updates_server_reset_query(transaction_pooler):
    with transaction_pooler(pool_size=1) as pooler:
        with pooler.admin_conn() as admin:
            admin.execute("SET server_reset_query = 'DISCARD TEMP'")

        with pooler.conn() as first:
            backend_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
            first.execute("CREATE TEMP TABLE runtime_reset_probe (id int)")

        with pooler.conn() as second:
            pid, exists = second.execute(
                "SELECT pg_backend_pid(), "
                "to_regclass('pg_temp.runtime_reset_probe') IS NOT NULL"
            ).fetchone()
            assert pid == backend_pid
            assert exists

        with pooler.admin_conn() as admin:
            admin.execute("SET server_reset_query_always = 1")

        with pooler.conn() as third:
            reset_backend_pid = third.execute("SELECT pg_backend_pid()").fetchone()[0]
            third.execute("CREATE TEMP TABLE runtime_reset_probe (id int)")

        with pooler.conn() as fourth:
            pid, exists = fourth.execute(
                "SELECT pg_backend_pid(), "
                "to_regclass('pg_temp.runtime_reset_probe') IS NOT NULL"
            ).fetchone()
            assert pid == reset_backend_pid
            assert not exists
