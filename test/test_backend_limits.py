from __future__ import annotations

import re
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from pathlib import Path

from psycopg import sql
from psycopg.rows import dict_row

APP_DATABASE = "pooler_test"
APP_USER = "pooler_test"
OTHER_USER = "limit_other"


def _backend_count(postgres, database: str, users: list[str]) -> int:
    with postgres.admin() as admin:
        return admin.execute(
            "SELECT count(*) FROM pg_stat_activity "
            "WHERE datname = %s AND usename = ANY(%s)",
            (database, users),
        ).fetchone()[0]


def _wait_for_backend_count(postgres, database: str, users: list[str], count: int):
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        current = _backend_count(postgres, database, users)
        if current == count:
            return
        time.sleep(0.02)
    raise TimeoutError(
        f"expected {count} backend connections for {database}, found {current}"
    )


def _append_database_alias(config: str, alias: str) -> str:
    route = next(
        line for line in config.splitlines() if line.startswith(f"{APP_DATABASE} = ")
    )
    target = route.split("=", 1)[1].strip().replace(f" user={APP_USER}", "", 1)
    return config.replace(route, f"{APP_DATABASE} = {target}\n{alias} = {target}")


def _add_authenticated_user(pooler, user: str) -> None:
    config = pooler.config_path.read_text()
    auth_file = next(
        Path(line.split("=", 1)[1].strip().strip("\"'"))
        for line in config.splitlines()
        if line.startswith("auth_file = ")
    )
    auth_file.write_text(auth_file.read_text() + f'"{user}" ""\n')


@contextmanager
def _allow_test_backend_role(postgres, user: str) -> Iterator[None]:
    hba_path = postgres.data_dir / "pg_hba.conf"
    original_hba = hba_path.read_text()
    rule = f"host {APP_DATABASE} {user} 127.0.0.1/32 trust\n"
    with postgres.admin() as admin:
        admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(user)))
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(user)))
    try:
        hba_path.write_text(original_hba + rule)
        postgres.reload()
        yield
    finally:
        hba_path.write_text(original_hba)
        postgres.reload()
        with postgres.admin() as admin:
            admin.execute(
                sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(user))
            )


def _reload(pooler) -> None:
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


def test_database_and_user_backend_caps_cover_pending_connections(
    postgres, transaction_pooler
):
    cases = [
        ("max_db_connections", APP_DATABASE, OTHER_USER, [APP_USER, OTHER_USER]),
        ("max_user_connections", "reports", APP_USER, [APP_USER]),
    ]
    for cap_name, second_database, second_user, backend_users in cases:
        settings = {
            cap_name: 1,
            "query_wait_timeout": 4,
            "server_idle_timeout": 0.2,
            "server_login_retry": 0.05,
        }
        role_access = (
            _allow_test_backend_role(postgres, OTHER_USER)
            if cap_name == "max_db_connections"
            else nullcontext()
        )
        with role_access:
            with transaction_pooler(
                settings=settings, force_backend_user=False
            ) as pooler:
                config = pooler.config_path.read_text()
                if cap_name == "max_db_connections":
                    _add_authenticated_user(pooler, OTHER_USER)
                else:
                    config = _append_database_alias(config, "reports")
                pooler.config_path.write_text(config)
                _reload(pooler)

                with pooler.conn(user=APP_USER, autocommit=False) as first:
                    first.execute("BEGIN")
                    with ThreadPoolExecutor(max_workers=1) as executor:

                        def query_second_pool():
                            with pooler.conn(
                                dbname=second_database, user=second_user
                            ) as second:
                                return second.execute(
                                    "SELECT pg_backend_pid()"
                                ).fetchone()[0]

                        second = executor.submit(query_second_pool)
                        time.sleep(0.2)
                        assert not second.done()
                        assert (
                            _backend_count(postgres, APP_DATABASE, backend_users) == 1
                        )

                        first.execute("COMMIT")
                        try:
                            second.result(timeout=3)
                        finally:
                            if not second.done():
                                second.cancel()

                        assert (
                            _backend_count(postgres, APP_DATABASE, backend_users) == 1
                        )


def test_reserve_pool_waits_before_opening_extra_backend(postgres, transaction_pooler):
    with transaction_pooler(
        pool_size=1,
        settings={
            "reserve_pool_size": 1,
            "reserve_pool_timeout": 0.4,
            "query_wait_timeout": 4,
        },
    ) as pooler:
        first = pooler.conn(autocommit=False)
        first.execute("BEGIN")
        second_ready = threading.Event()
        release_second = threading.Event()
        reserve_pid: list[int] = []

        def hold_reserve_backend():
            with pooler.conn(autocommit=False) as second:
                second.execute("BEGIN")
                pid = second.execute("SELECT pg_backend_pid()").fetchone()[0]
                reserve_pid.append(pid)
                second_ready.set()
                if not release_second.wait(5):
                    raise TimeoutError("test did not release the reserve backend")
                second.execute("COMMIT")
                return pid

        try:
            with ThreadPoolExecutor(max_workers=2) as executor:
                started = time.monotonic()
                reserve = executor.submit(hold_reserve_backend)
                assert second_ready.wait(3)
                opened_pid = reserve_pid[0]
                waited = time.monotonic() - started
                assert waited >= 0.35
                assert _backend_count(postgres, APP_DATABASE, [APP_USER]) == 2

                def query_third_client():
                    with pooler.conn() as third_client:
                        return third_client.execute(
                            "SELECT pg_backend_pid()"
                        ).fetchone()[0]

                third = executor.submit(query_third_client)
                time.sleep(0.2)
                assert not third.done()
                assert _backend_count(postgres, APP_DATABASE, [APP_USER]) == 2

                first.execute("COMMIT")
                first.close()
                third.result(timeout=3)
                assert _backend_count(postgres, APP_DATABASE, [APP_USER]) == 2
                release_second.set()
                assert reserve.result(timeout=3) == opened_pid
        finally:
            release_second.set()
            first.close()


def test_min_pool_size_preserves_and_replaces_forced_user_backends(
    postgres, transaction_pooler
):
    with transaction_pooler(
        pool_size=2,
        settings={"min_pool_size": 2, "server_idle_timeout": 0.1},
    ):
        _wait_for_backend_count(postgres, APP_DATABASE, [APP_USER], 2)
        time.sleep(0.3)
        assert _backend_count(postgres, APP_DATABASE, [APP_USER]) == 2

        with postgres.admin() as admin:
            pid = admin.execute(
                "SELECT pid FROM pg_stat_activity "
                "WHERE datname = %s AND usename = %s LIMIT 1",
                (APP_DATABASE, APP_USER),
            ).fetchone()[0]
        postgres.terminate_backend(pid)

        _wait_for_backend_count(postgres, APP_DATABASE, [APP_USER], 2)


def test_pool_size_reload_grows_waiters_and_shrinks_idle_backends(
    postgres, transaction_pooler
):
    with transaction_pooler(pool_size=1, settings={"query_wait_timeout": 4}) as pooler:
        first = pooler.conn(autocommit=False)
        first.execute("BEGIN")
        first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        second_ready = threading.Event()
        release_second = threading.Event()
        second_pid_value: list[int] = []

        def hold_grown_backend():
            with pooler.conn(autocommit=False) as second:
                second.execute("BEGIN")
                pid = second.execute("SELECT pg_backend_pid()").fetchone()[0]
                second_pid_value.append(pid)
                second_ready.set()
                if not release_second.wait(5):
                    raise TimeoutError("test did not release the second backend")
                second.execute("COMMIT")
                return pid

        try:
            with ThreadPoolExecutor(max_workers=1) as executor:
                second = executor.submit(hold_grown_backend)
                time.sleep(0.2)
                assert not second.done()

                config = pooler.config_path.read_text()
                config, replaced = re.subn(
                    r"(?m)^default_pool_size = 1$",
                    "default_pool_size = 2",
                    config,
                    count=1,
                )
                assert replaced == 1
                pooler.config_path.write_text(config)
                _reload(pooler)

                assert second_ready.wait(3)
                second_pid = second_pid_value[0]
                assert second_pid != first_pid

                first.execute("COMMIT")
                first.close()
                release_second.set()
                assert second.result(timeout=3) == second_pid
                _wait_for_backend_count(postgres, APP_DATABASE, [APP_USER], 2)

                config = pooler.config_path.read_text()
                config, replaced = re.subn(
                    r"(?m)^default_pool_size = 2$",
                    "default_pool_size = 1",
                    config,
                    count=1,
                )
                assert replaced == 1
                pooler.config_path.write_text(config)
                _reload(pooler)
                _wait_for_backend_count(postgres, APP_DATABASE, [APP_USER], 1)
        finally:
            release_second.set()
            first.close()


def test_cold_start_client_waits_for_bad_host_retry(postgres, transaction_pooler):
    with transaction_pooler(
        pool_size=2,
        settings={
            "load_balance_hosts": "disable",
            "server_login_retry": "2",
            "client_login_timeout": "5",
        },
        server_hosts=f"unresolvable-hostname,{postgres.host}",
        server_ports=postgres.port,
        wait_ready=False,
    ) as pooler:

        def query():
            with pooler.conn() as conn:
                return conn.execute("SELECT pg_sleep(0.1)").fetchone()

        with ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(query)
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if "closing because: server DNS lookup failed" in (
                    pooler.log_path.read_text()
                ):
                    break
                time.sleep(0.01)
            else:
                raise TimeoutError("the first backend DNS attempt did not fail")

            time.sleep(0.1)
            second = executor.submit(query)
            first.result(timeout=5)
            second.result(timeout=5)


def test_reload_charges_active_backends_to_their_authenticated_users(
    postgres, transaction_pooler
):
    with _allow_test_backend_role(postgres, OTHER_USER), transaction_pooler() as pooler:
        with pooler.conn() as original_client:
            original_client.execute("BEGIN")
            assert original_client.execute("SELECT current_user").fetchone() == (
                APP_USER,
            )
            _add_authenticated_user(pooler, OTHER_USER)
            config = pooler.config_path.read_text()
            route = next(
                line
                for line in config.splitlines()
                if line.startswith(f"{APP_DATABASE} = ")
            )
            reports_route = route.replace(f"{APP_DATABASE} =", "reports =", 1).replace(
                f" user={APP_USER}", f" user={OTHER_USER}", 1
            )
            pooler.config_path.write_text(
                config.replace(route, f"{route}\n{reports_route}")
            )
            _reload(pooler)

            with (
                pooler.conn(dbname="reports") as new_client,
                pooler.admin_conn(row_factory=dict_row) as admin,
            ):
                new_client.execute("BEGIN")
                assert new_client.execute("SELECT current_user").fetchone() == (
                    OTHER_USER,
                )
                users = {row["name"]: row for row in admin.execute("SHOW USERS")}
                for user in (APP_USER, OTHER_USER):
                    assert users[user]["current_connections"] == 1
                assert users[APP_USER]["current_client_connections"] >= 2
                assert users[OTHER_USER]["current_client_connections"] == 0
                admin.execute(f"RECONNECT {APP_DATABASE}")
                original_client.execute("COMMIT")
                _wait_for_backend_count(postgres, APP_DATABASE, [APP_USER], 0)
                assert new_client.execute("SELECT current_user").fetchone() == (
                    OTHER_USER,
                )
