import time

import psycopg
import pytest
from psycopg.rows import dict_row


def _rows(pooler, command):
    with pooler.admin_conn(row_factory=dict_row) as admin:
        return admin.execute(command).fetchall()


def _wait_until(predicate, timeout=6):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise TimeoutError("pool lifecycle state did not change before the deadline")


def _has_pool(pooler, database, user="pooler_test"):
    return any(
        row["database"] == database and row["user"] == user
        for row in _rows(pooler, "SHOW POOLS")
    )


def _stats_for(pooler, database):
    return next(
        (
            row
            for row in _rows(pooler, "SHOW STATS_TOTALS")
            if row["database"] == database
        ),
        None,
    )


def test_wildcard_auto_database_expires_and_forgets_statistics(transaction_pooler):
    with transaction_pooler(
        database="*",
        backend_database="pooler_test",
        settings={"autodb_idle_timeout": 1, "server_idle_timeout": 1},
        wait_ready=False,
    ) as pooler:
        database = "auto_route"
        with pooler.conn(dbname=database) as client:
            assert client.execute("SELECT current_database()").fetchone() == (
                "pooler_test",
            )

        _wait_until(
            lambda: any(
                row["name"] == database for row in _rows(pooler, "SHOW DATABASES")
            )
        )
        assert any(row["database"] == database for row in _rows(pooler, "SHOW STATS"))

        _wait_until(
            lambda: all(
                row["name"] != database for row in _rows(pooler, "SHOW DATABASES")
            )
        )
        _wait_until(
            lambda: all(
                row["database"] != database for row in _rows(pooler, "SHOW STATS")
            )
        )


def test_pool_idle_timeout_removes_empty_named_pool_and_forgets_statistics(
    transaction_pooler,
):
    with transaction_pooler(
        settings={"pool_idle_timeout": 1, "server_idle_timeout": 1}
    ) as pooler:
        pooler.sql("SELECT 1")
        assert _has_pool(pooler, "pooler_test")

        _wait_until(lambda: not _has_pool(pooler, "pooler_test"))

        assert any(
            row["name"] == "pooler_test" for row in _rows(pooler, "SHOW DATABASES")
        )
        stats = _stats_for(pooler, "pooler_test")
        assert stats is None


def test_pool_idle_timeout_keeps_client_without_a_backend(transaction_pooler):
    with transaction_pooler(
        settings={"pool_idle_timeout": 1, "server_idle_timeout": 1}
    ) as pooler:
        idle_client = pooler.conn()
        try:
            _wait_until(
                lambda: (
                    not any(
                        row["database"] == "pooler_test"
                        for row in _rows(pooler, "SHOW SERVERS")
                    )
                )
            )
            time.sleep(1.5)
            assert _has_pool(pooler, "pooler_test")
            assert any(
                row["database"] == "pooler_test"
                for row in _rows(pooler, "SHOW CLIENTS")
            )
        finally:
            idle_client.close()

        _wait_until(lambda: not _has_pool(pooler, "pooler_test"))


def test_pool_idle_timeout_keeps_idle_backend(transaction_pooler):
    with transaction_pooler(settings={"pool_idle_timeout": 1}) as pooler:
        pooler.sql("SELECT 1")
        time.sleep(1.5)

        assert _has_pool(pooler, "pooler_test")
        assert any(
            row["database"] == "pooler_test" and row["state"] == "idle"
            for row in _rows(pooler, "SHOW SERVERS")
        )


def test_pool_idle_timeout_keeps_forced_min_pool_when_backend_is_absent(
    transaction_pooler,
):
    with transaction_pooler(
        settings={"min_pool_size": 1, "pool_idle_timeout": 1},
        server_hosts="127.0.0.1",
        server_ports=1,
        wait_ready=False,
    ) as pooler:
        _wait_until(
            lambda: all(
                row["database"] != "pooler_test"
                for row in _rows(pooler, "SHOW SERVERS")
            )
        )
        time.sleep(1.5)

        assert _has_pool(pooler, "pooler_test")
        assert all(
            row["database"] != "pooler_test" for row in _rows(pooler, "SHOW SERVERS")
        )


def test_pool_idle_timeout_zero_keeps_pool_statistics(transaction_pooler):
    with transaction_pooler(
        settings={"pool_idle_timeout": 0, "server_idle_timeout": 1}
    ) as pooler:
        pooler.sql("SELECT 1")
        time.sleep(2)

        assert _has_pool(pooler, "pooler_test")
        stats = _stats_for(pooler, "pooler_test")
        assert stats is not None
        assert int(stats["client_login_count"]) > 0


def test_autodb_idle_timeout_zero_keeps_realized_route(transaction_pooler):
    with transaction_pooler(
        database="*",
        backend_database="pooler_test",
        settings={"autodb_idle_timeout": 0},
        wait_ready=False,
    ) as pooler:
        database = "persistent_auto_route"
        with pooler.conn(dbname=database) as client:
            assert client.execute("SELECT 1").fetchone() == (1,)
        time.sleep(2)

        assert any(row["name"] == database for row in _rows(pooler, "SHOW DATABASES"))


def test_autodb_idle_timeout_keeps_active_client_without_a_backend(transaction_pooler):
    with transaction_pooler(
        database="*",
        backend_database="pooler_test",
        settings={"autodb_idle_timeout": 1, "server_idle_timeout": 1},
        wait_ready=False,
    ) as pooler:
        database = "active_auto_route"
        idle_client = pooler.conn(dbname=database)
        try:
            _wait_until(
                lambda: (
                    not any(
                        row["database"] == database
                        for row in _rows(pooler, "SHOW SERVERS")
                    )
                )
            )
            time.sleep(1.5)
            assert any(
                row["name"] == database for row in _rows(pooler, "SHOW DATABASES")
            )
            assert any(
                row["database"] == database for row in _rows(pooler, "SHOW CLIENTS")
            )
        finally:
            idle_client.close()

        _wait_until(
            lambda: all(
                row["name"] != database for row in _rows(pooler, "SHOW DATABASES")
            )
        )


def test_admin_controls_realized_auto_database(transaction_pooler):
    with transaction_pooler(
        database="*",
        backend_database="pooler_test",
        settings={"autodb_idle_timeout": 60},
        wait_ready=False,
    ) as pooler:
        database = "controlled_auto_route"
        with pooler.conn(dbname=database) as client:
            assert client.execute("SELECT 1").fetchone() == (1,)

        with pooler.admin_conn(row_factory=dict_row) as admin:
            admin.execute(f'PAUSE "{database}"')
            assert (
                next(
                    row
                    for row in admin.execute("SHOW DATABASES")
                    if row["name"] == database
                )["paused"]
                == 1
            )
            admin.execute(f'RESUME "{database}"')
            admin.execute(f'DISABLE "{database}"')
            assert (
                next(
                    row
                    for row in admin.execute("SHOW DATABASES")
                    if row["name"] == database
                )["disabled"]
                == 1
            )

        with pytest.raises(psycopg.OperationalError, match="database.*disabled"):
            pooler.conn(dbname=database)

        with pooler.admin_conn(row_factory=dict_row) as admin:
            admin.execute(f'ENABLE "{database}"')

        with pooler.conn(dbname=database) as client:
            assert client.execute("SELECT 1").fetchone() == (1,)


def test_autodb_idle_timeout_keeps_idle_backend(transaction_pooler):
    with transaction_pooler(
        database="*",
        backend_database="pooler_test",
        settings={"autodb_idle_timeout": 1},
        wait_ready=False,
    ) as pooler:
        database = "auto_route_with_idle_backend"
        with pooler.conn(dbname=database) as client:
            assert client.execute("SELECT 1").fetchone() == (1,)
        time.sleep(1.5)

        assert any(row["name"] == database for row in _rows(pooler, "SHOW DATABASES"))
        assert any(
            row["database"] == database and row["state"] == "idle"
            for row in _rows(pooler, "SHOW SERVERS")
        )


def test_autodb_idle_timeout_keeps_paused_database_resumable_after_expiry(
    transaction_pooler,
):
    with transaction_pooler(
        database="*",
        backend_database="pooler_test",
        settings={"autodb_idle_timeout": 1, "server_idle_timeout": 1},
        wait_ready=False,
    ) as pooler:
        database = "paused_auto_route"
        with pooler.conn(dbname=database) as client:
            assert client.execute("SELECT 1").fetchone() == (1,)
        _wait_until(
            lambda: all(
                row["database"] != database for row in _rows(pooler, "SHOW SERVERS")
            )
        )

        with pooler.admin_conn() as admin:
            admin.execute(f'PAUSE "{database}"')
        time.sleep(1.5)

        with pooler.admin_conn() as admin:
            admin.execute(f'RESUME "{database}"')
        _wait_until(
            lambda: all(
                row["name"] != database for row in _rows(pooler, "SHOW DATABASES")
            )
        )


def test_forced_min_pool_warms_before_any_client_login(transaction_pooler, postgres):
    # The fixture only probes the TCP listener when wait_ready is false.
    with transaction_pooler(
        settings={
            "min_pool_size": 1,
            "pool_idle_timeout": 0,
            "autodb_idle_timeout": 0,
        },
        wait_ready=False,
    ):
        _wait_until(lambda: postgres.backend_count() == 1)
        time.sleep(1.5)
        assert postgres.backend_count() == 1


def test_set_min_pool_size_warms_forced_pool_without_app_login(
    transaction_pooler, postgres
):
    with transaction_pooler(
        settings={
            "min_pool_size": 0,
            "pool_idle_timeout": 0,
            "autodb_idle_timeout": 0,
        },
        wait_ready=False,
    ) as pooler:
        assert postgres.backend_count() == 0
        with pooler.admin_conn() as admin:
            admin.execute("SET min_pool_size=1")

        _wait_until(lambda: postgres.backend_count() == 1)


def test_reload_min_pool_size_warms_forced_pool_without_app_login(
    transaction_pooler, postgres
):
    with transaction_pooler(
        settings={
            "min_pool_size": 0,
            "pool_idle_timeout": 0,
            "autodb_idle_timeout": 0,
        },
        wait_ready=False,
    ) as pooler:
        assert postgres.backend_count() == 0
        config = pooler.config_path.read_text()
        assert "min_pool_size = 0\n" in config
        pooler.config_path.write_text(
            config.replace("min_pool_size = 0\n", "min_pool_size = 1\n")
        )
        with pooler.admin_conn() as admin:
            admin.execute("RELOAD")

        _wait_until(lambda: postgres.backend_count() == 1)
