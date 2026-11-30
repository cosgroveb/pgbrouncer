import psycopg
import pytest


def require_postgresql_14(postgres) -> None:
    with postgres.admin() as connection:
        version = connection.info.server_version
    if version < 140000:
        pytest.skip("target_session_attrs needs PostgreSQL 14 status parameters")


def test_target_session_attrs_retries_after_first_host_failure(
    transaction_pooler, postgres
):
    with transaction_pooler(
        server_hosts="127.0.0.2,127.0.0.1",
        settings={
            "load_balance_hosts": "disable",
            "server_login_retry": "0.01",
            "target_session_attrs": "any",
        },
        wait_ready=False,
    ) as pooler:
        with pooler.conn(connect_timeout=5) as connection:
            assert connection.execute("SELECT pg_is_in_recovery()").fetchone() == (
                False,
            )


def test_target_session_attrs_read_only_accepts_read_only_primary(
    transaction_pooler, postgres
):
    require_postgresql_14(postgres)
    with postgres.admin() as connection:
        connection.execute(
            "ALTER DATABASE pooler_test SET default_transaction_read_only = on"
        )
    try:
        with transaction_pooler(
            settings={"target_session_attrs": "read-only"}, wait_ready=False
        ) as pooler:
            with pooler.conn(connect_timeout=5) as connection:
                assert connection.execute("SELECT pg_is_in_recovery()").fetchone() == (
                    False,
                )
    finally:
        with postgres.admin() as connection:
            connection.execute(
                "ALTER DATABASE pooler_test RESET default_transaction_read_only"
            )


def test_target_session_attrs_primary_accepts_read_only_primary(
    transaction_pooler, postgres
):
    require_postgresql_14(postgres)
    with postgres.admin() as connection:
        connection.execute(
            "ALTER DATABASE pooler_test SET default_transaction_read_only = on"
        )
    try:
        with transaction_pooler(
            settings={"target_session_attrs": "primary"}, wait_ready=False
        ) as pooler:
            with pooler.conn(connect_timeout=5) as connection:
                assert connection.execute("SELECT pg_is_in_recovery()").fetchone() == (
                    False,
                )
    finally:
        with postgres.admin() as connection:
            connection.execute(
                "ALTER DATABASE pooler_test RESET default_transaction_read_only"
            )


def test_target_session_attrs_read_write_rejects_read_only_primary(
    transaction_pooler, postgres
):
    require_postgresql_14(postgres)
    with postgres.admin() as connection:
        connection.execute(
            "ALTER DATABASE pooler_test SET default_transaction_read_only = on"
        )
    try:
        with transaction_pooler(
            settings={"target_session_attrs": "read-write"}, wait_ready=False
        ) as pooler:
            with pytest.raises(psycopg.OperationalError):
                pooler.conn(connect_timeout=3)
    finally:
        with postgres.admin() as connection:
            connection.execute(
                "ALTER DATABASE pooler_test RESET default_transaction_read_only"
            )


def test_target_session_attrs_checks_connect_query_state(transaction_pooler, postgres):
    require_postgresql_14(postgres)
    with transaction_pooler(
        settings={
            "connect_query": "SET default_transaction_read_only=on",
            "target_session_attrs": "read-only",
        },
        wait_ready=False,
    ) as pooler:
        with pooler.conn(connect_timeout=5) as connection:
            assert connection.execute("SELECT pg_is_in_recovery()").fetchone() == (
                False,
            )
            assert (
                connection.info.parameter_status("default_transaction_read_only")
                == "on"
            )
