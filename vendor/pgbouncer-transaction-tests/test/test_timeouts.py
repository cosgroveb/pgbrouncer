import asyncio
import platform
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import psycopg
import pytest

from .utils import USE_SUDO


@pytest.mark.parametrize(
    ("global_query_wait_timeout", "user_query_wait_timeout", "db_query_wait_timeout"),
    [
        (2, None, None),
        (None, 2, None),
        (200, 2, None),
        (None, None, 2),
        (200, None, 2),
    ],
)
async def test_query_wait_timeout(
    bouncer,
    global_query_wait_timeout: int,
    user_query_wait_timeout: int,
    db_query_wait_timeout: int,
):
    """
    Test of query_wait_timeout. Assumes that the effective timeout supplied is 2.

    Specifically tests that pgbouncer will correctly:
    1. kill a query that has been waiting for longer than effective query_wait_timeout
    2. not kill a query that is waiting, but for less than effective query_wait_timeout
    """

    db_query_wait_timeout_clause = ""
    if db_query_wait_timeout:
        db_query_wait_timeout_clause += f"query_wait_timeout={db_query_wait_timeout}"

    pgbouncer_ini = f"""
    [databases]
    postgres = host={bouncer.pg.host} port={bouncer.pg.port} pool_size=1 {db_query_wait_timeout_clause}

    [pgbouncer]
    listen_addr = {bouncer.host}
    admin_users = pgbouncer
    auth_type = trust
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    pool_mode = transaction
    """
    if global_query_wait_timeout is not None:
        pgbouncer_ini += f"\nquery_wait_timeout={global_query_wait_timeout}"

    if user_query_wait_timeout is not None:
        pgbouncer_ini += f"\n[users]"
        pgbouncer_ini += f"\npuser1 = query_wait_timeout={user_query_wait_timeout}"

    bouncer.default_db = "postgres"
    bouncer.default_user = "puser1"

    with bouncer.run_with_config(pgbouncer_ini):
        conn_1_fut = bouncer.asleep(3)
        await asyncio.sleep(0.1)

        with pytest.raises(psycopg.OperationalError, match=r"query_wait_timeout"):
            bouncer.test()
        await conn_1_fut

        conn_1_fut = bouncer.asleep(1)
        await asyncio.sleep(0.1)
        bouncer.test()
        await conn_1_fut


def test_user_idle_transaction_timeout_negative(bouncer):
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = trust
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        pool_mode = session

        [users]
        puser1 = pool_mode=transaction idle_transaction_timeout=6
    """

    # while configured to be in statement pooling mode
    with (
        bouncer.run_with_config(config),
        bouncer.transaction(dbname="postgres", user="puser1") as cur,
    ):
        time.sleep(3)
        cur.execute("select 1")


def test_user_idle_transaction_timeout_override_global(bouncer):
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = trust
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        pool_mode = session
        idle_transaction_timeout=100000

        [users]
        puser1 = pool_mode=transaction idle_transaction_timeout=1
    """

    # while configured to be in statement pooling mode
    with (
        bouncer.run_with_config(config),
        bouncer.transaction(dbname="postgres", user="puser1") as cur,
        bouncer.log_contains(r"idle transaction timeout"),
    ):
        time.sleep(3)
        with pytest.raises(
            psycopg.OperationalError,
            match=r"idle transaction timeout|Software caused connection abort|server closed the connection unexpectedly",
        ):
            cur.execute("select 1")


def test_user_idle_transaction_timeout(bouncer):
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = trust
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        pool_mode = session

        [users]
        puser1 = pool_mode=transaction idle_transaction_timeout=1
    """

    # while configured to be in statement pooling mode
    with (
        bouncer.run_with_config(config),
        bouncer.transaction(dbname="postgres", user="puser1") as cur,
        bouncer.log_contains(r"idle transaction timeout"),
    ):
        time.sleep(3)
        with pytest.raises(
            psycopg.OperationalError,
            match=r"idle transaction timeout|Software caused connection abort|server closed the connection unexpectedly",
        ):
            cur.execute("select 1")


def test_user_level_idle_client_timeout_negative(bouncer):
    """Test user level client_idle_timeout correctly closes connection."""
    bouncer.admin("set pool_mode=transaction")
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        auth_type = trust
        admin_users = pgbouncer
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
        pool_mode = session

        [users]
        puser1 = pool_mode=transaction client_idle_timeout=2
    """

    with bouncer.run_with_config(config):
        bouncer.admin("RELOAD")
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            cur.execute("SELECT 1")
            with bouncer.log_contains(r"client_idle_timeout"):
                time.sleep(3)
                with pytest.raises(
                    psycopg.OperationalError,
                    match=r"client_idle_timeout|Software caused connection abort|server closed the connection unexpectedly",
                ):
                    cur.execute("SELECT 1")


def test_user_level_idle_client_timeout(bouncer):
    """Test that user level client_idle_timeout allows connection to stay open."""
    bouncer.admin("set pool_mode=transaction")
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        auth_type = trust
        admin_users = pgbouncer
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
        pool_mode = session

        [users]
        puser1 = pool_mode=transaction client_idle_timeout=6
    """

    with bouncer.run_with_config(config):
        bouncer.admin("RELOAD")
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            cur.execute("SELECT 1")
            time.sleep(3)
            cur.execute("SELECT 1")


def test_user_level_idle_client_timeout_override(bouncer):
    """Test that user level client_idle_timeout overrides global level setting."""
    bouncer.admin("set pool_mode=transaction")
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        auth_type = trust
        admin_users = pgbouncer
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        auth_dbname = postgres
        pool_mode = session
        client_idle_timeout=1000000

        [users]
        puser1 = pool_mode=transaction client_idle_timeout=2
    """

    with bouncer.run_with_config(config):
        bouncer.admin("RELOAD")
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            cur.execute("SELECT 1")
            with bouncer.log_contains(r"client_idle_timeout"):
                time.sleep(3)
                with pytest.raises(
                    psycopg.OperationalError,
                    match=r"client_idle_timeout|Software caused connection abort|server closed the connection unexpectedly",
                ):
                    cur.execute("SELECT 1")


def test_transaction_timeout_user_overide_global(bouncer):
    """
    Test user level transaction timeout correctly overrides global setting.

    Procedure:
        - Start pgbouncer with config that has
          user level transaction timeout of 2 seconds for user psuser1
          and a global level setting of 10 seconds
        - Start transaction with user puser1
        - Wait 1 second
        - Test that empty query works
        - Wait 2 seconds
        - Test that empty query raises psycopg.OperationalError
    """
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = trust
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        transaction_timeout=10
        pool_mode = session

        [users]
        puser1 = pool_mode=transaction transaction_timeout=2
    """

    with (
        bouncer.run_with_config(config),
        bouncer.transaction(dbname="postgres", user="puser1") as cur,
    ):
        time.sleep(1)
        cur.execute("")
        with (
            bouncer.log_contains(r"transaction timeout"),
            pytest.raises(
                psycopg.OperationalError,
                match=r"transaction timeout|Software caused connection abort",
            ),
        ):
            time.sleep(2)
            cur.execute("")


def test_transaction_timeout_user(bouncer):
    """
    Test user level transaction timeout.

    Procedure:
        - Start pgbouncer with config that has
          user level transaction timeout of 2 seconds for user psuser1.
        - Start transaction with user puser1
        - Wait 1 second
        - Test that empty query works
        - Wait 2 seconds
        - Test that empty query raises psycopg.OperationalError
    """
    config = f"""
        [databases]
        postgres = host={bouncer.pg.host} port={bouncer.pg.port}

        [pgbouncer]
        listen_addr = {bouncer.host}
        admin_users = pgbouncer
        auth_type = trust
        auth_file = {bouncer.auth_path}
        listen_port = {bouncer.port}
        logfile = {bouncer.log_path}
        pool_mode = session

        [users]
        puser1 = pool_mode=transaction transaction_timeout=2
    """

    with (
        bouncer.run_with_config(config),
        bouncer.transaction(dbname="postgres", user="puser1") as cur,
    ):
        time.sleep(1)
        cur.execute("")
        with (
            bouncer.log_contains(r"transaction timeout"),
            pytest.raises(
                psycopg.OperationalError,
                match=r"transaction timeout|Software caused connection abort",
            ),
        ):
            time.sleep(2)
            cur.execute("")


def test_transaction_timeout(bouncer):
    """
    Test pgbouncer level transaction timeout.

    Procedure:
        - Set pool_mode=transaction in admin console (default is statement)
        - Set transaction_timeout=2
        - start transaction.
        - Wait one second
        - Execute empty query. Test that no error is raised
        - Wait 2 seconds
        - Execute emtpty query. Test that psycopg.OperationalError is raised
    """
    bouncer.admin("SET pool_mode=transaction")
    bouncer.admin("SET transaction_timeout=2")

    with bouncer.transaction() as cur:
        time.sleep(1)
        cur.execute("")
        with bouncer.log_contains(r"transaction timeout"):
            time.sleep(2)
            with pytest.raises(
                psycopg.OperationalError,
                match=r"transaction timeout|Software caused connection abort",
            ):
                cur.execute("")


def test_idle_transaction_timeout(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    bouncer.admin(f"set idle_transaction_timeout=2")

    with (
        bouncer.transaction() as cur,
        bouncer.log_contains(r"idle transaction timeout"),
    ):
        time.sleep(3)
        with pytest.raises(
            psycopg.OperationalError,
            match=r"idle transaction timeout|Software caused connection abort|server closed the connection unexpectedly",
        ):
            cur.execute("select 1")

    # test for GH issue #125
    with bouncer.transaction() as cur:
        cur.execute("select pg_sleep(2)").fetchone()
        time.sleep(1)
        cur.execute("select 1")


def test_query_timeout_when_no_active_query(bouncer):
    """
    When there's no active query (query_start == 0), query_timeout should not apply.
    But the current implementation incorrectly uses request_time as fallback,
    causing idle connections to be disconnected.
    """
    bouncer.admin("set query_timeout=2")
    bouncer.admin("set pool_mode=transaction")
    with bouncer.cur() as cur:
        cur.execute("BEGIN")
        cur.execute("SELECT 1")

        # Wait longer than query_timeout while idle
        time.sleep(3)

        # This should work since no query is active, but will fail due to the bug
        cur.execute("SELECT 2")
        result = cur.fetchone()
        assert result[0] == 2
