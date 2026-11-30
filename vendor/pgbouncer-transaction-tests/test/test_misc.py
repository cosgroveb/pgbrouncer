import asyncio
import re
import socket
import struct
import threading
import time

import psycopg
import pytest
from psycopg.rows import dict_row

from .utils import (
    HAVE_IPV6_LOCALHOST,
    LINUX,
    LONG_PASSWORD,
    PG_MAJOR_VERSION,
    PG_SUPPORTS_SCRAM,
    PKT_BUF_SIZE,
    USE_UNIX_SOCKETS,
    WINDOWS,
    wait_until,
)


@pytest.mark.parametrize("dbname,expected_pool_mode", [["p3x", "transaction"]])
def test_parameter_status(bouncer, dbname, expected_pool_mode):
    """
    Test that parameter_status messages `pgbouncer.version`, `pgbouncer.max_prepared_statements`
    and `pgbouncer.pool_mode` are correctly sent to client when connecting to databases. We
    test 3 different scenarios, one for each pool mode.
    """
    conn = bouncer.conn(dbname=dbname, user="postgres")
    assert (
        conn.pgconn.parameter_status(b"pgbouncer.version").decode()
        == f"{bouncer.version()}"
    )
    assert (
        conn.pgconn.parameter_status(b"pgbouncer.max_prepared_statements").decode()
        == "200"
    )
    assert (
        conn.pgconn.parameter_status(b"pgbouncer.pool_mode").decode()
        == expected_pool_mode
    )


@pytest.mark.skipif("not LINUX", reason="socat proxy only available on linux")
def test_server_check_query_default_negative(pg, bouncer, proxy):
    """
    Test that default server check query correctly spots bad connection.

    Bad connection is created by simulating a network failure by proxying
    postgres behind socat. The socat process is killed right before the
    postgres process is terminated, after this socat is started again.

    The expectation is that the health check query will not show up
    in the postgres log, a new connection with a new pid will be granted
    to the client without any exception being raised.
    """
    config = f"""
    [databases]
    postgres = host={proxy.host} port={proxy.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        proxy.stop()
        pg.sql(f"SELECT pg_terminate_backend({pid});")
        proxy.start()

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: \n", times=0),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid != pid
    pg.configure(config="log_statement = 'none'")


@pytest.mark.skipif("not LINUX", reason="socat proxy only available on linux")
def test_server_check_query_negative(pg, bouncer, proxy):
    """
    Test that a custom server check query correctly spots bad connection.

    Bad connection is created by simulating a network failure by proxying
    postgres behind socat. The socat process is killed right before the
    postgres process is terminated, after this socat is started again.

    The expectation is that the health check query will not show up
    in the postgres log, a new connection with a new pid will be granted
    to the client without any exception being raised.
    """
    config = f"""
    [databases]
    postgres = host={proxy.host} port={proxy.port} pool_size=1

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_query = SELECT 2
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        proxy.stop()
        pg.sql(f"SELECT pg_terminate_backend({pid});")
        proxy.start()

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: SELECT 2\n", times=0),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid != pid
    pg.configure(config="log_statement = 'none'")


def test_server_check_query_default(
    pg,
    bouncer,
):
    """
    Test that a default server check query correctly checks for a bad connection.

    In this case there will be no bad connection.

    The expectation is that the health check query will show up
    in the postgres log once, the previously used postgres process will be
    provided to the user as validated by the pid.
    """
    config = f"""
    [databases]
    postgres = host={pg.host} port={pg.port}

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: \n", times=1),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid == pid
    pg.configure(config="log_statement = 'none'")


def test_server_check_query(pg, bouncer):
    """
    Test that a custom server check query correctly checks for a bad connection.

    In this case there will be no bad connection.

    The expectation is that the health check query will show up
    in the postgres log once, the previously used postgres process will be
    provided to the user as validated by the pid.
    """
    config = f"""
    [databases]
    postgres = host={bouncer.pg.host} port={bouncer.pg.port} pool_size=1

    [pgbouncer]
    listen_addr = {bouncer.host}
    auth_type = trust
    admin_users = pgbouncer
    auth_file = {bouncer.auth_path}
    listen_port = {bouncer.port}
    logfile = {bouncer.log_path}
    auth_dbname = postgres
    pool_mode = transaction
    server_check_query = SELECT 2
    server_check_delay = 0
    """
    pg.configure(config="log_statement = 'all'")
    pg.reload()

    with bouncer.run_with_config(config):
        with bouncer.cur(dbname="postgres", user="puser1") as cur:
            pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

        with (
            bouncer.cur(dbname="postgres", user="puser1") as cur,
            pg.log_contains(" LOG:  statement: SELECT 2\n", times=1),
        ):
            new_pid = cur.execute("SELECT pg_backend_pid()").fetchall()[0][0]

    assert new_pid == pid
    pg.configure(config="log_statement = 'none'")


def test_track_extra_parameters(bouncer):
    # Test that the default hardcoded list of tracked parameters are cached
    # per client.
    bouncer.admin(f"set pool_mode=transaction")

    test_set = {
        "intervalstyle": ["sql_standard", "postgres"],
        "standard_conforming_strings": ["ON", "OFF"],
        "timezone": ["'Europe/Amsterdam'", "'Europe/Rome'"],
        "datestyle": ["PostgreSQL,European", "ISO,US"],
        "application_name": ["client1", "client2"],
    }

    test_expected = {
        "intervalstyle": ["sql_standard", "postgres"],
        "standard_conforming_strings": ["on", "off"],
        "timezone": ["Europe/Amsterdam", "Europe/Rome"],
        "datestyle": ["Postgres, DMY", "ISO, MDY"],
        "application_name": ["client1", "client2"],
    }

    if not WINDOWS:
        test_set["client_encoding"] = ["LATIN1", "LATIN5"]
        test_expected["client_encoding"] = ["LATIN1", "LATIN5"]

    # default_transaction-read_only was not marked as GUC_REPORT until server version 14
    if PG_MAJOR_VERSION >= 14:
        test_set["default_transaction_read_only"] = ["true", "false"]
        test_expected["default_transaction_read_only"] = ["on", "off"]

    # scram_iterations was not marked as GUC_REPORT until server version 16
    if PG_MAJOR_VERSION >= 16:
        test_set["scram_iterations"] = ["1000", "2000"]
        test_expected["scram_iterations"] = ["1000", "2000"]

    # search_path was not marked as GUC_REPORT until server version 18
    if PG_MAJOR_VERSION >= 18:
        test_set["search_path"] = ["a, b", "c, d"]
        test_expected["search_path"] = ["a, b", "c, d"]

    with bouncer.cur(dbname="p1") as cur1, bouncer.cur(dbname="p1") as cur2:
        for key in test_set:
            stmt1 = "SET " + key + " TO " + test_set[key][0]
            stmt2 = "SET " + key + " TO " + test_set[key][1]
            cur1.execute(stmt1)
            cur2.execute(stmt2)

            stmt = "SHOW " + key
            cur1.execute(stmt)
            cur2.execute(stmt)

            result1 = cur1.fetchone()[0]
            expected1 = test_expected[key][0]
            assert result1 == expected1, (
                f'parameter {key}, expected "{expected1}", got "{result1}"'
            )

            result2 = cur2.fetchone()[0]
            expected2 = test_expected[key][1]
            assert result2 == expected2, (
                f'parameter {key}, expected "{expected2}", got "{result2}"'
            )


# This test checks database specifications with host lists.  The way
# we test this here is to have a host list containing an IPv4 and an
# IPv6 representation of localhost, and then we check the log that
# both connections were made.  Some CI environments don't have IPv6
# localhost configured.  Therefore, this test is skipped by default
# and needs to be enabled explicitly by setting HAVE_IPV6_LOCALHOST to
# non-empty.
@pytest.mark.skipif("not HAVE_IPV6_LOCALHOST")
async def test_host_list(bouncer):
    with (
        bouncer.log_contains(r"new connection to server \(from 127.0.0.1", times=1),
        bouncer.log_contains(r"new connection to server \(from \[::1\]", times=1),
    ):
        await bouncer.asleep(1, dbname="hostlist1", times=2)


# This is the same test as above, except it doesn't use any IPv6
# addresses.  So we can't actually tell apart that two separate
# connections are made.  But the test is useful to get some test
# coverage (valgrind etc.) of the host list code on systems without
# IPv6 enabled.
async def test_host_list_dummy(bouncer):
    with bouncer.log_contains(r"new connection to server \(from 127.0.0.1", times=2):
        await bouncer.asleep(1, dbname="hostlist2", times=2)


def _send_startup_message(bouncer, parameters):
    payload = struct.pack("!I", 0x30000) + parameters

    with socket.create_connection((bouncer.host, bouncer.port)) as sock:
        sock.sendall(struct.pack("!I", len(payload) + 4) + payload)
        with sock.makefile("rb") as stream:
            message_type = stream.read(1)
            message_length = struct.unpack("!I", stream.read(4))[0]
            return message_type, stream.read(message_length - 4)


def _startup_packet(user, database):
    parameters = b"\0".join((b"user", user, b"database", database, b"", b""))
    payload = struct.pack("!I", 0x30000) + parameters
    return struct.pack("!I", len(payload) + 4) + payload


def _read_message(stream):
    message_type = stream.read(1)
    message_length = struct.unpack("!I", stream.read(4))[0]
    return message_type, stream.read(message_length - 4)


@pytest.mark.skipif(
    "PG_MAJOR_VERSION < 14",
    reason="default_transaction_read_only was not marked as GUC_REPORT before PG14",
)
def test_default_transaction_read_only(bouncer):
    """
    Test that "SET default_transaction_read_only = true" in one client connection
    doesn't poison the pool with a read-only connection.
    """
    bouncer.admin(f"set pool_mode=transaction")

    with bouncer.cur() as rocur:
        rocur.execute("SET default_transaction_read_only = true")
        assert rocur.execute("SHOW transaction_read_only").fetchone()[0] == "on"

    with bouncer.cur() as rwcur:
        assert rwcur.execute("SHOW transaction_read_only").fetchone()[0] == "off"


async def test_search_path_case_sensitive(bouncer):
    bouncer.write_ini("track_extra_parameters = search_path\ndefault_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")

    with (
        bouncer.cur(dbname="p1", options='-c search_path="Foo"') as cur1,
        bouncer.cur(dbname="p1", options='-c search_path="foo"') as cur2,
    ):
        pid1 = cur1.execute("SELECT pg_backend_pid()").fetchone()[0]
        pid2 = cur2.execute("SELECT pg_backend_pid()").fetchone()[0]
        assert pid1 == pid2

        for _ in range(2):
            sp1 = cur1.execute("SHOW search_path").fetchone()[0]
            sp2 = cur2.execute("SHOW search_path").fetchone()[0]
            assert sp1 != sp2
            assert "Foo" in sp1
            assert "foo" in sp2


@pytest.mark.skipif("WINDOWS", reason="Windows doesn't support sending SIGTERM")
async def test_repeated_sigterm(bouncer):
    with bouncer.cur() as cur:
        cur.execute("SELECT 1")
        bouncer.sigterm()

        # Single sigterm should wait for clients
        await asyncio.sleep(1)
        cur.execute("SELECT 1")
        assert bouncer.running()

        # Second sigterm should cause fast exit
        bouncer.sigterm()
        await bouncer.wait_for_exit()
        with pytest.raises(
            psycopg.OperationalError,
            match="database removed|server closed the connection unexpectedly",
        ):
            cur.execute("SELECT 1")
        assert not bouncer.running()


def test_newly_paused_client_during_wait_for_servers_shutdown(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    with bouncer.transaction() as cur1, bouncer.cur() as cur2:
        cur1.execute("SELECT 1")
        bouncer.admin("SHUTDOWN WAIT_FOR_SERVERS")
        # Still in the same transaction, so this should work
        cur1.execute("SELECT 1")
        # New transaction so this should fail
        with (
            bouncer.log_contains(r"closing because: server shutting down"),
            pytest.raises(psycopg.OperationalError),
        ):
            cur2.execute("SELECT 1")


async def test_already_paused_client_during_wait_for_servers_shutdown(bouncer):
    bouncer.admin(f"set pool_mode=transaction")
    bouncer.admin(f"set default_pool_size=1")
    bouncer.default_db = "p1"
    with bouncer.transaction() as cur1:
        conn2 = await bouncer.aconn()
        cur2 = conn2.cursor()

        cur1.execute("SELECT 1")
        # start the request before the shutdown
        task = asyncio.ensure_future(cur2.execute("SELECT 1"))
        # We wait so that the client goes to CL_WAITING state
        done, pending = await asyncio.wait([task], timeout=3)
        assert done == set()
        assert pending == {task}

        # Unlike a client that's idle at shutdown, a client that's already
        # waiting for a server is closed as a direct consequence of the
        # SHUTDOWN command itself. So the log_contains needs to wrap the
        # SHUTDOWN, not just the await of the failing task. Otherwise the
        # "server shutting down" line can be written before log_contains seeks
        # to the end of the log, causing it to be missed.
        with bouncer.log_contains(r"closing because: server shutting down"):
            bouncer.admin("SHUTDOWN WAIT_FOR_SERVERS")
            # Still in the same transaction, so this should work
            cur1.execute("SELECT 1")
            # New transaction so this should fail
            with pytest.raises(psycopg.OperationalError):
                await task


@pytest.mark.skipif(
    "not USE_UNIX_SOCKETS", reason="This test does not apply to non unix sockets"
)
def test_shutdown_wait_for_servers(bouncer):
    """
    Test that after issuing `SHUTDOWN WAIT_FOR_SERVERS` pgbouncer
    is no longer accessible via 127.0.0.1 but is still accessible
    on UNIX socket until the last client leaves the pgbouncer instance.
    """

    socket_directory = bouncer.config_dir if LINUX else "/tmp"
    with bouncer.cur() as cur, bouncer.admin_runner.cur():

        def run_blocked_query():
            cur.execute("SELECT pg_sleep(5)")
            cur.fetchone()

        thread = threading.Thread(target=run_blocked_query)
        thread.start()

        # Wait until the blocked query is actually running on a server before
        # shutting down. Otherwise SHUTDOWN WAIT_FOR_SERVERS can race ahead of
        # the query reaching the server, find only an idle server connection
        # (released immediately in pause mode) and exit right away, tearing
        # down the admin socket before the assertions below can run.
        for _ in wait_until("blocked query did not reach a server"):
            servers = bouncer.admin("SHOW SERVERS", row_factory=dict_row)
            if any(server["state"] == "active" for server in servers):
                break

        bouncer.admin("SHUTDOWN WAIT_FOR_SERVERS")

        time.sleep(2)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host=bouncer.config_dir)

        bouncer.admin("SHOW VERSION", host=socket_directory)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host="127.0.0.1")

        thread.join(timeout=10)

    # Wait for janitor to close unix socket
    time.sleep(2)

    with pytest.raises(psycopg.errors.OperationalError):
        bouncer.test(host=socket_directory)


@pytest.mark.skipif(
    "not USE_UNIX_SOCKETS", reason="This test does not apply to non unix sockets"
)
def test_shutdown_wait_for_clients(bouncer):
    """
    Test that after issuing `SHUTDOWN WAIT_FOR_CLIENTS` pgbouncer
    is no longer accessible via 127.0.0.1 but is still accessible
    on UNIX socket until the last client leaves the pgbouncer instance.
    """
    socket_directory = bouncer.config_dir if LINUX else "/tmp"
    with bouncer.cur() as cur, bouncer.admin_runner.cur():
        cur.execute(";")
        bouncer.admin("SHUTDOWN WAIT_FOR_CLIENTS")

        time.sleep(2)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host=bouncer.config_dir)

        bouncer.admin("SHOW VERSION", host=socket_directory)

        with pytest.raises(psycopg.errors.OperationalError):
            bouncer.test(host="127.0.0.1")

    # Wait for janitor to close unix socket
    time.sleep(2)

    with pytest.raises(psycopg.errors.OperationalError):
        bouncer.test(host=socket_directory)


def test_resume_during_shutdown(bouncer):
    with bouncer.cur() as cur, bouncer.admin_runner.cur() as admin_cur:
        cur.execute("SELECT 1")
        bouncer.admin("SHUTDOWN WAIT_FOR_CLIENTS")

        with pytest.raises(
            psycopg.errors.ProtocolViolation, match="pooler is shutting down"
        ):
            admin_cur.execute("RESUME")


def test_sigusr2_during_shutdown(bouncer):
    with bouncer.cur() as cur:
        cur.execute("SELECT 1")
        bouncer.admin("SHUTDOWN WAIT_FOR_CLIENTS")

        if not WINDOWS:
            with bouncer.log_contains(r"got SIGUSR2 while shutting down, ignoring"):
                bouncer.sigusr2()
                time.sleep(1)


async def test_unreported_param_startup(bouncer):
    """Startup parameters tracked via track_extra_parameters are applied and
    isolated per client.

    When track_extra_parameters includes a parameter that PostgreSQL does not report
    via ParameterStatus (such as enable_seqscan), PgBouncer stores client->vars
    from the startup options, but server->vars remains NULL. Consequently,
    apply_var() must apply the variable when sval is NULL and reset it when a
    client without the variable connects. Clients that are active concurrently
    must each keep their own value and never inherit another client value.
    """
    bouncer.write_ini("track_extra_parameters = enable_seqscan\ndefault_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")
    bouncer.admin("set verbose=2")

    # Client 1 sets enable_seqscan=off in startup options.
    # It should emit SET enable_seqscan='off' only once across multiple transactions.
    with (
        bouncer.log_contains(r"varcache_apply: .*SET enable_seqscan='off'", times=1),
        bouncer.cur(dbname="p1", options="-c enable_seqscan=off") as cur1,
    ):
        assert cur1.execute("SHOW enable_seqscan").fetchone()[0] == "off"
        assert cur1.execute("SHOW enable_seqscan").fetchone()[0] == "off"

    # Client 2 connects without startup options to the same pool (default_pool_size=1).
    # The server connection should have enable_seqscan reset to DEFAULT ('on').
    with (
        bouncer.log_contains(r"varcache_apply: .*RESET enable_seqscan;", times=1),
        bouncer.cur(dbname="p1") as cur2,
    ):
        assert cur2.execute("SHOW enable_seqscan").fetchone()[0] == "on"
        assert cur2.execute("SHOW enable_seqscan").fetchone()[0] == "on"

    # Client 1 connects again and should still have 'off' applied.
    with (
        bouncer.log_contains(r"varcache_apply: .*SET enable_seqscan='off'", times=1),
        bouncer.cur(dbname="p1", options="-c enable_seqscan=off") as cur1,
    ):
        assert cur1.execute("SHOW enable_seqscan").fetchone()[0] == "off"

    # Verify that clients which are active concurrently each keep their own
    # value, rather than inheriting another client value through the shared
    # server connection. Each statement is its own transaction (autocommit), so
    # the single pooled server is switched between the clients.
    with (
        bouncer.cur(dbname="p1", options="-c enable_seqscan=off") as cur_x,
        bouncer.cur(dbname="p1", options="-c enable_seqscan=on") as cur_z,
        bouncer.cur(dbname="p1") as cur_y,
    ):
        assert cur_x.execute("SHOW enable_seqscan").fetchone()[0] == "off"
        assert cur_z.execute("SHOW enable_seqscan").fetchone()[0] == "on"
        # cur_x must still see its own value after cur_z used the connection.
        assert cur_x.execute("SHOW enable_seqscan").fetchone()[0] == "off"
        # A client that passes no value gets the server default.
        assert cur_y.execute("SHOW enable_seqscan").fetchone()[0] == "on"
        # cur_z must still see its own value, undisturbed by the other clients.
        assert cur_z.execute("SHOW enable_seqscan").fetchone()[0] == "on"


async def test_session_authorization_tracked(bouncer):
    """Test that SET SESSION AUTHORIZATION does not leak to other clients.

    session_authorization is in the static list of tracked parameters. A
    superuser client that changes it in transaction mode should get it
    re-applied on every transaction, and other clients sharing the same server
    connection should get it reset to the login user.
    """
    bouncer.write_ini("default_pool_size = 1")
    await bouncer.restart()
    bouncer.admin("set pool_mode=transaction")
    bouncer.admin("set verbose=2")

    conn_args = {
        "dbname": "user_passthrough",
        "user": "pswcheck",
        "password": "pgbouncer-check",
    }

    with bouncer.cur(**conn_args) as cur1, bouncer.cur(**conn_args) as cur2:
        assert cur1.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"
        assert cur2.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"

        cur1.execute("SET SESSION AUTHORIZATION someuser")
        assert cur1.execute("SHOW session_authorization").fetchone()[0] == "someuser"

        # cur2 shares the single server connection, so PgBouncer has to switch
        # session_authorization back and forth between the two clients.
        with bouncer.log_contains(
            r"varcache_apply: .*SET session_authorization='pswcheck'", times=1
        ):
            assert (
                cur2.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"
            )
        with bouncer.log_contains(
            r"varcache_apply: .*SET session_authorization='someuser'", times=1
        ):
            assert (
                cur1.execute("SHOW session_authorization").fetchone()[0] == "someuser"
            )

        cur1.execute("RESET SESSION AUTHORIZATION")
        assert cur1.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"
        assert cur2.execute("SHOW session_authorization").fetchone()[0] == "pswcheck"
