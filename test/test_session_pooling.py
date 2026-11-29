import select
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import psycopg
import pytest
from psycopg import pq, sql


def test_session_stays_pinned_across_committed_transactions(pooler):
    with pooler.conn() as conn:
        backend_pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
        default_application_name = conn.execute("SHOW application_name").fetchone()[0]

        with conn.transaction():
            conn.execute("CREATE TEMP TABLE session_marker (value integer)")
            conn.execute("INSERT INTO session_marker VALUES (41)")
            conn.execute("SET application_name = 'committed-session'")

        assert conn.execute("SELECT pg_backend_pid()").fetchone()[0] == backend_pid
        assert conn.execute("SELECT value + 1 FROM session_marker").fetchone() == (42,)
        assert conn.execute("SHOW application_name").fetchone() == (
            "committed-session",
        )
        assert default_application_name == pooler.application_name


def test_clean_disconnect_reuses_backend_and_resets_session_state(single_pooler):
    application_name = "reset-on-reuse"
    with single_pooler.conn(application_name=application_name) as first:
        backend_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        default_timezone = first.execute("SHOW timezone").fetchone()[0]
        first.execute("CREATE TEMP TABLE session_marker (value integer)")
        first.execute("SET timezone = 'Pacific/Honolulu'")
        first.execute("SET application_name = 'dirty-session'")
        assert first.execute("SHOW application_name").fetchone()[0] == "dirty-session"

    with single_pooler.conn(application_name=application_name) as second:
        assert second.execute("SELECT pg_backend_pid()").fetchone()[0] == backend_pid
        assert second.execute("SHOW timezone").fetchone()[0] == default_timezone
        assert second.execute("SHOW application_name").fetchone()[0] == application_name
        assert second.execute(
            "SELECT current_setting('application_name')"
        ).fetchone() == (application_name,)
        assert (
            second.execute("SELECT to_regclass('pg_temp.session_marker')").fetchone()[0]
            is None
        )


def test_application_name_profiles_do_not_share_startup_state(pooler):
    with pooler.conn(application_name="profile-alpha") as alpha:
        alpha_pid = alpha.execute("SELECT pg_backend_pid()").fetchone()[0]
        assert alpha.execute("SHOW application_name").fetchone()[0] == "profile-alpha"

    with pooler.conn(application_name="profile-beta") as beta:
        beta_pid = beta.execute("SELECT pg_backend_pid()").fetchone()[0]
        assert beta.execute("SHOW application_name").fetchone()[0] == "profile-beta"

    assert beta_pid != alpha_pid


def test_client_encoding_is_applied_as_a_startup_profile(pooler):
    with pooler.conn(
        application_name="encoding-profile", client_encoding="LATIN1"
    ) as conn:
        assert conn.execute("SHOW client_encoding").fetchone()[0] == "LATIN1"


def test_empty_application_name_is_restored_on_a_later_session(pooler):
    with pooler.cur(application_name="") as cursor:
        assert cursor.execute("SHOW application_name").fetchone()[0] == ""
        cursor.execute("SET application_name = 'temporary-value'")
        assert (
            cursor.execute("SHOW application_name").fetchone()[0] == "temporary-value"
        )

    with pooler.cur(application_name="") as cursor:
        assert cursor.execute("SHOW application_name").fetchone()[0] == ""
        cursor.execute("SET application_name = 'temporary-value'")
        assert (
            cursor.execute("SHOW application_name").fetchone()[0] == "temporary-value"
        )


def test_pool_waits_for_a_lease_and_reuses_its_backend_pid(single_pooler):
    first = single_pooler.conn()
    try:
        first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        attempting_connection = Event()

        def query_after_waiting() -> int:
            attempting_connection.set()
            with single_pooler.conn() as second:
                return second.execute("SELECT pg_backend_pid()").fetchone()[0]

        with ThreadPoolExecutor(max_workers=1) as executor:
            waiting_client = executor.submit(query_after_waiting)
            try:
                assert attempting_connection.wait(timeout=1)
                time.sleep(0.15)
                assert not waiting_client.done()
            finally:
                first.close()

            assert waiting_client.result(timeout=5) == first_pid
    finally:
        first.close()


def test_global_pool_size_limits_concurrent_leases(pooler, postgres):
    first = pooler.conn()
    second = pooler.conn()
    try:
        first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        second_pid = second.execute("SELECT pg_backend_pid()").fetchone()[0]
        assert first_pid != second_pid
        assert (
            postgres.backend_count(application_name=pooler.application_name)
            == pooler.pool_size
        )
        attempting_connection = Event()

        def query_after_waiting() -> int:
            attempting_connection.set()
            with pooler.conn() as third:
                return third.execute("SELECT pg_backend_pid()").fetchone()[0]

        with ThreadPoolExecutor(max_workers=1) as executor:
            waiting_client = executor.submit(query_after_waiting)
            try:
                assert attempting_connection.wait(timeout=1)
                time.sleep(0.15)
                assert not waiting_client.done()
                assert (
                    postgres.backend_count(application_name=pooler.application_name)
                    == pooler.pool_size
                )
            finally:
                first.close()

            assert waiting_client.result(timeout=5) == first_pid
            assert (
                postgres.backend_count(application_name=pooler.application_name)
                <= pooler.pool_size
            )
    finally:
        first.close()
        second.close()


def test_abandoned_login_leaves_the_slot_available(single_pooler):
    with single_pooler.conn() as first:
        pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        dsn = psycopg.conninfo.make_conninfo(
            host=single_pooler.host,
            port=single_pooler.port,
            user=single_pooler.user,
            dbname=single_pooler.database,
            application_name=single_pooler.application_name,
            client_encoding="UTF8",
            sslmode="disable",
            gssencmode="disable",
        )
        waiting = pq.PGconn.connect_start(dsn.encode())
        try:
            while (status := waiting.connect_poll()) == pq.PollingStatus.WRITING:
                assert select.select([], [waiting.socket], [], 2)[1]
            assert status == pq.PollingStatus.READING
            assert not select.select([waiting.socket], [], [], 0.15)[0]
        finally:
            waiting.finish()

    with single_pooler.conn() as next_client:
        assert next_client.execute("SELECT pg_backend_pid()").fetchone() == (pid,)


@pytest.mark.parametrize("protocol", ["simple", "extended"])
def test_disconnect_during_an_unanswered_libpq_query_does_not_leak_results(
    single_pooler, protocol
):
    first = single_pooler.conn(application_name="unanswered-query")
    try:
        first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        query = b"SELECT pg_sleep(1), 'old-result'"
        if protocol == "simple":
            first.pgconn.send_query(query)
        else:
            first.pgconn.send_query_params(query, [])
        assert first.pgconn.flush() == 0
    finally:
        first.close()

    with single_pooler.conn(application_name="unanswered-query") as second:
        result = second.execute("SELECT pg_backend_pid(), 'new-result'").fetchall()

    assert len(result) == 1
    assert result[0][1] == "new-result"
    assert result[0][0] != first_pid


def test_disconnect_with_extended_exchange_without_sync_discards_backend(
    single_pooler,
):
    first = single_pooler.conn(application_name="unsynced-extended")
    try:
        first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        first.pgconn.enter_pipeline_mode()
        first.pgconn.send_prepare(b"abandoned_stmt", b"SELECT 879")
        assert first.pgconn.flush() == 0
    finally:
        first.close()

    with single_pooler.conn(application_name="unsynced-extended") as second:
        second_pid = second.execute("SELECT pg_backend_pid()").fetchone()[0]
        prepared = second.execute(
            "SELECT name FROM pg_prepared_statements WHERE name = %s",
            ("abandoned_stmt",),
        ).fetchall()

    assert second_pid != first_pid
    assert prepared == []


def test_disconnect_with_uncommitted_work_discards_the_backend(
    single_pooler,
):
    marker = 938271
    single_pooler.sql("DELETE FROM test_copy WHERE i = %s", (marker,))
    first = single_pooler.conn(application_name="open-transaction")
    try:
        first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        first.execute("BEGIN")
        first.execute("INSERT INTO test_copy VALUES (%s)", (marker,))
    finally:
        first.close()

    with single_pooler.conn(application_name="open-transaction") as second:
        second_pid, row_count = second.execute(
            "SELECT pg_backend_pid(), count(*) FROM test_copy WHERE i = %s",
            (marker,),
        ).fetchone()

    assert second_pid != first_pid
    assert row_count == 0


def test_disconnect_from_failed_transaction_discards_the_backend(single_pooler):
    first = single_pooler.conn(application_name="failed-transaction")
    try:
        first_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]
        first.execute("BEGIN")
        with pytest.raises(psycopg.errors.UndefinedTable):
            first.execute("SELECT * FROM table_that_does_not_exist")
    finally:
        first.close()

    with single_pooler.conn(application_name="failed-transaction") as second:
        second_pid = second.execute("SELECT pg_backend_pid()").fetchone()[0]
        assert second.execute("SELECT 5").fetchone() == (5,)

    assert second_pid != first_pid


def test_client_recovers_after_an_idle_backend_exits(single_pooler, postgres):
    application_name = "backend-exits-idle"
    with single_pooler.conn(application_name=application_name) as first:
        old_pid = first.execute("SELECT pg_backend_pid()").fetchone()[0]

    postgres.terminate_backend(old_pid)
    postgres.wait_backend_exit(old_pid)
    time.sleep(0.1)

    with single_pooler.conn(application_name=application_name) as second:
        new_pid = second.execute("SELECT pg_backend_pid()").fetchone()[0]

    assert new_pid != old_pid


def test_postgres_login_error_releases_the_only_pool_slot(single_pooler, postgres):
    application_name = "login-error-recovery"
    with postgres.admin() as admin:
        admin.execute(
            sql.SQL("ALTER ROLE {} NOLOGIN").format(sql.Identifier(single_pooler.user))
        )

    try:
        with pytest.raises(psycopg.OperationalError, match="not permitted to log in"):
            single_pooler.conn(application_name=application_name)
    finally:
        with postgres.admin() as admin:
            admin.execute(
                sql.SQL("ALTER ROLE {} LOGIN").format(
                    sql.Identifier(single_pooler.user)
                )
            )

    with single_pooler.conn(application_name=application_name) as recovered:
        assert recovered.execute("SELECT 9").fetchone() == (9,)
