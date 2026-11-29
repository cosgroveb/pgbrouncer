import time

import pytest
from psycopg import pq

LIBPQ_SUPPORTS_PIPELINING = pq.version() >= 140000


def test_copy_stdin_success_simple(single_pooler):
    with single_pooler.conn() as conn:
        pid = conn.execute("SELECT pg_backend_pid()").fetchone()[0]
        conn.pgconn.send_query(b"COPY test_copy(i) FROM STDIN")
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_data(b"1\n")
        conn.pgconn.put_copy_end()
        assert conn.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
        assert conn.pgconn.get_result() is None

    with single_pooler.conn() as next_client:
        assert next_client.execute("SELECT pg_backend_pid()").fetchone()[0] != pid


def test_copy_stdin_error_before_copy_done_simple(pooler):
    with pooler.conn() as conn:
        conn.pgconn.send_query(b"COPY test_copy(i) FROM STDIN")
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_data(b"\n")
        conn.pgconn.flush()
        time.sleep(1)
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_end()
        assert conn.pgconn.get_result().status == pq.ExecStatus.FATAL_ERROR
        assert conn.pgconn.get_result() is None


def test_copy_stdin_error_after_copy_done_simple(pooler):
    with pooler.conn() as conn:
        conn.pgconn.send_query(b"COPY test_copy(i) FROM STDIN")
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_data(b"\n")
        conn.pgconn.put_copy_end()
        assert conn.pgconn.get_result().status == pq.ExecStatus.FATAL_ERROR
        assert conn.pgconn.get_result() is None


def test_copy_stdout_simple(pooler):
    pooler.sql("TRUNCATE test_copy")
    pooler.sql("INSERT INTO test_copy VALUES (1), (2)")

    with pooler.conn() as conn:
        conn.pgconn.send_query(
            b"COPY (SELECT i FROM test_copy ORDER BY i) TO STDOUT (FORMAT TEXT)"
        )
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_OUT
        assert conn.pgconn.get_copy_data(0) == (2, b"1\n")
        assert conn.pgconn.get_copy_data(0) == (2, b"2\n")
        assert conn.pgconn.get_copy_data(0) == (-1, b"")
        assert conn.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
        assert conn.pgconn.get_result() is None


@pytest.mark.skipif(
    not LIBPQ_SUPPORTS_PIPELINING, reason="libpq pipeline API is unavailable"
)
def test_copy_stdin_success_extended(pooler):
    with pooler.conn() as conn:
        conn.pgconn.enter_pipeline_mode()
        conn.pgconn.send_query_params(b"COPY test_copy(i) FROM STDIN", [])
        conn.pgconn.pipeline_sync()
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_data(b"1\n")
        conn.pgconn.put_copy_end()
        conn.pgconn.pipeline_sync()
        assert conn.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        conn.pgconn.exit_pipeline_mode()


@pytest.mark.skipif(
    not LIBPQ_SUPPORTS_PIPELINING, reason="libpq pipeline API is unavailable"
)
def test_copy_stdin_error_before_copy_done_extended(pooler):
    with pooler.conn() as conn:
        conn.pgconn.enter_pipeline_mode()
        conn.pgconn.send_query_params(b"COPY test_copy(i) FROM STDIN", [])
        conn.pgconn.pipeline_sync()
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_data(b"\n")
        conn.pgconn.flush()
        time.sleep(1)
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_end()
        conn.pgconn.pipeline_sync()
        assert conn.pgconn.get_result().status == pq.ExecStatus.FATAL_ERROR
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        conn.pgconn.exit_pipeline_mode()


@pytest.mark.skipif(
    not LIBPQ_SUPPORTS_PIPELINING, reason="libpq pipeline API is unavailable"
)
def test_copy_stdin_error_after_copy_done_extended(pooler):
    with pooler.conn() as conn:
        conn.pgconn.enter_pipeline_mode()
        conn.pgconn.send_query_params(b"COPY test_copy(i) FROM STDIN", [])
        conn.pgconn.pipeline_sync()
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_IN
        conn.pgconn.put_copy_data(b"\n")
        conn.pgconn.put_copy_end()
        conn.pgconn.pipeline_sync()
        assert conn.pgconn.get_result().status == pq.ExecStatus.FATAL_ERROR
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        conn.pgconn.exit_pipeline_mode()


@pytest.mark.skipif(
    not LIBPQ_SUPPORTS_PIPELINING, reason="libpq pipeline API is unavailable"
)
def test_copy_stdout_extended(pooler):
    pooler.sql("TRUNCATE test_copy")
    pooler.sql("INSERT INTO test_copy VALUES (1), (2)")

    with pooler.conn() as conn:
        conn.pgconn.enter_pipeline_mode()
        conn.pgconn.send_query_params(
            b"COPY (SELECT i FROM test_copy ORDER BY i) TO STDOUT (FORMAT TEXT)", []
        )
        conn.pgconn.pipeline_sync()
        assert conn.pgconn.get_result().status == pq.ExecStatus.COPY_OUT
        assert conn.pgconn.get_copy_data(0) == (2, b"1\n")
        assert conn.pgconn.get_copy_data(0) == (2, b"2\n")
        assert conn.pgconn.get_copy_data(0) == (-1, b"")
        assert conn.pgconn.get_result().status == pq.ExecStatus.COMMAND_OK
        assert conn.pgconn.get_result() is None
        assert conn.pgconn.get_result().status == pq.ExecStatus.PIPELINE_SYNC
        conn.pgconn.exit_pipeline_mode()
