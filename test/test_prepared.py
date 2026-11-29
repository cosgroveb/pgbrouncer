import psycopg
import pytest
from psycopg import pq

PKT_BUF_SIZE = 4096
LIBPQ_SUPPORTS_PIPELINING = pq.version() >= 140000


def test_prepared_parameter_bind(pooler):
    with pooler.cur() as cursor:
        assert cursor.execute("SELECT %s::integer", (17,), prepare=True).fetchone() == (
            17,
        )
        assert cursor.execute("SELECT %s::integer", (23,)).fetchone() == (23,)


def test_bind_larger_than_packet_buffer(pooler):
    long_string = "1" * PKT_BUF_SIZE * 10
    prepared_query = "SELECT %s::text"
    with pooler.cur() as cursor:
        result = cursor.execute(
            prepared_query, params=(long_string,), prepare=True
        ).fetchone()[0]
        assert result == long_string


def test_bind_larger_than_packet_buffer_but_smaller_than_four_times(pooler):
    long_string = "1" * PKT_BUF_SIZE * 2
    prepared_query = "SELECT %s::text"
    with pooler.cur() as cursor:
        result = cursor.execute(
            prepared_query, params=(long_string,), prepare=True
        ).fetchone()[0]
        assert result == long_string


def test_prepared_failed_prepare(pooler):
    with pooler.cur() as cursor:
        with pytest.raises(psycopg.errors.UndefinedTable):
            cursor.execute("SELECT * FROM doesnotexistyet", prepare=True)
        cursor.execute("CREATE TEMP TABLE doesnotexistyet (a integer)")
        cursor.execute("SELECT * FROM doesnotexistyet", prepare=True)
        cursor.execute("DROP TABLE doesnotexistyet")


@pytest.mark.skipif(
    not LIBPQ_SUPPORTS_PIPELINING, reason="libpq pipeline API is unavailable"
)
def test_prepared_statement_pipeline(pooler):
    prepared_query = "SELECT 1"
    with pooler.cur() as cursor:
        result = cursor.execute(prepared_query, prepare=True).fetchone()[0]
        assert result == 1

    with pooler.conn() as conn, conn.pipeline():
        cursors = [conn.cursor() for _ in range(4)]
        cursors[0].execute("SELECT 2", prepare=True)
        cursors[1].execute(prepared_query, prepare=True)
        cursors[2].execute("SELECT 3")
        cursors[3].execute(prepared_query, prepare=True)
        assert cursors[0].fetchall() == [(2,)]
        assert cursors[1].fetchall() == [(1,)]
        assert cursors[2].fetchall() == [(3,)]
        assert cursors[3].fetchall() == [(1,)]

    with pooler.conn() as conn, conn.pipeline():
        cursors = [conn.cursor() for _ in range(4)]
        cursors[0].execute("SELECT 2", prepare=True)
        cursors[1].execute(prepared_query, prepare=True)
        cursors[2].execute("SELECT 3")
        cursors[3].execute(prepared_query, prepare=True)
        assert cursors[0].fetchall() == [(2,)]
        assert cursors[1].fetchall() == [(1,)]
        assert cursors[2].fetchall() == [(3,)]
        assert cursors[3].fetchall() == [(1,)]
