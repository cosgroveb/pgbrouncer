import time
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import psycopg
from psycopg.rows import dict_row


def test_query_timeout_includes_time_waiting_for_backend(transaction_pooler):
    with transaction_pooler(
        pool_size=1,
        settings={"query_timeout": 1, "query_wait_timeout": 10},
    ) as pooler:
        with (
            pooler.conn() as holder,
            pooler.conn() as waiter,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            holder.execute("BEGIN")
            started = Event()

            def run_query() -> tuple[str | None, str | None] | None:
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

            try:
                outcome = query.result(timeout=3)
            finally:
                if not query.done():
                    waiter.cancel()
                holder.execute("COMMIT")

            assert outcome == ("08P01", "query timeout")


def test_query_timeout_deadline_survives_backend_assignment(transaction_pooler):
    query_timeout = 3
    execution_time = 2
    queue_wait = 1.5
    with transaction_pooler(
        pool_size=1,
        settings={
            "query_timeout": query_timeout,
            "query_wait_timeout": 10,
        },
    ) as pooler:
        with (
            pooler.conn() as holder,
            pooler.conn() as waiter,
            ThreadPoolExecutor(max_workers=1) as executor,
        ):
            holder.execute("BEGIN")
            started = Event()

            def run_query() -> tuple[str | None, str | None] | None:
                started.set()
                try:
                    waiter.execute(f"SELECT pg_sleep({execution_time})")
                except psycopg.Error as error:
                    return error.sqlstate, error.diag.message_primary
                return None

            query_started = time.monotonic()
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

            time.sleep(queue_wait)
            assert time.monotonic() - query_started < query_timeout
            holder.execute("COMMIT")
            outcome = query.result(timeout=4)

            assert outcome == ("08P01", "query timeout")
