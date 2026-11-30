from concurrent.futures import ThreadPoolExecutor, TimeoutError

import psycopg
import pytest
from psycopg.rows import dict_row


@pytest.mark.parametrize("operation", ["RECONNECT", "RELOAD"])
def test_wait_close_tracks_only_obsolete_servers(transaction_pooler, operation):
    with transaction_pooler(
        database="app", backend_database="pooler_test", pool_size=2
    ) as pooler:
        config = pooler.config_path.read_text()
        app = next(line for line in config.splitlines() if line.startswith("app = "))
        config = config.replace(
            app, app + "\n" + app.replace("app = ", "reports = ", 1)
        )
        pooler.config_path.write_text(config)

        with pooler.admin_conn(row_factory=dict_row) as admin:
            admin.execute("RELOAD")
            with (
                pooler.conn() as old,
                pooler.conn(dbname="reports") as reports,
                pooler.admin_conn() as waiter,
                ThreadPoolExecutor(max_workers=1) as executor,
            ):
                old.execute("BEGIN")
                (old_pid,) = old.execute("SELECT pg_backend_pid()").fetchone()
                reports.execute("BEGIN")
                (reports_pid,) = reports.execute("SELECT pg_backend_pid()").fetchone()
                if operation == "RELOAD":
                    pooler.config_path.write_text(
                        config.replace(
                            app,
                            app
                            + " connect_query='SET pooler_test.generation TO updated'",
                        )
                    )
                    admin.execute("RELOAD")
                    generation = "updated"
                else:
                    admin.execute("RECONNECT app")
                    generation = None

                try:
                    servers = {
                        row["remote_pid"]: row for row in admin.execute("SHOW SERVERS")
                    }
                    assert servers[old_pid]["close_needed"] == 1
                    assert servers[reports_pid]["close_needed"] == 0
                    # A healthy active transaction on another route does not delay WAIT_CLOSE.
                    executor.submit(waiter.execute, "WAIT_CLOSE reports").result(
                        timeout=3
                    )
                    waiting = executor.submit(waiter.execute, "WAIT_CLOSE app")
                    with pytest.raises(TimeoutError):
                        waiting.result(timeout=0.1)

                    with pooler.conn() as new:
                        new.execute("BEGIN")
                        new_pid, marker = new.execute(
                            "SELECT pg_backend_pid(), current_setting('pooler_test.generation', true)"
                        ).fetchone()
                        assert new_pid != old_pid
                        assert marker == generation
                        assert old.execute(
                            "SELECT pg_backend_pid(), current_setting('pooler_test.generation', true)"
                        ).fetchone() == (old_pid, None)
                        old.execute("COMMIT")
                        # The second app transaction is still open, on the new generation.
                        waiting.result(timeout=3)
                        assert new.execute("SELECT pg_backend_pid()").fetchone() == (
                            new_pid,
                        )
                        new.execute("COMMIT")
                finally:
                    # Release both transactions even when an assertion fails with WAIT_CLOSE pending.
                    old.close()
                    reports.close()


def test_stats_users_can_inspect_but_only_admins_can_change_limits(
    transaction_pooler, tmp_path
):
    auth_file = tmp_path / "console-users.txt"
    auth_file.write_text('"operator" ""\n"observer" ""\n')
    settings = {"admin_users": "operator", "auth_file": str(auth_file)}
    with transaction_pooler(
        user="operator", settings=settings, wait_ready=False
    ) as pool:
        with pool.admin_conn() as admin:
            admin.execute("SET stats_users = 'other, observer'")
            with pool.conn(dbname="pgbouncer", user="observer") as stats:
                assert stats.execute("SHOW DATABASES").fetchall()
                for command in ("SET max_client_conn=0", "PAUSE", "RELOAD", "SHUTDOWN"):
                    with pytest.raises(psycopg.Error, match="admin access needed"):
                        stats.execute(command)
            admin.execute("SET stats_users = ''")
            with pytest.raises(psycopg.Error, match="not allowed"):
                pool.conn(dbname="pgbouncer", user="observer")
