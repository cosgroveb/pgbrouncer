import os
import signal
import time

import pytest
from psycopg.rows import dict_row


@pytest.mark.skipif(os.name == "nt", reason="Unix process signals are required")
@pytest.mark.parametrize("shutdown", ["sql", "sigint"])
def test_wait_for_servers_closes_idle_backend_and_waits_for_active_transaction(
    transaction_pooler, postgres, shutdown
):
    with transaction_pooler(pool_size=2, name=f"wait-for-servers-{shutdown}") as pooler:
        active = pooler.conn(autocommit=False)
        idle = pooler.conn()
        try:
            active.execute("BEGIN")
            active_pid = active.execute("SELECT pg_backend_pid()").fetchone()[0]
            idle_pid = idle.execute("SELECT pg_backend_pid()").fetchone()[0]
            assert active_pid != idle_pid

            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                with pooler.admin_conn(row_factory=dict_row) as admin:
                    servers = {
                        row["remote_pid"]: row for row in admin.execute("SHOW SERVERS")
                    }
                if (
                    servers.get(active_pid, {}).get("state") == "active"
                    and servers.get(idle_pid, {}).get("state") == "idle"
                ):
                    break
                time.sleep(0.02)
            else:
                pytest.fail("the pooler did not hold separate active and idle backends")

            if shutdown == "sql":
                with pooler.admin_conn() as admin:
                    admin.execute("SHUTDOWN WAIT_FOR_SERVERS")
            else:
                pooler.send_signal(signal.SIGINT)

            postgres.wait_backend_exit(idle_pid)
            assert pooler.process.poll() is None
            assert active.execute("SELECT pg_backend_pid()").fetchone() == (active_pid,)

            active.execute("COMMIT")
            assert pooler.process.wait(timeout=5) == 0
        finally:
            active.close()
            idle.close()
