import os
import signal
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
import pytest


@pytest.mark.skipif(os.name == "nt", reason="Unix sockets are required")
def test_unix_directory_symlink_handoff_keeps_old_instance_draining(
    transaction_pooler, admin_socket, postgres
):
    root = Path(admin_socket) / "rolling"
    root.mkdir()
    old_dir = root / "instance-old"
    new_dir = root / "instance-new"
    old_dir.mkdir()
    new_dir.mkdir()
    current_dir = root / "current"
    current_dir.symlink_to(old_dir, target_is_directory=True)

    with transaction_pooler(
        pool_size=2,
        unix_socket_dir=str(current_dir),
        name="unix-old",
    ) as old:
        old_socket = old_dir / f".s.PGSQL.{old.port}"
        old_app = old.conn(autocommit=False)
        cancel_app = old.conn(host=str(old_dir))
        try:
            old_app.execute("BEGIN")
            old_backend_pid = old_app.execute("SELECT pg_backend_pid()").fetchone()[0]

            next_dir = root / "current.next"
            next_dir.symlink_to(new_dir, target_is_directory=True)
            os.replace(next_dir, current_dir)

            with transaction_pooler(
                pool_size=1,
                unix_socket_dir=str(current_dir),
                listen_port=old.port,
                name="unix-new",
            ) as new:
                new_socket = new_dir / f".s.PGSQL.{old.port}"
                assert old_socket.exists()
                assert new_socket.exists()
                assert current_dir.resolve() == new_dir.resolve()

                with new.conn() as new_app:
                    new_backend_pid = new_app.execute(
                        "SELECT pg_backend_pid()"
                    ).fetchone()[0]
                assert new_backend_pid != old_backend_pid

                old.send_signal(signal.SIGTERM)
                deadline = time.monotonic() + 5
                shutdown_line = "shutting down: waiting for connections to end"
                while time.monotonic() < deadline:
                    if old.process.poll() is not None:
                        pytest.fail(
                            "old daemon exited before its client disconnected:\n"
                            + old.log_path.read_text()
                        )
                    if shutdown_line in old.log_path.read_text():
                        break
                    time.sleep(0.02)
                else:
                    pytest.fail(
                        "old daemon did not enter client drain:\n"
                        + old.log_path.read_text()
                    )

                assert old_socket.exists()
                with pytest.raises(
                    psycopg.OperationalError, match="server shutting down"
                ):
                    with old.conn(host=str(old_dir)) as rejected_app:
                        rejected_app.execute("SELECT 1")
                assert old_app.execute("SELECT 1").fetchone() == (1,)

                with ThreadPoolExecutor(max_workers=1) as executor:
                    pending_query = executor.submit(
                        cancel_app.execute, "SELECT pg_sleep(30)"
                    )
                    active_pid = None
                    deadline = time.monotonic() + 5
                    try:
                        while time.monotonic() < deadline:
                            with postgres.admin() as backend_admin:
                                active_pid = backend_admin.execute(
                                    "SELECT pid FROM pg_stat_activity "
                                    "WHERE datname = %s AND usename = %s "
                                    "AND application_name = %s AND state = 'active' "
                                    "AND query = 'SELECT pg_sleep(30)'",
                                    (
                                        old.database,
                                        old.user,
                                        old.application_name,
                                    ),
                                ).fetchone()
                            if active_pid:
                                active_pid = active_pid[0]
                                break
                            time.sleep(0.02)
                        else:
                            pytest.fail("backend did not start the cancellable query")

                        cancel_app.cancel()
                        with pytest.raises(psycopg.errors.QueryCanceled):
                            pending_query.result(timeout=5)
                    finally:
                        if not pending_query.done():
                            with postgres.admin() as backend_admin:
                                if active_pid is None:
                                    backend_admin.execute(
                                        "SELECT pg_cancel_backend(pid) "
                                        "FROM pg_stat_activity "
                                        "WHERE datname = %s AND usename = %s "
                                        "AND query = 'SELECT pg_sleep(30)'",
                                        (old.database, old.user),
                                    )
                                else:
                                    backend_admin.execute(
                                        "SELECT pg_cancel_backend(%s)",
                                        (active_pid,),
                                    )
                            cancel_app.close()
                            try:
                                pending_query.result(timeout=5)
                            except Exception:
                                pass
                cancel_app.close()
                with old.admin_conn(host=str(old_dir)) as old_admin:
                    assert old_admin.execute("SHOW POOLS").fetchall()

                old_app.close()
                assert old.process.wait(timeout=5) == 0
                assert not old_socket.exists()
                assert new_socket.exists()

                with new.conn() as new_app:
                    assert new_app.execute("SELECT 1").fetchone() == (1,)
        finally:
            cancel_app.close()
            old_app.close()
