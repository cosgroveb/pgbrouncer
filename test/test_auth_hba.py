from pathlib import Path

import psycopg
import pytest


APP_USER = "pooler_test"


def test_filesystem_hba_reload_changes_trust_access(
    transaction_pooler, admin_socket: str, tmp_path: Path
):
    auth_file = tmp_path / "users.txt"
    auth_file.write_text('"pooler_test" ""\n"replacement_user" ""\n')
    hba_file = tmp_path / "auth_hba.conf"
    hba_file.write_text(
        "local app pooler_test trust\nlocal pgbouncer pooler_test trust\n"
    )

    with transaction_pooler(
        database="app",
        backend_database="pooler_test",
        unix_socket_dir=admin_socket,
        settings={
            "auth_type": "hba",
            "auth_file": auth_file,
            "auth_hba_file": hba_file,
            "admin_users": APP_USER,
        },
    ) as pooler:
        with pooler.conn() as connection:
            assert connection.execute("SELECT 1").fetchone() == (1,)

        with pooler.admin_conn() as admin:
            hba_file.write_text(
                "local app replacement_user trust\nlocal pgbouncer pooler_test trust\n"
            )
            admin.execute("RELOAD")

            with pytest.raises(psycopg.OperationalError):
                pooler.conn(user=APP_USER)

            with pooler.conn(user="replacement_user") as connection:
                assert connection.execute("SELECT 1").fetchone() == (1,)
