import concurrent.futures
import socket
import struct
import threading
import time

import psycopg
import pytest
from psycopg.rows import dict_row


def _startup_packet(user: str, database: str) -> bytes:
    parameters = (
        b"user\0" + user.encode() + b"\0database\0" + database.encode() + b"\0\0"
    )
    body = struct.pack("!I", 196608) + parameters
    return struct.pack("!I", len(body) + 4) + body


def _recv_exact(client: socket.socket, size: int) -> bytes:
    data = bytearray()
    while len(data) < size:
        chunk = client.recv(size - len(data))
        if not chunk:
            raise EOFError("pooler closed the connection before the frame completed")
        data.extend(chunk)
    return bytes(data)


def _recv_message(client: socket.socket) -> tuple[bytes, bytes]:
    kind = _recv_exact(client, 1)
    length = struct.unpack("!I", _recv_exact(client, 4))[0]
    return kind, _recv_exact(client, length - 4)


def _database_line(config: str, database: str) -> tuple[list[str], int]:
    lines = config.splitlines()
    in_databases = False
    for index, line in enumerate(lines):
        if line.strip() == "[databases]":
            in_databases = True
            continue
        if line.startswith("["):
            in_databases = False
        if in_databases and line.split("=", 1)[0].strip() == database:
            return lines, index
    raise AssertionError(f"no database entry for {database}")


def _set_database_limit(pooler, value: int) -> None:
    lines, index = _database_line(pooler.config_path.read_text(), pooler.database)
    settings = [
        setting
        for setting in lines[index].split()
        if not setting.startswith("max_db_client_connections=")
    ]
    lines[index] = f"{' '.join(settings)} max_db_client_connections={value}"
    pooler.config_path.write_text("\n".join(lines) + "\n")
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


def _set_user_limit(pooler, user: str, value: int) -> None:
    config = pooler.config_path.read_text().rstrip()
    if "[users]" in config:
        config = config[: config.index("[users]")].rstrip()
    pooler.config_path.write_text(
        f"{config}\n\n[users]\n{user} = max_user_client_connections={value}\n"
    )
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


def _user_row(admin, user: str):
    return next(
        row for row in admin.execute("SHOW USERS").fetchall() if row["name"] == user
    )


def _connect_after_limit_release(connect, limit_name: str):
    deadline = time.monotonic() + 2
    while True:
        try:
            return connect()
        except psycopg.OperationalError as error:
            if limit_name not in str(error) or time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def _add_database_alias(pooler, database: str) -> None:
    lines, index = _database_line(pooler.config_path.read_text(), pooler.database)
    route = lines[index].split("=", 1)[1].strip()
    lines.insert(index + 1, f"{database} = {route}")
    pooler.config_path.write_text("\n".join(lines) + "\n")
    with pooler.admin_conn() as admin:
        admin.execute("RELOAD")


def test_zero_global_cap_rejects_data_clients_but_keeps_admin_available(
    transaction_pooler,
):
    with transaction_pooler(
        settings={"max_client_conn": 0}, wait_ready=False
    ) as pooler:
        with pooler.admin_conn() as admin:
            assert admin.execute("SHOW VERSION").fetchone()

        with pytest.raises(psycopg.OperationalError, match="max_client_conn"):
            pooler.conn()


def test_admin_session_bypasses_caps_but_occupies_global_capacity(transaction_pooler):
    with transaction_pooler(
        settings={
            "max_client_conn": 2,
        }
    ) as pooler:
        with pooler.conn():
            with pooler.admin_conn(row_factory=dict_row) as admin:
                assert admin.execute("SHOW VERSION").fetchone()
                with pytest.raises(psycopg.OperationalError, match="max_client_conn"):
                    pooler.conn()

            with pooler.conn() as next_client:
                assert next_client.execute("SELECT 1").fetchone() == (1,)


def test_admin_console_bypasses_database_and_user_caps(transaction_pooler):
    with transaction_pooler(
        settings={
            "max_db_client_connections": 1,
            "max_user_client_connections": 1,
        }
    ) as pooler:
        with pooler.conn():
            with pooler.admin_conn(row_factory=dict_row) as admin:
                assert admin.execute("SHOW VERSION").fetchone()
                assert _user_row(admin, pooler.user)["current_client_connections"] == 2
                admin_database = next(
                    row
                    for row in admin.execute("SHOW DATABASES").fetchall()
                    if row["name"] == "pgbouncer"
                )
                assert admin_database["current_client_connections"] == 1

            with pytest.raises(
                psycopg.OperationalError, match="max_db_client_connections"
            ):
                pooler.conn()


def test_stats_only_console_users_obey_database_client_cap(
    transaction_pooler, tmp_path
):
    auth_file = tmp_path / "console-users.txt"
    auth_file.write_text('"operator" ""\n"observer" ""\n"pooler_test" ""\n')
    with transaction_pooler(
        user="operator",
        backend_user="pooler_test",
        settings={
            "auth_file": auth_file,
            "admin_users": "operator",
            "stats_users": "observer",
            "max_db_client_connections": 1,
        },
    ) as pooler:
        first = pooler.conn(dbname="pgbouncer", user="observer")
        try:
            with pytest.raises(
                psycopg.OperationalError, match="max_db_client_connections"
            ):
                pooler.conn(dbname="pgbouncer", user="observer")
        finally:
            first.close()


def test_stats_only_console_users_obey_user_client_cap(transaction_pooler, tmp_path):
    auth_file = tmp_path / "console-users.txt"
    auth_file.write_text('"operator" ""\n"observer" ""\n"pooler_test" ""\n')
    with transaction_pooler(
        user="operator",
        backend_user="pooler_test",
        settings={
            "auth_file": auth_file,
            "admin_users": "operator",
            "stats_users": "observer",
            "max_user_client_connections": 1,
        },
    ) as pooler:
        first = pooler.conn(dbname="pgbouncer", user="observer")
        try:
            with pytest.raises(
                psycopg.OperationalError, match="max_user_client_connections"
            ):
                pooler.conn(dbname="pgbouncer", user="observer")
        finally:
            first.close()


@pytest.mark.parametrize(
    ("limit_name", "limit_message"),
    [
        ("max_db_client_connections", "max_db_client_connections"),
        ("max_user_client_connections", "max_user_client_connections"),
    ],
)
def test_pending_stats_only_console_login_reserves_scoped_capacity(
    transaction_pooler, tmp_path, limit_name, limit_message
):
    auth_file = tmp_path / "console-users.txt"
    auth_file.write_text(
        '"operator" "operator-secret"\n'
        '"observer" "observer-secret"\n'
        '"pooler_test" "backend-secret"\n'
    )
    with transaction_pooler(
        user="operator",
        backend_user="pooler_test",
        settings={
            "auth_file": auth_file,
            "auth_type": "plain",
            "admin_users": "operator",
            "stats_users": "observer",
            limit_name: 1,
        },
        wait_ready=False,
    ) as pooler:
        deadline = time.monotonic() + 5
        while True:
            try:
                pending = socket.create_connection(
                    (pooler.host, pooler.port), timeout=0.2
                )
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)

        pending.settimeout(3)
        try:
            pending.sendall(_startup_packet("observer", "pgbouncer"))
            kind, body = _recv_message(pending)
            assert kind == b"R"
            assert body == struct.pack("!I", 3)

            with pytest.raises(psycopg.OperationalError, match=limit_message):
                psycopg.connect(
                    host=pooler.host,
                    port=pooler.port,
                    dbname="pgbouncer",
                    user="observer",
                    password="observer-secret",
                    connect_timeout=3,
                )
        finally:
            pending.close()

        with psycopg.connect(
            host=pooler.host,
            port=pooler.port,
            dbname="pgbouncer",
            user="observer",
            password="observer-secret",
            autocommit=True,
            connect_timeout=3,
        ) as stats:
            assert stats.execute("SHOW VERSION").fetchone()


def test_silent_accepted_socket_uses_global_client_capacity(transaction_pooler):
    with transaction_pooler(
        settings={"max_client_conn": 1, "tcp_defer_accept": 0}, wait_ready=False
    ) as pooler:
        pooler.wait_ready()
        silent = socket.create_connection((pooler.host, pooler.port), timeout=3)
        try:
            time.sleep(0.05)
            with pytest.raises(psycopg.OperationalError, match="max_client_conn"):
                pooler.conn()
        finally:
            silent.close()

        deadline = time.monotonic() + 2
        while True:
            try:
                with pooler.conn() as client:
                    assert client.execute("SELECT 1").fetchone() == (1,)
                break
            except psycopg.OperationalError as error:
                if "max_client_conn" not in str(error) or time.monotonic() >= deadline:
                    raise
                time.sleep(0.02)


def test_concurrent_global_admissions_allow_one_client(transaction_pooler):
    with transaction_pooler(
        settings={"max_client_conn": 1, "tcp_defer_accept": 0}
    ) as pooler:
        start = threading.Barrier(2)
        release = threading.Event()
        lock = threading.Lock()
        completed = 0

        def connect_client() -> tuple[bool, str | None]:
            nonlocal completed
            start.wait(timeout=3)
            connection = None
            try:
                connection = psycopg.connect(
                    host=pooler.host,
                    port=pooler.port,
                    dbname=pooler.database,
                    user=pooler.user,
                    connect_timeout=3,
                )
            except psycopg.OperationalError as error:
                failure = str(error)
            else:
                failure = None
            with lock:
                completed += 1
                if completed == 2:
                    release.set()
            if connection is None:
                return False, failure
            try:
                if not release.wait(timeout=5):
                    raise TimeoutError("both connection attempts did not finish")
                return True, None
            finally:
                connection.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: connect_client(), range(2)))

        assert sum(connected for connected, _ in results) == 1
        assert all(error is None or "max_client_conn" in error for _, error in results)


def test_database_cap_reports_current_clients_and_releases_on_disconnect(
    transaction_pooler,
):
    with transaction_pooler(settings={"max_db_client_connections": 1}) as pooler:
        first = pooler.conn()
        try:
            with pooler.admin_conn(row_factory=dict_row) as admin:
                row = next(
                    row
                    for row in admin.execute("SHOW DATABASES").fetchall()
                    if row["name"] == pooler.database
                )
                assert row["max_client_connections"] == 1
                assert row["current_client_connections"] == 1

            with pytest.raises(
                psycopg.OperationalError, match="max_db_client_connections"
            ):
                pooler.conn()
        finally:
            first.close()

        with _connect_after_limit_release(
            pooler.conn, "max_db_client_connections"
        ) as next_client:
            assert next_client.execute("SELECT 1").fetchone() == (1,)


def test_database_cap_applies_across_login_users(transaction_pooler, tmp_path):
    auth_file = tmp_path / "users.txt"
    auth_file.write_text('"pooler_test" ""\n"alice" ""\n"bob" ""\n')
    with transaction_pooler(
        settings={
            "auth_file": auth_file,
            "max_db_client_connections": 1,
        }
    ) as pooler:
        with pooler.conn(user="alice"):
            with pytest.raises(
                psycopg.OperationalError, match="max_db_client_connections"
            ):
                pooler.conn(user="bob")


def test_database_zero_override_falls_back_after_reload_and_keeps_existing_clients(
    transaction_pooler,
):
    with transaction_pooler(settings={"max_db_client_connections": 1}) as pooler:
        _set_database_limit(pooler, 2)
        first = pooler.conn()
        second = pooler.conn()
        try:
            with pooler.admin_conn(row_factory=dict_row) as admin:
                row = next(
                    row
                    for row in admin.execute("SHOW DATABASES").fetchall()
                    if row["name"] == pooler.database
                )
                assert row["max_client_connections"] == 2
                assert row["current_client_connections"] == 2

            _set_database_limit(pooler, 0)
            assert first.execute("SELECT 1").fetchone() == (1,)
            assert second.execute("SELECT 1").fetchone() == (1,)
            with pytest.raises(
                psycopg.OperationalError, match="max_db_client_connections"
            ):
                pooler.conn()
        finally:
            first.close()
            second.close()

        with _connect_after_limit_release(
            pooler.conn, "max_db_client_connections"
        ) as next_client:
            assert next_client.execute("SELECT 1").fetchone() == (1,)


def test_user_overrides_use_login_identity_on_forced_user_routes(
    transaction_pooler, tmp_path
):
    auth_file = tmp_path / "users.txt"
    auth_file.write_text('"pooler_test" ""\n"alice" ""\n"bob" ""\n')
    with transaction_pooler(
        settings={
            "auth_file": auth_file,
            "max_user_client_connections": 1,
        }
    ) as pooler:
        _set_user_limit(pooler, "alice", 2)
        alice_one = pooler.conn(user="alice")
        alice_two = pooler.conn(user="alice")
        try:
            with pooler.admin_conn(row_factory=dict_row) as admin:
                alice = _user_row(admin, "alice")
                assert alice["max_user_client_connections"] == 2
                assert alice["current_client_connections"] == 2

            with pytest.raises(
                psycopg.OperationalError, match="max_user_client_connections"
            ):
                pooler.conn(user="alice")

            with pooler.conn(user="bob") as bob:
                assert bob.execute("SELECT current_user").fetchone() == ("pooler_test",)

            _set_user_limit(pooler, "alice", 0)
            assert alice_one.execute("SELECT 1").fetchone() == (1,)
            with pooler.admin_conn(row_factory=dict_row) as admin:
                alice = _user_row(admin, "alice")
                assert alice["max_user_client_connections"] == 1
                assert alice["current_client_connections"] == 2
            with pytest.raises(
                psycopg.OperationalError, match="max_user_client_connections"
            ):
                pooler.conn(user="alice")
        finally:
            alice_one.close()
            alice_two.close()

        with _connect_after_limit_release(
            lambda: pooler.conn(user="alice"), "max_user_client_connections"
        ) as next_alice:
            assert next_alice.execute("SELECT 1").fetchone() == (1,)


def test_user_cap_applies_across_logical_databases(transaction_pooler, tmp_path):
    auth_file = tmp_path / "users.txt"
    auth_file.write_text('"pooler_test" ""\n"alice" ""\n')
    with transaction_pooler(
        settings={
            "auth_file": auth_file,
            "max_user_client_connections": 1,
        }
    ) as pooler:
        _add_database_alias(pooler, "other")
        with pooler.conn(user="alice"):
            with pytest.raises(
                psycopg.OperationalError, match="max_user_client_connections"
            ):
                pooler.conn(dbname="other", user="alice")


def test_pending_password_login_reserves_user_and_database_capacity(
    transaction_pooler, tmp_path
):
    auth_file = tmp_path / "users.txt"
    auth_file.write_text('"pooler_test" "admin-secret"\n"alice" "alice-secret"\n')
    with transaction_pooler(
        settings={
            "auth_file": auth_file,
            "auth_type": "plain",
            "max_db_client_connections": 1,
            "max_user_client_connections": 1,
        },
        wait_ready=False,
    ) as pooler:
        pending = socket.create_connection((pooler.host, pooler.port), timeout=3)
        try:
            pending.sendall(_startup_packet("alice", pooler.database))
            kind, body = _recv_message(pending)
            assert kind == b"R"
            assert body == struct.pack("!I", 3)

            with pooler.admin_conn(
                password="admin-secret", row_factory=dict_row
            ) as admin:
                alice = _user_row(admin, "alice")
                assert alice["current_client_connections"] == 1
                database = next(
                    row
                    for row in admin.execute("SHOW DATABASES").fetchall()
                    if row["name"] == pooler.database
                )
                assert database["current_client_connections"] == 1

            with pytest.raises(
                psycopg.OperationalError, match="max_db_client_connections"
            ):
                psycopg.connect(
                    host=pooler.host,
                    port=pooler.port,
                    dbname=pooler.database,
                    user="alice",
                    password="alice-secret",
                    connect_timeout=3,
                )
        finally:
            pending.close()

        with psycopg.connect(
            host=pooler.host,
            port=pooler.port,
            dbname=pooler.database,
            user="alice",
            password="alice-secret",
            connect_timeout=3,
        ) as client:
            assert client.execute("SELECT 1").fetchone() == (1,)
