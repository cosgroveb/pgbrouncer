import base64
import hashlib
import hmac
import os
import re
import socket
import struct
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest
from psycopg import sql

from conftest import APP_DATABASE, PostgresCluster


SCRAM_MECHANISM = b"SCRAM-SHA-256"
AUTH_SASL = 10
AUTH_SASL_CONTINUE = 11
PROTOCOL_VERSION = 196608


def _unique_user(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def _scram_verifier(password: str, salt: bytes, iterations: int) -> str:
    salted_password = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    client_key = hmac.new(salted_password, b"Client Key", hashlib.sha256).digest()
    server_key = hmac.new(salted_password, b"Server Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    encoded_salt = base64.b64encode(salt).decode()
    encoded_stored_key = base64.b64encode(stored_key).decode()
    encoded_server_key = base64.b64encode(server_key).decode()
    return (
        f"SCRAM-SHA-256${iterations}:{encoded_salt}"
        f"${encoded_stored_key}:{encoded_server_key}"
    )


def _create_scram_role(postgres: PostgresCluster, user: str, password: str) -> str:
    with postgres.admin() as admin:
        admin.execute("SET password_encryption = 'scram-sha-256'")
        admin.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(user)))
        admin.execute(
            sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                sql.Identifier(user), sql.Literal(password)
            )
        )
        verifier = admin.execute(
            "SELECT rolpassword FROM pg_authid WHERE rolname = %s", (user,)
        ).fetchone()[0]
    assert verifier.startswith("SCRAM-SHA-256$")
    return verifier


def _require_backend_scram(postgres: PostgresCluster, user: str) -> None:
    hba_path = postgres.data_dir / "pg_hba.conf"
    rule = f"host {APP_DATABASE} {user} 127.0.0.1/32 scram-sha-256\n"
    hba = hba_path.read_text()
    if rule not in hba:
        if hba and not hba.endswith("\n"):
            hba += "\n"
        hba_path.write_text(hba + rule)
    postgres.reload()
    with postgres.admin() as admin:
        errors = admin.execute(
            "SELECT count(*) FROM pg_hba_file_rules WHERE error IS NOT NULL"
        ).fetchone()[0]
    assert errors == 0


def _write_auth_file(path: Path, users: dict[str, str]) -> Path:
    path.write_text(
        "".join(f'"{user}" "{password}"\n' for user, password in users.items())
    )
    return path


@contextmanager
def _configured_pooler(
    transaction_pooler,
    *,
    auth_type: str,
    auth_file: Path,
    admin_user: str,
    backend_user: str,
    backend_password: str,
    fixed_backend_user: bool = True,
    auth_hba_file: Path | None = None,
    scram_iterations: int | None = None,
) -> Iterator[object]:
    settings: dict[str, str | int | bool] = {
        "auth_type": auth_type,
        "auth_file": auth_file,
        "admin_users": admin_user,
    }
    if fixed_backend_user:
        settings["password"] = backend_password
    if auth_hba_file is not None:
        settings["auth_hba_file"] = auth_hba_file
    if scram_iterations is not None:
        settings["scram_iterations"] = scram_iterations

    with transaction_pooler(
        database=APP_DATABASE,
        backend_database=APP_DATABASE,
        user=admin_user,
        backend_user=backend_user,
        force_backend_user=fixed_backend_user,
        settings=settings,
        wait_ready=False,
    ) as pooler:
        yield pooler


def _recv_exact(stream: socket.socket, length: int) -> bytes:
    data = bytearray()
    while len(data) < length:
        chunk = stream.recv(length - len(data))
        if not chunk:
            raise EOFError("pooler closed the startup connection")
        data.extend(chunk)
    return bytes(data)


def _recv_message(stream: socket.socket) -> tuple[bytes, bytes]:
    kind = _recv_exact(stream, 1)
    length = struct.unpack("!I", _recv_exact(stream, 4))[0]
    return kind, _recv_exact(stream, length - 4)


def _send_message(stream: socket.socket, kind: bytes, body: bytes) -> None:
    stream.sendall(kind + struct.pack("!I", len(body) + 4) + body)


def _send_startup(stream: socket.socket, user: str) -> None:
    params = (
        f"user\0{user}\0database\0{APP_DATABASE}\0"
        "application_name\0scram-iterations-test\0client_encoding\0UTF8\0\0"
    ).encode()
    startup = struct.pack("!I", PROTOCOL_VERSION) + params
    stream.sendall(struct.pack("!I", len(startup) + 4) + startup)


def _read_first_message(pooler, user: str) -> tuple[bytes, bytes]:
    with socket.create_connection((pooler.host, pooler.port), timeout=3) as stream:
        stream.settimeout(3)
        _send_startup(stream, user)
        return _recv_message(stream)


def _read_scram_server_first(pooler, user: str) -> tuple[int, str]:
    with socket.create_connection((pooler.host, pooler.port), timeout=3) as stream:
        stream.settimeout(3)
        _send_startup(stream, user)

        kind, body = _recv_message(stream)
        assert kind == b"R"
        auth_type = struct.unpack("!I", body[:4])[0]
        assert auth_type == AUTH_SASL
        assert SCRAM_MECHANISM + b"\0" in body[4:]

        nonce = base64.b64encode(os.urandom(18)).decode().rstrip("=")
        client_first = f"n,,n={user},r={nonce}".encode()
        initial = (
            SCRAM_MECHANISM
            + b"\0"
            + struct.pack("!I", len(client_first))
            + client_first
        )
        _send_message(stream, b"p", initial)

        kind, body = _recv_message(stream)
        assert kind == b"R"
        assert struct.unpack("!I", body[:4])[0] == AUTH_SASL_CONTINUE
        server_first = body[4:].decode()
        assert server_first.startswith(f"r={nonce}")
        return auth_type, server_first


def _server_first_iterations(server_first: str) -> int:
    return int(re.search(r"(?:^|,)i=(\d+)(?:,|$)", server_first).group(1))


def _server_first_salt(server_first: str) -> bytes:
    encoded_salt = re.search(r"(?:^|,)s=([^,]+)(?:,|$)", server_first).group(1)
    return base64.b64decode(encoded_salt)


def test_scram_iterations_apply_only_to_generated_secrets(
    transaction_pooler, tmp_path: Path
):
    generated_user = _unique_user("scram_generated")
    generated_auth_file = _write_auth_file(
        tmp_path / "generated-users.txt", {generated_user: "generated-password"}
    )
    with transaction_pooler(
        database=APP_DATABASE,
        user=generated_user,
        settings={
            "auth_type": "scram-sha-256",
            "auth_file": generated_auth_file,
            "admin_users": generated_user,
            "scram_iterations": 37,
        },
        wait_ready=False,
    ) as pooler:
        _, server_first = _read_scram_server_first(pooler, generated_user)
    assert _server_first_iterations(server_first) == 37

    verifier_user = _unique_user("scram_verifier")
    salt = b"a distinct verifier salt"
    verifier_iterations = 8123
    verifier = _scram_verifier("verifier-password", salt, verifier_iterations)
    verifier_auth_file = _write_auth_file(
        tmp_path / "verifier-users.txt", {verifier_user: verifier}
    )
    with transaction_pooler(
        database=APP_DATABASE,
        user=verifier_user,
        settings={
            "auth_type": "md5",
            "auth_file": verifier_auth_file,
            "admin_users": verifier_user,
            "scram_iterations": 37,
        },
        wait_ready=False,
    ) as pooler:
        auth_type, server_first = _read_scram_server_first(pooler, verifier_user)

    assert auth_type == AUTH_SASL
    assert _server_first_iterations(server_first) == verifier_iterations
    assert _server_first_salt(server_first) == salt


def test_md5_auth_automatically_uses_a_matching_scram_verifier(
    postgres: PostgresCluster, transaction_pooler, tmp_path: Path
):
    user = _unique_user("scram_passthrough")
    password = "matching-verifier-password"
    verifier = _create_scram_role(postgres, user, password)
    _require_backend_scram(postgres, user)
    auth_file = _write_auth_file(tmp_path / "users.txt", {user: verifier})

    with _configured_pooler(
        transaction_pooler,
        auth_type="md5",
        auth_file=auth_file,
        admin_user=user,
        backend_user=user,
        backend_password=verifier,
        fixed_backend_user=False,
        scram_iterations=37,
    ) as pooler:
        auth_type, server_first = _read_scram_server_first(pooler, user)
        assert auth_type == AUTH_SASL
        assert _server_first_iterations(server_first) == 4096

        with pooler.conn(user=user, password=password) as connection:
            assert connection.execute("SELECT 1").fetchone() == (1,)

        with pytest.raises(psycopg.OperationalError):
            pooler.conn(user=user, password="wrong-password")
        with pytest.raises(psycopg.OperationalError):
            pooler.conn(user=_unique_user("unknown"), password=password)

    with _configured_pooler(
        transaction_pooler,
        auth_type="md5",
        auth_file=auth_file,
        admin_user=user,
        backend_user=user,
        backend_password=verifier,
    ) as pooler:
        with pytest.raises(
            psycopg.OperationalError, match="server login failed: wrong password type"
        ):
            pooler.conn(user=user, password=password)


def test_scram_uses_different_frontend_and_backend_credentials(
    postgres: PostgresCluster, transaction_pooler, tmp_path: Path
):
    frontend_user = _unique_user("scram_frontend")
    frontend_password = "frontend-password"
    frontend_verifier = _create_scram_role(postgres, frontend_user, frontend_password)
    backend_user = _unique_user("scram_backend")
    backend_password = "different-backend-password"
    backend_verifier = _create_scram_role(postgres, backend_user, backend_password)
    _require_backend_scram(postgres, backend_user)
    assert frontend_password != backend_password
    assert frontend_verifier != backend_verifier
    frontend_salt = base64.b64decode(frontend_verifier.split("$")[1].split(":")[1])
    backend_salt = base64.b64decode(backend_verifier.split("$")[1].split(":")[1])
    assert frontend_salt != backend_salt
    auth_file = _write_auth_file(
        tmp_path / "users.txt", {frontend_user: frontend_verifier}
    )

    with _configured_pooler(
        transaction_pooler,
        auth_type="md5",
        auth_file=auth_file,
        admin_user=frontend_user,
        backend_user=backend_user,
        backend_password=backend_password,
    ) as pooler:
        with pooler.conn(user=frontend_user, password=frontend_password) as connection:
            assert connection.execute("SELECT 1").fetchone() == (1,)

        with pytest.raises(psycopg.OperationalError):
            pooler.conn(user=frontend_user, password="wrong-frontend-password")
        with pytest.raises(psycopg.OperationalError):
            pooler.conn(user=_unique_user("unknown"), password=frontend_password)


def test_set_auth_type_rejects_hba_without_rules(transaction_pooler):
    with transaction_pooler() as pooler, pooler.admin_conn() as admin:
        with pytest.raises(psycopg.Error, match="non-empty auth_hba_file"):
            admin.execute("SET auth_type = hba")
        assert pooler.sql("SELECT 1") == [(1,)]


def test_auth_hba_accepts_scram_and_md5_automatic_methods(
    postgres: PostgresCluster, transaction_pooler, tmp_path: Path
):
    plain_user = _unique_user("hba_scram")
    plain_password = "hba-plain-password"
    _create_scram_role(postgres, plain_user, plain_password)
    _require_backend_scram(postgres, plain_user)
    verifier_user = _unique_user("hba_md5")
    verifier_password = "hba-verifier-password"
    verifier = _create_scram_role(postgres, verifier_user, verifier_password)
    _require_backend_scram(postgres, verifier_user)
    auth_file = _write_auth_file(
        tmp_path / "users.txt",
        {plain_user: plain_password, verifier_user: verifier},
    )
    hba_file = tmp_path / "auth_hba.conf"

    hba_file.write_text(f"host all {plain_user} 127.0.0.1/32 scram-sha-256\n")
    with _configured_pooler(
        transaction_pooler,
        auth_type="hba",
        auth_file=auth_file,
        auth_hba_file=hba_file,
        admin_user=plain_user,
        backend_user=plain_user,
        backend_password=plain_password,
    ) as pooler:
        auth_type, _ = _read_scram_server_first(pooler, plain_user)
        assert auth_type == AUTH_SASL
        with pooler.conn(user=plain_user, password=plain_password) as connection:
            assert connection.execute("SELECT 1").fetchone() == (1,)

    hba_file.write_text(f"host all {verifier_user} 127.0.0.1/32 md5\n")
    with _configured_pooler(
        transaction_pooler,
        auth_type="hba",
        auth_file=auth_file,
        auth_hba_file=hba_file,
        admin_user=verifier_user,
        backend_user=verifier_user,
        backend_password=verifier,
        fixed_backend_user=False,
    ) as pooler:
        auth_type, _ = _read_scram_server_first(pooler, verifier_user)
        assert auth_type == AUTH_SASL
        with pooler.conn(user=verifier_user, password=verifier_password) as connection:
            assert connection.execute("SELECT 1").fetchone() == (1,)

    hba_file.write_text(
        f"host all {plain_user} 127.0.0.1/32 reject\n"
        f"host all {plain_user} 127.0.0.1/32 scram-sha-256\n"
    )
    with transaction_pooler(
        database=APP_DATABASE,
        user=plain_user,
        settings={
            "auth_type": "hba",
            "auth_file": auth_file,
            "auth_hba_file": hba_file,
            "admin_users": plain_user,
        },
        wait_ready=False,
    ) as pooler:
        kind, body = _read_first_message(pooler, plain_user)
        assert kind == b"E"
        assert b"C08P01\x00" in body
        assert b"Mlogin rejected\x00" in body


def test_scram_passwords_use_saslprep_for_frontend_and_backend(
    postgres: PostgresCluster, transaction_pooler, tmp_path: Path
):
    user = _unique_user("scram_saslprep")
    password = "north\u00a0star"
    _create_scram_role(postgres, user, password)
    _require_backend_scram(postgres, user)
    auth_file = _write_auth_file(tmp_path / "users.txt", {user: password})

    with _configured_pooler(
        transaction_pooler,
        auth_type="scram-sha-256",
        auth_file=auth_file,
        admin_user=user,
        backend_user=user,
        backend_password=password,
    ) as pooler:
        with pooler.conn(user=user, password=password) as connection:
            assert connection.execute("SELECT 1").fetchone() == (1,)
