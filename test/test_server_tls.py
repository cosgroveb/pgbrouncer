import os
import signal
import socket
import subprocess
import time
from contextlib import contextmanager
from pathlib import Path

import psycopg
import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[1]
APP_DATABASE = "pooler_test"
APP_USER = "pooler_test"


def _ephemeral_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


class PoolerProcess:
    def __init__(
        self,
        postgres,
        root: Path,
        *,
        host: str,
        mode: str,
        protocols: str | None = None,
        ciphers: str | None = None,
        ciphers13: str | None = None,
        ca_file=None,
        cert_file=None,
        key_file=None,
    ):
        binary = Path(
            os.environ.get("PGBROUNCER_BIN", PROJECT_ROOT / "target/debug/pgbrouncer")
        ).resolve()
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise FileNotFoundError(
                f"pooler executable is missing or not runnable: {binary}"
            )

        self.postgres = postgres
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.host = host
        self.mode = mode
        self.protocols = protocols
        self.ciphers = ciphers
        self.ciphers13 = ciphers13
        self.ca_file = ca_file
        self.cert_file = cert_file
        self.key_file = key_file
        self.port = _ephemeral_port()
        self.config_path = root / "pooler.ini"
        self.auth_path = root / "userlist.txt"
        self.log_path = root / "pooler.log"
        self.auth_path.write_text(f'"{APP_USER}" "test-password"\n')
        self._write_config()
        self._log = self.log_path.open("wb", buffering=0)
        self.process = subprocess.Popen(
            [str(binary), str(self.config_path)],
            cwd=PROJECT_ROOT,
            stdout=self._log,
            stderr=subprocess.STDOUT,
        )
        try:
            self._wait_for_listener()
        except BaseException:
            self.close()
            raise

    def _write_config(self) -> None:
        options = [
            "listen_addr = 127.0.0.1",
            f"listen_port = {self.port}",
            "pool_mode = transaction",
            "default_pool_size = 2",
            "auth_type = trust",
            f"auth_file = {self.auth_path}",
            f"server_tls_sslmode = {self.mode}",
        ]
        if self.protocols is not None:
            options.append(f"server_tls_protocols = {self.protocols}")
        if self.ciphers is not None:
            options.append(f"server_tls_ciphers = {self.ciphers}")
        if self.ciphers13 is not None:
            options.append(f"server_tls13_ciphers = {self.ciphers13}")
        if self.ca_file is not None:
            options.append(f"server_tls_ca_file = {self.ca_file}")
        if self.cert_file is not None:
            options.append(f"server_tls_cert_file = {self.cert_file}")
        if self.key_file is not None:
            options.append(f"server_tls_key_file = {self.key_file}")
        self.config_path.write_text(
            "[pgbouncer]\n"
            + "\n".join(options)
            + "\n\n[databases]\n"
            + f"{APP_DATABASE} = host={self.host} port={self.postgres.port} "
            + f"dbname={APP_DATABASE} user={APP_USER} pool_mode=transaction\n"
        )

    def _wait_for_listener(self) -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            exit_code = self.process.poll()
            if exit_code is not None:
                raise RuntimeError(
                    f"pooler exited with status {exit_code}:\n{self.log_path.read_text()}"
                )
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise TimeoutError(f"pooler did not listen:\n{self.log_path.read_text()}")

    def reload(self, *, mode: str, protocols: str | None = None, ca_file=None) -> None:
        self.mode = mode
        self.protocols = protocols
        self.ca_file = ca_file
        self._write_config()
        previous_length = self.log_path.stat().st_size
        self.process.send_signal(signal.SIGHUP)
        self._wait_for_log("configuration reloaded", previous_length)

    def _wait_for_log(self, text: str, previous_length: int) -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(
                    f"pooler exited with status {self.process.returncode}:\n"
                    f"{self.log_path.read_text()}"
                )
            log = self.log_path.read_bytes()[previous_length:].decode(
                "utf-8", errors="replace"
            )
            if text in log:
                return
            time.sleep(0.05)
        raise TimeoutError(f"pooler did not log {text!r}:\n{self.log_path.read_text()}")

    def query_ssl(self) -> tuple[int, bool]:
        with psycopg.connect(
            host="127.0.0.1",
            port=self.port,
            dbname=APP_DATABASE,
            user=APP_USER,
            sslmode="disable",
            gssencmode="disable",
            connect_timeout=3,
            autocommit=True,
        ) as conn:
            return conn.execute(
                "SELECT pg_backend_pid(), ssl FROM pg_stat_ssl "
                "WHERE pid = pg_backend_pid()"
            ).fetchone()

    def query_tls_version(self) -> str | None:
        with psycopg.connect(
            host="127.0.0.1",
            port=self.port,
            dbname=APP_DATABASE,
            user=APP_USER,
            sslmode="disable",
            gssencmode="disable",
            connect_timeout=3,
            autocommit=True,
        ) as conn:
            return conn.execute(
                "SELECT version FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
            ).fetchone()[0]

    def query_tls_cipher(self) -> str | None:
        with psycopg.connect(
            host="127.0.0.1",
            port=self.port,
            dbname=APP_DATABASE,
            user=APP_USER,
            sslmode="disable",
            gssencmode="disable",
            connect_timeout=3,
            autocommit=True,
        ) as conn:
            return conn.execute(
                "SELECT cipher FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
            ).fetchone()[0]

    def close(self) -> None:
        if self.process.poll() is None:
            try:
                self.process.terminate()
            except ProcessLookupError:
                pass
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=5)
        self._log.close()


@contextmanager
def _pooler(
    postgres,
    root: Path,
    *,
    host: str,
    mode: str,
    protocols: str | None = None,
    ciphers: str | None = None,
    ciphers13: str | None = None,
    ca_file=None,
    cert_file=None,
    key_file=None,
):
    instance = PoolerProcess(
        postgres,
        root,
        host=host,
        mode=mode,
        protocols=protocols,
        ciphers=ciphers,
        ciphers13=ciphers13,
        ca_file=ca_file,
        cert_file=cert_file,
        key_file=key_file,
    )
    try:
        yield instance
    finally:
        instance.close()


def test_server_tls_modes_accept_tls_and_check_certificates(postgres_tls, tmp_path):
    for mode in ("allow", "prefer", "require", "verify-ca", "verify-full"):
        with _pooler(
            postgres_tls,
            tmp_path / mode,
            host="localhost",
            mode=mode,
            ca_file=postgres_tls.ca_file,
        ) as pooler:
            assert pooler.query_ssl()[1] is True


def test_verify_ca_does_not_check_hostname(postgres_tls, tmp_path):
    with _pooler(
        postgres_tls,
        tmp_path,
        host="127.0.0.1",
        mode="verify-ca",
        ca_file=postgres_tls.ca_file,
    ) as pooler:
        assert pooler.query_ssl()[1] is True


def test_server_tls_client_certificate_and_key_are_loaded(postgres_tls, tmp_path):
    with _pooler(
        postgres_tls,
        tmp_path,
        host="localhost",
        mode="verify-full",
        ca_file=postgres_tls.ca_file,
        cert_file=postgres_tls.client_cert_file,
        key_file=postgres_tls.client_key_file,
    ) as pooler:
        assert pooler.query_ssl()[1] is True


@pytest.mark.parametrize(
    ("host", "mode", "ca_attr"),
    [
        ("localhost", "verify-ca", "wrong_ca_file"),
        ("127.0.0.1", "verify-full", "ca_file"),
    ],
)
def test_verification_modes_fail_closed(postgres_tls, tmp_path, host, mode, ca_attr):
    ca_file = getattr(postgres_tls, ca_attr)
    with _pooler(
        postgres_tls,
        tmp_path,
        host=host,
        mode=mode,
        ca_file=ca_file,
    ) as pooler:
        with pytest.raises(psycopg.OperationalError):
            pooler.query_ssl()


@pytest.mark.parametrize("mode", ["allow", "prefer"])
def test_allow_and_prefer_fall_back_when_postgres_refuses_tls(postgres, tmp_path, mode):
    with _pooler(
        postgres,
        tmp_path,
        host=postgres.host,
        mode=mode,
    ) as pooler:
        assert pooler.query_ssl()[1] is False


def test_require_fails_when_postgres_refuses_tls(postgres, tmp_path):
    with _pooler(
        postgres,
        tmp_path,
        host=postgres.host,
        mode="require",
    ) as pooler:
        with pytest.raises(psycopg.OperationalError):
            pooler.query_ssl()


@pytest.mark.parametrize(
    ("protocols", "expected_version"),
    [("tlsv1.2", "TLSv1.2"), ("tlsv1.3", "TLSv1.3")],
)
def test_server_tls_protocols_limit_negotiated_version(
    postgres_tls, tmp_path, protocols, expected_version
):
    with _pooler(
        postgres_tls,
        tmp_path,
        host="localhost",
        mode="verify-full",
        protocols=protocols,
        ca_file=postgres_tls.ca_file,
    ) as pooler:
        assert pooler.query_tls_version() == expected_version


def test_legacy_only_protocols_do_not_negotiate_modern_tls(postgres_tls, tmp_path):
    with _pooler(
        postgres_tls,
        tmp_path,
        host="localhost",
        mode="require",
        protocols="tlsv1.0",
    ) as pooler:
        with pytest.raises(psycopg.OperationalError):
            pooler.query_ssl()


@pytest.mark.parametrize(
    ("protocols", "ciphers", "ciphers13", "expected_cipher"),
    [
        ("tlsv1.2", "ECDHE-RSA-AES128-GCM-SHA256", None, "ECDHE-RSA-AES128-GCM-SHA256"),
        ("tlsv1.3", None, "TLS_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"),
    ],
)
def test_server_tls_cipher_settings_limit_negotiation(
    postgres_tls, tmp_path, protocols, ciphers, ciphers13, expected_cipher
):
    with _pooler(
        postgres_tls,
        tmp_path,
        host="localhost",
        mode="verify-full",
        protocols=protocols,
        ciphers=ciphers,
        ciphers13=ciphers13,
        ca_file=postgres_tls.ca_file,
    ) as pooler:
        assert pooler.query_tls_cipher() == expected_cipher


def test_legacy_protocol_setting_falls_back_and_reload_retires_backend(
    postgres, tmp_path
):
    with _pooler(
        postgres,
        tmp_path,
        host=postgres.host,
        mode="prefer",
        protocols="tlsv1.0",
    ) as pooler:
        old_pid, old_ssl = pooler.query_ssl()
        assert old_ssl is False

        pooler.reload(mode="prefer", protocols="secure")

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if postgres.backend_count() == 0:
                break
            time.sleep(0.05)
        assert postgres.backend_count() == 0

        new_pid, new_ssl = pooler.query_ssl()
        assert new_ssl is False
        assert new_pid != old_pid


def test_reload_retires_backends_when_tls_settings_change(postgres_tls, tmp_path):
    with _pooler(
        postgres_tls,
        tmp_path,
        host="localhost",
        mode="disable",
    ) as pooler:
        old_pid, old_ssl = pooler.query_ssl()
        assert old_ssl is False

        pooler.reload(mode="verify-full", ca_file=postgres_tls.ca_file)

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if postgres_tls.backend_count() == 0:
                break
            time.sleep(0.05)
        assert postgres_tls.backend_count() == 0

        new_pid, new_ssl = pooler.query_ssl()
        assert new_ssl is True
        assert new_pid != old_pid


def test_reload_retires_backends_when_ca_changes_at_the_same_path(
    postgres_tls, tmp_path
):
    ca_path = tmp_path / "root.crt"
    ca_path.write_bytes(postgres_tls.ca_file.read_bytes())

    with _pooler(
        postgres_tls,
        tmp_path,
        host="localhost",
        mode="verify-ca",
        ca_file=ca_path,
    ) as pooler:
        _, old_ssl = pooler.query_ssl()
        assert old_ssl is True

        ca_path.write_bytes(postgres_tls.wrong_ca_file.read_bytes())
        pooler.reload(mode="verify-ca", ca_file=ca_path)

        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if postgres_tls.backend_count() == 0:
                break
            time.sleep(0.05)
        assert postgres_tls.backend_count() == 0

        with pytest.raises(psycopg.OperationalError):
            pooler.query_ssl()


def test_bad_tls_reload_keeps_the_previous_snapshot(postgres_tls, tmp_path):
    ca_path = tmp_path / "root.crt"
    ca_path.write_bytes(postgres_tls.ca_file.read_bytes())

    with _pooler(
        postgres_tls,
        tmp_path,
        host="localhost",
        mode="verify-ca",
        ca_file=ca_path,
    ) as pooler:
        with psycopg.connect(
            host="127.0.0.1",
            port=pooler.port,
            dbname=APP_DATABASE,
            user=APP_USER,
            sslmode="disable",
            gssencmode="disable",
            connect_timeout=3,
            autocommit=False,
        ) as conn:
            old_pid, old_ssl = conn.execute(
                "SELECT pg_backend_pid(), ssl FROM pg_stat_ssl "
                "WHERE pid = pg_backend_pid()"
            ).fetchone()
            assert old_ssl is True

            ca_path.write_text("not a PEM certificate")
            previous_length = pooler.log_path.stat().st_size
            pooler.process.send_signal(signal.SIGHUP)
            pooler._wait_for_log("configuration reload failed", previous_length)

            new_pid, new_ssl = conn.execute(
                "SELECT pg_backend_pid(), ssl FROM pg_stat_ssl "
                "WHERE pid = pg_backend_pid()"
            ).fetchone()
            assert new_ssl is True
            assert new_pid == old_pid
