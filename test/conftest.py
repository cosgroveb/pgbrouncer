from __future__ import annotations

import contextlib
import os
import signal
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

import psycopg
import pytest
from psycopg import sql

APP_USER = "pooler_test"
APP_DATABASE = "pooler_test"
BOOTSTRAP_USER = "postgres"
PROJECT_ROOT = Path(
    os.environ.get("PGBROUNCER_PROJECT_ROOT", Path(__file__).resolve().parents[1])
).resolve()
STARTUP_TIMEOUT = 5.0


def _ephemeral_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


def _postgres_bindir() -> Path:
    pg_config = shutil.which("pg_config")
    if pg_config is None:
        raise RuntimeError("pg_config is required to start a local PostgreSQL cluster")

    result = subprocess.run(
        [pg_config, "--bindir"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    bindir = Path(result.stdout.strip())
    for name in ("initdb", "pg_ctl"):
        if not (bindir / name).is_file():
            raise RuntimeError(f"PostgreSQL binary is missing: {bindir / name}")
    return bindir


@dataclass
class PostgresCluster:
    host: str
    port: int
    admin_socket: str
    data_dir: Path
    ca_file: Path | None = None
    server_cert_file: Path | None = None
    server_key_file: Path | None = None
    client_cert_file: Path | None = None
    client_key_file: Path | None = None
    wrong_ca_file: Path | None = None

    def admin(self, database: str = "postgres") -> psycopg.Connection:
        return psycopg.connect(
            host=self.admin_socket,
            port=self.port,
            dbname=database,
            user=BOOTSTRAP_USER,
            autocommit=True,
            connect_timeout=3,
        )

    def backend_count(self, *, application_name: str | None = None) -> int:
        query = (
            "SELECT count(*) FROM pg_stat_activity WHERE datname = %s AND usename = %s"
        )
        params: tuple[object, ...] = (APP_DATABASE, APP_USER)
        if application_name is not None:
            query += " AND application_name = %s"
            params += (application_name,)

        with self.admin() as conn:
            return conn.execute(query, params).fetchone()[0]

    def terminate_backend(self, pid: int) -> None:
        with self.admin() as conn:
            terminated = conn.execute(
                "SELECT pg_terminate_backend(%s)", (pid,)
            ).fetchone()[0]
        if not terminated:
            raise RuntimeError(f"PostgreSQL did not terminate backend {pid}")

    def wait_backend_exit(self, pid: int, timeout: float = 5.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self.admin() as conn:
                present = conn.execute(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE pid = %s)",
                    (pid,),
                ).fetchone()[0]
            if not present:
                return
            time.sleep(0.05)
        raise TimeoutError(f"PostgreSQL backend {pid} did not exit")

    def reload(self) -> None:
        with self.admin() as conn:
            conn.execute("SELECT pg_reload_conf()")


def _stop_postgres(pg_ctl: Path, data_dir: Path) -> None:
    status = subprocess.run(
        [str(pg_ctl), "-D", str(data_dir), "status"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    if status.returncode == 0:
        subprocess.run(
            [str(pg_ctl), "-D", str(data_dir), "-m", "fast", "-w", "-t", "20", "stop"],
            check=True,
            capture_output=True,
            text=True,
            timeout=25,
        )
    elif status.returncode != 3:
        raise RuntimeError(
            f"pg_ctl status failed ({status.returncode}): {status.stdout}{status.stderr}"
        )


@dataclass(frozen=True)
class PostgresTLSFiles:
    ca_file: Path
    server_cert_file: Path
    server_key_file: Path
    client_cert_file: Path
    client_key_file: Path
    wrong_ca_file: Path


def _run_openssl(args: list[str], *, cwd: Path) -> None:
    openssl = shutil.which("openssl")
    if openssl is None:
        raise RuntimeError("openssl is required to create the PostgreSQL TLS fixture")
    subprocess.run(
        [openssl, *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _postgres_tls_files(root: Path) -> PostgresTLSFiles:
    tls_dir = root / "tls"
    tls_dir.mkdir(parents=True)
    ca_key = tls_dir / "ca.key"
    ca_file = tls_dir / "ca.crt"
    server_key = tls_dir / "server.key"
    server_csr = tls_dir / "server.csr"
    server_cert = tls_dir / "server.crt"
    server_ext = tls_dir / "server.ext"
    client_key = tls_dir / "client.key"
    client_csr = tls_dir / "client.csr"
    client_cert = tls_dir / "client.crt"
    client_ext = tls_dir / "client.ext"
    wrong_ca_key = tls_dir / "wrong-ca.key"
    wrong_ca_file = tls_dir / "wrong-ca.crt"

    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-keyout",
            str(ca_key),
            "-out",
            str(ca_file),
            "-subj",
            "/CN=PgBrouncer Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        cwd=tls_dir,
    )
    _run_openssl(
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(client_key),
            "-out",
            str(client_csr),
            "-subj",
            "/CN=pooler_test",
        ],
        cwd=tls_dir,
    )
    client_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=clientAuth\n"
    )
    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(client_csr),
            "-CA",
            str(ca_file),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(client_cert),
            "-days",
            "1",
            "-sha256",
            "-extfile",
            str(client_ext),
        ],
        cwd=tls_dir,
    )
    _run_openssl(
        [
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            str(server_key),
            "-out",
            str(server_csr),
            "-subj",
            "/CN=localhost",
        ],
        cwd=tls_dir,
    )
    server_ext.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost\n"
    )
    _run_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(server_csr),
            "-CA",
            str(ca_file),
            "-CAkey",
            str(ca_key),
            "-CAcreateserial",
            "-out",
            str(server_cert),
            "-days",
            "1",
            "-sha256",
            "-extfile",
            str(server_ext),
        ],
        cwd=tls_dir,
    )
    _run_openssl(
        [
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-sha256",
            "-days",
            "1",
            "-nodes",
            "-keyout",
            str(wrong_ca_key),
            "-out",
            str(wrong_ca_file),
            "-subj",
            "/CN=Unrelated PgBrouncer Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        cwd=tls_dir,
    )
    server_key.chmod(0o600)
    client_key.chmod(0o600)
    return PostgresTLSFiles(
        ca_file=ca_file,
        server_cert_file=server_cert,
        server_key_file=server_key,
        client_cert_file=client_cert,
        client_key_file=client_key,
        wrong_ca_file=wrong_ca_file,
    )


@contextlib.contextmanager
def _running_postgres(
    root: Path, admin_socket: str, *, tls_files: PostgresTLSFiles | None = None
) -> Iterator[PostgresCluster]:
    bindir = _postgres_bindir()
    initdb = bindir / "initdb"
    pg_ctl = bindir / "pg_ctl"
    data_dir = root / "data"
    log_path = root / "postgres.log"
    port = _ephemeral_loopback_port()

    subprocess.run(
        [
            str(initdb),
            "-D",
            str(data_dir),
            "--auth-local=trust",
            "--auth-host=trust",
            "--username",
            BOOTSTRAP_USER,
            "--encoding=UTF8",
            "--no-locale",
            "--no-sync",
        ],
        check=True,
        capture_output=True,
        text=True,
        timeout=60,
    )
    if tls_files is None:
        hba_config = f"host {APP_DATABASE} {APP_USER} 127.0.0.1/32 trust\n"
        tls_config = ""
    else:
        hba_config = (
            f"hostnossl {APP_DATABASE} {APP_USER} 127.0.0.1/32 trust\n"
            f"hostssl {APP_DATABASE} {APP_USER} 127.0.0.1/32 trust\n"
        )
        tls_config = (
            "\nssl = on\n"
            f"ssl_ca_file = '{tls_files.ca_file}'\n"
            f"ssl_cert_file = '{tls_files.server_cert_file}'\n"
            f"ssl_key_file = '{tls_files.server_key_file}'\n"
        )
    (data_dir / "pg_hba.conf").write_text(
        f"local all {BOOTSTRAP_USER} trust\n" + hba_config
    )
    with (data_dir / "postgresql.conf").open("a") as config:
        config.write(
            "\nlisten_addresses = '127.0.0.1'\n"
            f"port = {port}\n"
            f"unix_socket_directories = '{admin_socket}'\n"
            "fsync = off\n"
            "full_page_writes = off\n"
            "synchronous_commit = off\n"
            "max_connections = 50\n"
            f"{tls_config}"
        )

    cluster = PostgresCluster(
        host="127.0.0.1",
        port=port,
        admin_socket=admin_socket,
        data_dir=data_dir,
        ca_file=tls_files.ca_file if tls_files is not None else None,
        server_cert_file=(
            tls_files.server_cert_file if tls_files is not None else None
        ),
        server_key_file=(tls_files.server_key_file if tls_files is not None else None),
        client_cert_file=(
            tls_files.client_cert_file if tls_files is not None else None
        ),
        client_key_file=(tls_files.client_key_file if tls_files is not None else None),
        wrong_ca_file=tls_files.wrong_ca_file if tls_files is not None else None,
    )
    try:
        subprocess.run(
            [
                str(pg_ctl),
                "-D",
                str(data_dir),
                "-w",
                "-t",
                "30",
                "-l",
                str(log_path),
                "start",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=35,
        )
        with cluster.admin() as conn:
            conn.execute(
                sql.SQL(
                    "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE"
                ).format(sql.Identifier(APP_USER))
            )
            conn.execute(
                sql.SQL("CREATE DATABASE {} OWNER {}").format(
                    sql.Identifier(APP_DATABASE), sql.Identifier(APP_USER)
                )
            )
        with cluster.admin(APP_DATABASE) as conn:
            conn.execute("CREATE TABLE test_copy (i integer)")
            conn.execute(
                sql.SQL("ALTER TABLE test_copy OWNER TO {}").format(
                    sql.Identifier(APP_USER)
                )
            )
        yield cluster
    finally:
        _stop_postgres(pg_ctl, data_dir)


@pytest.fixture(scope="session")
def admin_socket() -> Iterator[str]:
    # Keep the socket path short even when pytest's temporary directory is deep.
    with tempfile.TemporaryDirectory(prefix="pgbr-", dir="/tmp") as directory:
        yield directory


@pytest.fixture(scope="session")
def postgres(
    tmp_path_factory: pytest.TempPathFactory, admin_socket: str
) -> Iterator[PostgresCluster]:
    root = tmp_path_factory.mktemp("pgbrouncer-postgres")
    with _running_postgres(root, admin_socket) as cluster:
        yield cluster


@pytest.fixture(scope="session")
def postgres_tls(
    tmp_path_factory: pytest.TempPathFactory, admin_socket: str
) -> Iterator[PostgresCluster]:
    root = tmp_path_factory.mktemp("pgbrouncer-postgres-tls")
    tls_files = _postgres_tls_files(root)
    with _running_postgres(root, admin_socket, tls_files=tls_files) as cluster:
        yield cluster


@dataclass(frozen=True)
class Pooler:
    host: str
    port: int
    database: str
    user: str
    application_name: str
    pool_size: int
    process: subprocess.Popen[bytes]
    config_path: Path
    log_path: Path
    admin_user: str

    def conn(
        self,
        *,
        autocommit: bool = True,
        **kwargs: object,
    ) -> psycopg.Connection:
        options: dict[str, object] = {
            "host": self.host,
            "port": self.port,
            "dbname": self.database,
            "user": self.user,
            "application_name": self.application_name,
            "client_encoding": "UTF8",
            "connect_timeout": 5,
        }
        options.update(kwargs)
        return psycopg.connect(autocommit=autocommit, **options)

    @contextlib.contextmanager
    def cur(self, *, autocommit: bool = True, **kwargs: object):
        with (
            self.conn(autocommit=autocommit, **kwargs) as conn,
            conn.cursor() as cursor,
        ):
            yield cursor

    def sql(
        self, query: str, params: tuple[object, ...] | None = None, **kwargs: object
    ):
        with self.cur(**kwargs) as cursor:
            cursor.execute(query, params)
            return cursor.fetchall() if cursor.description is not None else None

    def admin_conn(self, *, autocommit: bool = True, **kwargs: object):
        return self.conn(
            autocommit=autocommit,
            dbname="pgbouncer",
            user=self.admin_user,
            **kwargs,
        )

    def send_signal(self, signum: signal.Signals) -> None:
        self.process.send_signal(signum)

    def wait_ready(self) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT
        last_error: psycopg.Error | None = None
        while time.monotonic() < deadline:
            exit_code = self.process.poll()
            if exit_code is not None:
                raise RuntimeError(
                    f"pooler exited with status {exit_code}:\n{self.log_path.read_text()}"
                )
            try:
                with self.conn(connect_timeout=1) as conn:
                    if conn.execute("SELECT 1").fetchone() != (1,):
                        raise RuntimeError(
                            "pooler readiness query returned the wrong row"
                        )
                return
            except psycopg.Error as error:
                last_error = error
                time.sleep(0.05)

        raise TimeoutError(
            f"pooler did not answer PostgreSQL startup within {STARTUP_TIMEOUT}s; "
            f"last error: {last_error}\n{self.log_path.read_text()}"
        )


def _wait_for_pooler_listener(instance: Pooler) -> None:
    deadline = time.monotonic() + STARTUP_TIMEOUT
    while time.monotonic() < deadline:
        exit_code = instance.process.poll()
        if exit_code is not None:
            raise RuntimeError(
                f"pooler exited with status {exit_code}:\n{instance.log_path.read_text()}"
            )
        try:
            if Path(instance.host).is_dir():
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
                    listener.settimeout(0.2)
                    listener.connect(
                        str(Path(instance.host) / f".s.PGSQL.{instance.port}")
                    )
            else:
                with socket.create_connection(
                    (instance.host, instance.port), timeout=0.2
                ):
                    pass
            return
        except OSError:
            time.sleep(0.05)
    raise TimeoutError(
        f"pooler did not listen within {STARTUP_TIMEOUT}s:\n"
        f"{instance.log_path.read_text()}"
    )


def _ini_value(value: str | int | bool) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    rendered = str(value)
    if "'" in rendered or any(char.isspace() for char in rendered):
        return "'" + rendered.replace("'", "''") + "'"
    return rendered


def _raw_ini_value(value: str | int | bool) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


@contextlib.contextmanager
def _running_pooler(
    postgres: PostgresCluster,
    root: Path,
    *,
    pool_size: int,
    name: str,
    config_format: str = "toml",
    settings: Mapping[str, str | int | bool] | None = None,
    server_hosts: str | None = None,
    server_ports: str | int | None = None,
    listen_port: int | None = None,
    database: str = APP_DATABASE,
    backend_database: str | None = None,
    user: str = APP_USER,
    backend_user: str | None = None,
    force_backend_user: bool = True,
    unix_socket_dir: str | None = None,
    wait_ready: bool = True,
) -> Iterator[Pooler]:
    binary_value = os.environ.get("PGBROUNCER_BIN")
    binary = (
        Path(binary_value).resolve()
        if binary_value is not None
        else PROJECT_ROOT / "target" / "debug" / "pgbrouncer"
    )
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise FileNotFoundError(
            f"executable is missing or not runnable: {binary}; run "
            "test/run-integration.sh to build it first"
        )

    root.mkdir(parents=True, exist_ok=True)
    listen_port = listen_port if listen_port is not None else _ephemeral_loopback_port()
    config_path = root / f"pooler.{config_format}"
    log_path = root / "pooler.log"
    backend_hosts = server_hosts or postgres.host
    backend_ports = str(server_ports if server_ports is not None else postgres.port)
    backend_database = backend_database or database
    backend_user = backend_user or user
    options = dict(settings or {})

    if config_format == "toml":
        if options or unix_socket_dir is not None or "," in backend_hosts:
            raise ValueError("custom pooler settings require INI configuration")
        config_path.write_text(
            f'listen = "127.0.0.1:{listen_port}"\n'
            f'backend = "{backend_hosts}:{backend_ports}"\n'
            f'user = "{backend_user}"\n'
            f'database = "{backend_database}"\n'
            f"pool_size = {pool_size}\n"
        )
        connect_host = "127.0.0.1"
        admin_user = user
    elif config_format == "ini":
        if unix_socket_dir is None:
            listen_addr = "127.0.0.1"
            connect_host = "127.0.0.1"
        else:
            listen_addr = ""
            connect_host = unix_socket_dir
        route_options = {
            key: options.pop(key)
            for key in (
                "connect_query",
                "load_balance_hosts",
                "password",
                "target_session_attrs",
            )
            if key in options
        }
        route = f"host={backend_hosts} port={backend_ports} dbname={backend_database}"
        if force_backend_user:
            route += f" user={backend_user}"
        if route_options:
            route += " " + " ".join(
                f"{key}={_ini_value(value)}" for key, value in route_options.items()
            )
        global_options: dict[str, str | int | bool] = {
            "listen_addr": listen_addr,
            "listen_port": listen_port,
            "pool_mode": "transaction",
            "default_pool_size": pool_size,
            "auth_type": "trust",
            "admin_users": user,
        }
        if unix_socket_dir is not None:
            global_options["unix_socket_dir"] = unix_socket_dir
        global_options.update(options)
        if "auth_file" not in global_options:
            auth_path = root / "userlist.txt"
            permitted_users = {user}
            permitted_users.update(
                name.strip()
                for name in str(global_options["admin_users"]).split(",")
                if name.strip()
            )
            auth_path.write_text(
                "".join(f'"{name}" ""\n' for name in sorted(permitted_users))
            )
            global_options["auth_file"] = auth_path
        config_path.write_text(
            "[databases]\n"
            f"{database} = {route}\n\n"
            "[pgbouncer]\n"
            + "".join(
                f"{key} = {_raw_ini_value(value)}\n"
                for key, value in global_options.items()
            )
        )
        admin_user = str(global_options.get("admin_users", user)).split(",")[0].strip()
    else:
        raise ValueError(f"unsupported pooler config format: {config_format}")

    with log_path.open("wb", buffering=0) as log_stream:
        process = subprocess.Popen(
            [str(binary), str(config_path)],
            cwd=PROJECT_ROOT,
            stdout=log_stream,
            stderr=subprocess.STDOUT,
        )
        instance = Pooler(
            host=connect_host,
            port=listen_port,
            database=database,
            user=user,
            application_name=f"pgbrouncer-{name}-{listen_port}",
            pool_size=pool_size,
            process=process,
            config_path=config_path,
            log_path=log_path,
            admin_user=admin_user,
        )
        try:
            if wait_ready:
                _wait_for_pooler_listener(instance)
                instance.wait_ready()
            else:
                _wait_for_pooler_listener(instance)
            yield instance
        finally:
            if process.poll() is None:
                try:
                    process.terminate()
                except ProcessLookupError:
                    pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


@pytest.fixture
def pooler(postgres: PostgresCluster, tmp_path: Path) -> Iterator[Pooler]:
    with _running_pooler(postgres, tmp_path, pool_size=2, name="pool-two") as instance:
        yield instance


@pytest.fixture
def single_pooler(postgres: PostgresCluster, tmp_path: Path) -> Iterator[Pooler]:
    with _running_pooler(postgres, tmp_path, pool_size=1, name="pool-one") as instance:
        yield instance


@pytest.fixture
def transaction_pooler(postgres: PostgresCluster, tmp_path: Path):
    """Return a context manager for one configurable transaction-mode daemon."""
    instance_number = 0

    def start(
        *,
        pool_size: int = 1,
        settings: Mapping[str, str | int | bool] | None = None,
        server_hosts: str | None = None,
        server_ports: str | int | None = None,
        listen_port: int | None = None,
        database: str = APP_DATABASE,
        backend_database: str | None = None,
        user: str = APP_USER,
        backend_user: str | None = None,
        force_backend_user: bool = True,
        unix_socket_dir: str | None = None,
        wait_ready: bool = True,
        name: str | None = None,
    ):
        nonlocal instance_number
        instance_number += 1
        pooler_name = name or f"configurable-{instance_number}"
        root = tmp_path / f"transaction-pooler-{instance_number}"
        return _running_pooler(
            postgres,
            root,
            pool_size=pool_size,
            name=pooler_name,
            config_format="ini",
            settings=settings,
            server_hosts=server_hosts,
            server_ports=server_ports,
            listen_port=listen_port,
            database=database,
            backend_database=backend_database,
            user=user,
            backend_user=backend_user,
            force_backend_user=force_backend_user,
            unix_socket_dir=unix_socket_dir,
            wait_ready=wait_ready,
        )

    return start
