from __future__ import annotations

import contextlib
import os
import shutil
import socket
import subprocess
import tempfile
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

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


@pytest.fixture(scope="session")
def admin_socket() -> Iterator[str]:
    # Keep the socket path short even when pytest's temporary directory is deep.
    with tempfile.TemporaryDirectory(prefix="pgbr-", dir="/tmp") as directory:
        yield directory


@pytest.fixture(scope="session")
def postgres(
    tmp_path_factory: pytest.TempPathFactory, admin_socket: str
) -> Iterator[PostgresCluster]:
    bindir = _postgres_bindir()
    initdb = bindir / "initdb"
    pg_ctl = bindir / "pg_ctl"
    root = tmp_path_factory.mktemp("pgbrouncer-postgres")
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
    (data_dir / "pg_hba.conf").write_text(
        f"local all {BOOTSTRAP_USER} trust\n"
        f"host {APP_DATABASE} {APP_USER} 127.0.0.1/32 trust\n"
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
        )

    cluster = PostgresCluster(host="127.0.0.1", port=port, admin_socket=admin_socket)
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


@dataclass(frozen=True)
class Pooler:
    host: str
    port: int
    database: str
    user: str
    application_name: str
    pool_size: int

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

    def wait_ready(self, process: subprocess.Popen[bytes], log_path: Path) -> None:
        deadline = time.monotonic() + STARTUP_TIMEOUT
        last_error: psycopg.Error | None = None
        while time.monotonic() < deadline:
            exit_code = process.poll()
            if exit_code is not None:
                raise RuntimeError(
                    f"pooler exited with status {exit_code}:\n{log_path.read_text()}"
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
            f"last error: {last_error}\n{log_path.read_text()}"
        )


@contextlib.contextmanager
def _running_pooler(
    postgres: PostgresCluster,
    root: Path,
    *,
    pool_size: int,
    name: str,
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

    listen_port = _ephemeral_loopback_port()
    config_path = root / "pooler.toml"
    log_path = root / "pooler.log"
    config_path.write_text(
        f'listen = "127.0.0.1:{listen_port}"\n'
        f'backend = "{postgres.host}:{postgres.port}"\n'
        f'user = "{APP_USER}"\n'
        f'database = "{APP_DATABASE}"\n'
        f"pool_size = {pool_size}\n"
    )
    instance = Pooler(
        host="127.0.0.1",
        port=listen_port,
        database=APP_DATABASE,
        user=APP_USER,
        application_name=f"pgbrouncer-{name}-{listen_port}",
        pool_size=pool_size,
    )
    with log_path.open("wb", buffering=0) as log_stream:
        process = subprocess.Popen(
            [str(binary), str(config_path)],
            cwd=PROJECT_ROOT,
            stdout=log_stream,
            stderr=subprocess.STDOUT,
        )
        try:
            instance.wait_ready(process, log_path)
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
