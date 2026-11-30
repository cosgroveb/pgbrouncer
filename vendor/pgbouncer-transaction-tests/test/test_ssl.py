import subprocess
import time

import psycopg
import pytest

from .utils import (
    DIRECT_TLS_SUPPORT,
    MACOS,
    PG_MAJOR_VERSION,
    PG_SUPPORTS_SCRAM,
    TEST_DIR,
    TLS_SUPPORT,
    WINDOWS,
    Bouncer,
    wait_until,
)

if not TLS_SUPPORT:
    pytest.skip(allow_module_level=True)

# XXX: These test use psql to connect using sslmode=verify-full instead of
# using psycopg. The reason for this is that psycopg has a bug on Apple
# silicon when enabling SSL: https://github.com/psycopg/psycopg/discussions/270


# replace regular bouncer fixture with one that uses the special SSL config
@pytest.fixture
async def bouncer_tls(pg, tmp_path):
    bouncer_tls = Bouncer(
        pg, tmp_path / "bouncer", base_ini_path=TEST_DIR / "ssl" / "test.ini"
    )

    await bouncer_tls.start()

    yield bouncer_tls

    await bouncer_tls.cleanup()


def test_server_ssl(pg, bouncer_tls, cert_dir):
    bouncer_tls.admin("set server_tls_sslmode = require")
    pg.ssl_access("all", "trust")
    pg.configure("ssl=on")
    root = cert_dir / "TestCA1" / "ca.crt"
    pg.configure(f"ssl_ca_file='{root}'")
    if PG_MAJOR_VERSION < 10 or WINDOWS:
        pg.restart()
    else:
        pg.reload()
    bouncer_tls.test()


def test_server_ssl_set_disable(pg, bouncer_tls, cert_dir):
    bouncer_tls.admin("set server_tls_sslmode = require")
    pg.ssl_access("all", "trust")
    pg.configure("ssl=on")
    root = cert_dir / "TestCA1" / "ca.crt"
    pg.configure(f"ssl_ca_file='{root}'")
    if PG_MAJOR_VERSION < 10 or WINDOWS:
        pg.restart()
    else:
        pg.reload()

    bouncer_tls.test()

    pg.reset_hba()
    if PG_MAJOR_VERSION < 10 or WINDOWS:
        pg.restart()
    else:
        pg.reload()
        bouncer_tls.test()  # connection is still cached

    bouncer_tls.admin("reconnect")
    with pytest.raises(
        psycopg.OperationalError,
        match="no pg_hba.conf entry for .*, (SSL encryption|SSL on)",
    ):
        bouncer_tls.test()
    # XXX: It would be nice if this reset server_login_retry, but it currently
    # doesn't. So we have server_login_retry=1 in the ini file.
    bouncer_tls.admin("set server_tls_sslmode = disable")
    bouncer_tls.test()


def test_server_ssl_set_enable(pg, bouncer_tls, cert_dir):
    bouncer_tls.admin("set server_tls_sslmode = disable")
    pg.configure("ssl=on")
    root = cert_dir / "TestCA1" / "ca.crt"
    pg.configure(f"ssl_ca_file='{root}'")
    if PG_MAJOR_VERSION < 10 or WINDOWS:
        pg.restart()
    else:
        pg.reload()

    bouncer_tls.test()

    pg.nossl_access("all", "reject")
    pg.ssl_access("all", "trust")
    if PG_MAJOR_VERSION < 10 or WINDOWS:
        pg.restart()
    else:
        pg.reload()
        bouncer_tls.test()  # connection is still cached

    bouncer_tls.admin("reconnect")
    with pytest.raises(
        psycopg.OperationalError,
        match="pg_hba.conf rejects connection for .*, (no encryption|SSL off)",
    ):
        bouncer_tls.test()

    # XXX: It would be nice if this reset server_login_retry, but it currently
    # doesn't. So we have server_login_retry=1 in the ini file.
    bouncer_tls.admin("set server_tls_sslmode = require")
    bouncer_tls.test()


def test_server_ssl_verify(pg, bouncer_tls, cert_dir):
    bouncer_tls.admin("set server_tls_sslmode = 'verify-full'")
    root = cert_dir / "TestCA1" / "ca.crt"
    wrong_root = cert_dir / "TestCA2" / "ca.crt"
    bouncer_tls.admin(f"set server_tls_ca_file = '{wrong_root}'")
    pg.ssl_access("all", "trust")
    pg.configure("ssl=on")
    pg.configure(f"ssl_ca_file='{root}'")
    if PG_MAJOR_VERSION < 10 or WINDOWS:
        pg.restart()
    else:
        pg.reload()
    with (
        bouncer_tls.log_contains(r"certificate verify failed"),
        pytest.raises(
            psycopg.OperationalError,
            match="connection timeout expired",
        ),
    ):
        bouncer_tls.test(connect_timeout=4)
    bouncer_tls.admin(f"set server_tls_ca_file = '{root}'")
    bouncer_tls.test()

    bouncer_tls.psql_test(dbname="hostlistsslverify")


def test_server_ssl_auth(pg, bouncer_tls, cert_dir):
    bouncer_tls.admin("set server_tls_sslmode = 'verify-full'")
    root = cert_dir / "TestCA1" / "ca.crt"
    key = cert_dir / "TestCA1" / "sites" / "02-bouncer.key"
    cert = cert_dir / "TestCA1" / "sites" / "02-bouncer.crt"
    bouncer_tls.admin(f"set server_tls_ca_file = '{root}'")
    bouncer_tls.admin(f"set server_tls_key_file = '{key}'")
    bouncer_tls.admin(f"set server_tls_cert_file = '{cert}'")
    pg.ssl_access("all", "cert")
    pg.configure("ssl=on")
    pg.configure(f"ssl_ca_file='{root}'")
    if PG_MAJOR_VERSION < 10 or WINDOWS:
        pg.restart()
    else:
        pg.reload()
    bouncer_tls.test()


def test_servers_no_disconnect_on_reload_with_no_tls_change(bouncer_tls, pg, cert_dir):
    bouncer_tls.default_db = "pTxnPool"

    with bouncer_tls.cur() as cur:
        assert pg.connection_count(dbname="p0") == 1

        with bouncer_tls.log_contains(
            r"pTxnPool.*database configuration changed|pTxnPool.*obsolete connection", 0
        ):
            # change nothing and RELOAD
            bouncer_tls.admin("RELOAD")
            # keep cursor open for > full_maint_period
            # full_maint_period = 3x/s https://github.com/pgbouncer/pgbouncer/blob/master/src/janitor.c#L28
            time.sleep(0.5)
            assert pg.connection_count(dbname="p0") == 1
            cur.execute("SELECT 1")


def test_servers_disconnect_when_changing_tls_config(bouncer_tls, pg, cert_dir):
    bouncer_tls.default_db = "pTxnPool"
    bouncer_tls.write_ini(f"server_tls_protocols = tlsv1.0")
    bouncer_tls.admin("RELOAD")

    with bouncer_tls.cur() as cur:
        assert pg.connection_count(dbname="p0") == 1
        bouncer_tls.write_ini(f"server_tls_protocols = secure")

        with bouncer_tls.log_contains(
            r"pTxnPool.*database configuration changed|pTxnPool.*obsolete connection", 1
        ):
            bouncer_tls.admin("RELOAD")
            for _ in wait_until("Did not close connection"):
                if pg.connection_count(dbname="p0") == 0:
                    break
            cur.execute("SELECT 1")


def test_servers_disconnect_when_enabling_ssl(bouncer_tls, pg, cert_dir):
    bouncer_tls.default_db = "pTxnPool"
    bouncer_tls.write_ini(f"server_tls_sslmode = disable")
    bouncer_tls.admin("RELOAD")

    with bouncer_tls.cur() as cur:
        assert pg.connection_count(dbname="p0") == 1
        bouncer_tls.write_ini(f"server_tls_sslmode = allow")

        with bouncer_tls.log_contains(
            r"pTxnPool.*database configuration changed|pTxnPool.*obsolete connection"
        ):
            bouncer_tls.admin("RELOAD")
            cur.execute("SELECT 1")


def test_servers_disconnect_when_changing_sslmode(bouncer_tls, pg, cert_dir):
    bouncer_tls.default_db = "pTxnPool"

    with bouncer_tls.cur() as cur:
        assert pg.connection_count(dbname="p0") == 1
        bouncer_tls.write_ini(f"server_tls_sslmode = allow")

        with bouncer_tls.log_contains(
            r"pTxnPool.*database configuration changed|pTxnPool.*obsolete connection"
        ):
            bouncer_tls.admin("RELOAD")
            cur.execute("SELECT 1")
