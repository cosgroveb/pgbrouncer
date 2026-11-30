import threading
import time

import psycopg
import pytest
from psycopg.rows import dict_row

from .utils import Bouncer, capture, run


def test_client_states(bouncer):
    conn_1 = bouncer.conn(dbname="p3x", user="clientstate")

    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    client_id = next(
        client
        for client in clients
        if client["database"] == "p3x" and client["user"] == "clientstate"
    )["state"]
    assert client_id == "idle"

    cur_1 = conn_1.cursor()

    bouncer.admin("PAUSE p3x")

    # Give a moment for the query to hit the pause
    time.sleep(1)

    # We'll run a query in a separate thread to simulate blocking/waiting
    def run_blocked_query():
        # This query will attempt to run but the DB is paused
        cur_1.execute("SELECT pg_sleep(5)")
        # If the DB is never resumed, this call will block until test times out
        # Once the DB is resumed, it should succeed
        cur_1.fetchone()

    thread = threading.Thread(target=run_blocked_query)
    thread.start()

    # Give the thread a moment to attempt the query
    time.sleep(1)

    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    client_id = next(
        client
        for client in clients
        if client["database"] == "p3x" and client["user"] == "clientstate"
    )["state"]
    assert client_id == "waiting"

    bouncer.admin("RESUME p3x")

    # Wait for the thread to finish the blocked query
    thread.join(timeout=10)
    # Confirm the query eventually completes
    assert not thread.is_alive(), "Expected the blocked query thread to finish"

    cur_1.execute("BEGIN; SELECT pg_sleep(5);")

    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    client_id = next(
        client
        for client in clients
        if client["database"] == "p3x" and client["user"] == "clientstate"
    )["state"]
    assert client_id == "active"

    # Rollback/commit to end the long-running transaction
    cur_1.execute("ROLLBACK")

    # Cleanup
    cur_1.close()
    conn_1.close()


def test_kill_db(bouncer: "Bouncer"):
    # Connect to client as user A
    conn_1 = bouncer.conn(dbname="p0", user="maxedout")

    # Connect to client as user B
    conn_2 = bouncer.conn(dbname="p0", user="maxedout")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    assert len(clients) == 3

    # Issue kill command
    bouncer.admin("KILL p0")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS")
    assert len(clients) == 1

    conn_1.close()
    conn_2.close()


def test_kill_db_nonexisting(bouncer: "Bouncer"):
    # Connect to client as user A
    conn_1 = bouncer.conn(dbname="p0", user="maxedout")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    assert len(clients) == 2

    # Issue kill command
    with pytest.raises(
        psycopg.errors.ProtocolViolation,
        match=r"no such database: dne",
    ):
        clients = bouncer.admin("KILL dne")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS")
    assert len(clients) == 2

    conn_1.close()


def test_kill_all(bouncer: "Bouncer"):
    # Connect to client as user A to first database
    conn_1 = bouncer.conn(dbname="p0", user="maxedout")

    # Connect to client as user B to second database
    conn_2 = bouncer.conn(dbname="p1", user="maxedout")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    assert len(clients) == 3

    # Issue kill command
    bouncer.admin("KILL")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS")
    assert len(clients) == 1

    conn_1.close()
    conn_2.close()


def test_kill_client_nonexisting(bouncer):
    # Connect to client as user A
    conn_1 = bouncer.conn(dbname="p0", user="maxedout")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    assert len(clients) == 2

    # Issue kill client command
    with pytest.raises(
        psycopg.errors.ProtocolViolation,
        match=r"client not found",
    ):
        clients = bouncer.admin(f"KILL_CLIENT 1000")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS")
    assert len(clients) == 2

    conn_1.close()


def test_kill_client_invalid(bouncer):
    # Connect to client as user A
    conn_1 = bouncer.conn(dbname="p0", user="maxedout")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS")
    assert len(clients) == 2

    # Issue kill client command
    with pytest.raises(
        psycopg.errors.ProtocolViolation,
        match=r"invalid client pointer supplied",
    ):
        clients = bouncer.admin("KILL_CLIENT non_existant_client_id")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS")
    assert len(clients) == 2

    conn_1.close()


def test_kill_client(bouncer):
    # Connect to client as user A
    conn_1 = bouncer.conn(dbname="p0", user="maxedout")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS", row_factory=dict_row)
    assert len(clients) == 2

    # Get clients id
    client_id = next(client for client in clients if client["database"] == "p0")["id"]

    # Issue kill client command
    clients = bouncer.admin(f"KILL_CLIENT {client_id}")

    # Validate count
    clients = bouncer.admin("SHOW CLIENTS")
    assert len(clients) == 1

    conn_1.close()


def test_show_config_alpha_order(bouncer):
    """
    Test validates that the contents of SHOW CONFIG appear in sorted order by key
    per comment in src/main.c.
    """
    config = bouncer.admin("SHOW CONFIG", row_factory=dict_row)
    config_keys = [i["key"] for i in config]
    assert sorted(config_keys) == config_keys
