def test_backend_connection_uses_system_resolver(transaction_pooler):
    with transaction_pooler(server_hosts="localhost") as pooler:
        assert pooler.sql("SELECT host(inet_server_addr())") == [("127.0.0.1",)]
