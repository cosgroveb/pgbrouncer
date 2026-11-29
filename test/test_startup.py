import psycopg
import pytest


@pytest.mark.parametrize(
    "identity",
    [
        {"user": "unconfigured_user"},
        {"dbname": "unconfigured_database"},
    ],
)
def test_only_the_configured_trust_identity_is_accepted(pooler, postgres, identity):
    before = postgres.backend_count(application_name=pooler.application_name)

    with pytest.raises(psycopg.OperationalError):
        pooler.conn(**identity)

    assert postgres.backend_count(application_name=pooler.application_name) == before


def test_unsupported_startup_options_are_rejected(pooler):
    with pytest.raises(psycopg.OperationalError):
        pooler.conn(options="-c search_path=public")


def test_ssl_is_rejected_when_the_client_requires_it(pooler):
    with pytest.raises(psycopg.OperationalError):
        pooler.conn(sslmode="require")
