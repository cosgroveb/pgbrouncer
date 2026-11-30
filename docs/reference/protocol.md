# PostgreSQL client protocol

## Startup

The daemon speaks PostgreSQL protocol 3.0. For a newer 3.x minor version or a request with protocol extension names beginning with `_pq_.`, it sends `NegotiateProtocolVersion` with minor version zero and the unsupported extension names. It rejects other major versions. The startup packet must be between 8 and 65,536 bytes, including the length field.

A login requires a nonempty `user`. If the client omits `database` or leaves it empty, the pooler uses the username as the logical database name. The pooler rejects physical and logical replication connections. A client that needs a replication stream must connect to PostgreSQL directly.

See [frontend encryption and backend TLS](connections.md#listener-and-frontend-encryption) for connection security.

## Requests and replies

| Exchange | Behavior |
| --- | --- |
| Simple query or function call | The client retains the backend until PostgreSQL answers with `ReadyForQuery`. An open or failed transaction retains the backend across requests. |
| Extended query | The pooler handles Parse, Bind, Describe, Execute, Close, Flush, and Sync messages. Sync ends an extended batch. Flush requests pending output and leaves the batch open. |
| Pipeline | The client can send another request before a reply arrives. The pooler waits for all outstanding replies before returning the backend. |
| COPY | The pooler forwards COPY data on the assigned backend. Completing the data transfer alone does not release the backend. The transaction and outstanding requests must also finish. |
| Cancellation | A separate connection carries the client's cancellation key. The accepting daemon maps the key to the current request and the PostgreSQL connection serving it. An idle client's cancellation does not carry over to a later request. |
| Terminate | Ends the client connection. |

The length field of a regular message ranges from 4 to 16,777,216 bytes. The count includes the four-byte length field and excludes the one-byte message type. See [message framing](../../src/protocol.rs).

## Session parameters

Before forwarding work on a newly assigned backend, the pooler applies the client's tracked settings. PostgreSQL reports changes to settings in `ParameterStatus` messages. The pooler tracks the following names by default.

```text
DateStyle                   client_encoding
TimeZone                    standard_conforming_strings
application_name            default_transaction_read_only
IntervalStyle               search_path
scram_iterations            session_authorization
```

`track_extra_parameters` accepts a comma- or space-separated list of additional names. Tracking a setting does not make PostgreSQL report changes to it. The startup `options` field accepts `-c name=value` and `--name=value`. The pooler rejects unknown startup parameters unless the configured ignore list covers them.

## Prepared statements

With a positive `max_prepared_statements`, each client can use its own name for a statement prepared through the PostgreSQL protocol. The pooler maps the name to the query and its parameter types. When a new backend needs the statement, the pooler prepares it on that backend before use.

The default limit is 200 statements per backend. A change to `max_prepared_statements` applies to existing clients as well as new logins. When the cache fills, the pooler evicts the least recently used statement. Unnamed statements pass through without caching. Zero disables name translation. SQL-level `PREPARE` uses PostgreSQL session state and does not acquire the cross-transaction behavior of a protocol-level named statement.
