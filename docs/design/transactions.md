# Transaction ownership and session state

A client keeps its connection to pgbrouncer while each transaction borrows a connection to PostgreSQL. A logical database is the name the client requests. A backend is a PostgreSQL connection. The pool key combines the logical database and backend user. Two logical databases can therefore reach the same PostgreSQL database and have separate pools.

## When a backend can serve another client

PostgreSQL reports the transaction state in `ReadyForQuery`. An idle result means that PostgreSQL finished a request outside a transaction. Inside a transaction, even a failed statement leaves the client responsible for ending that transaction. Giving the connection to another client at that point would put the second client's query inside the first client's transaction.

A client can also have several requests in flight. One idle reply can arrive while PostgreSQL still owes another reply to the same client. In the extended protocol a driver can send part of a batch and flush its replies before sending Sync to end the batch. The pooler tracks completed requests, open batches, and pending prepared-statement replies. Once all three settle and PostgreSQL reports an idle transaction, the pooler can release the backend. A cancellation still in progress can delay that release, so it cannot reach another client's work.

## What survives a backend change

The client and each backend have separate copies of tracked parameters. When the pooler assigns a backend, it compares the copies and applies the differences before sending the client's query. A driver can therefore observe the same tracked setting across two transactions even if PostgreSQL runs them in different processes.

Protocol-level prepared statements also have two names. The client chooses one within its connection. The pooler chooses one on each backend. Another client can use the same client-side name for different SQL. When a backend lacks a statement, the pooler sends a Parse message before using it and keeps the extra reply out of the client's response stream.

Temporary tables and `LISTEN` subscriptions belong to a PostgreSQL session. They can disappear from a client's view after the transaction switches backends. Conversely, a client that happens to reuse a backend can encounter state another client left there. A reset query can clear state on release. It cannot move an object to the next backend. Applications that require continuous ownership of a PostgreSQL session need a dedicated PostgreSQL connection. See the [client protocol](../reference/protocol.md) and [pool limits and maintenance](../reference/pooling.md).

The [session event loop](../../src/transaction.rs) owns the attached backend and interprets its transaction state. The [statement translator](../../src/txn_prepared.rs) tracks pending replies in order. Both must agree that the exchange finished before the [pool](../../src/txn_pool.rs) can reuse the connection.
