# Client and backend identity

The pooler accepts a client login and opens a separate PostgreSQL connection. Each side can require a different proof of identity. The client can finish authentication with the pooler even when the credentials available for the outgoing PostgreSQL connection are unsuitable.

## Which role reaches PostgreSQL

Without a fixed backend user, the pooler connects to PostgreSQL under the client's login name. PostgreSQL can enforce that role's privileges. If a route sets `user=`, PostgreSQL sees the fixed role for all clients on that route. The pooler can still authenticate individual clients and enforce their client limits, but PostgreSQL executes their queries with the fixed role's privileges.

## What a verifier proves

A PostgreSQL SCRAM verifier contains a salt, an iteration count, and keys derived from the password. It lets the pooler verify a client's proof without storing the password itself. Two verifiers derived independently from the same password can use different salts.

When both legs use SCRAM and the client connects as its own PostgreSQL role, the pooler can use the successful client's proof with the **matching PostgreSQL verifier** to authenticate the outgoing connection. The backend must challenge it with the same salt and iteration count. A fixed-user route requires credentials for its own backend role. A verifier by itself cannot supply that role's password.

## Which connection is encrypted

**Can**

- A protected Unix socket directory can restrict which OS users reach the listener.
- SCRAM can require those users to prove knowledge of the role's password. With trust authentication, anyone who can reach the socket can claim a listed login allowed by the applicable rule.

**Cannot**

- SCRAM cannot encrypt application queries or results on the frontend connection.
- Backend TLS cannot protect traffic between the application and the pooler.

Backend TLS protects a different connection. In `verify-full` mode the pooler checks the certificate chain and the selected hostname before sending PostgreSQL credentials. That check authenticates the PostgreSQL server to the pooler. See [authentication and backend connections](../reference/connections.md) and [how to authenticate local clients](../how-to/access.md).
