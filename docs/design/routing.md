# Backend selection and retirement

A database route identifies which PostgreSQL connections may serve a client. Host selection, DNS resolution, certificate verification, and PostgreSQL role checks answer different questions about each candidate.

A hostname can resolve to several addresses. The pooler connects to an address but keeps the configured hostname for certificate verification. Once PostgreSQL accepts the login, the pooler can run the route's initialization query. It then uses the status PostgreSQL reported to check the target. A primary can have read-only transactions by default. A route that requires writes must therefore check both the server role and the read-only setting. A matching address or a valid certificate alone cannot establish that the server can accept writes.

The pooler checks the target when it opens a PostgreSQL connection. It does not inspect each application's SQL to choose a host. Separate logical database names let an application request a writable server or a standby. Each route has a pool of its own, even when both lists contain the same hosts.

## Existing transactions during a change

An active transaction has state on one PostgreSQL process. A route change cannot move that state to another process. When an administrator reloads changed backend credentials or TLS settings, the pooler starts new work on connections that use the new settings. A transaction already on an old connection can finish. The pooler closes that connection on release. A DNS refresh that removes an address also marks its connections for retirement.

This distinction gives `RECONNECT` and `PAUSE` different effects. With `RECONNECT`, the pooler can open replacements while old transactions finish. With `PAUSE`, new work waits and the command completes after the selected backends close. `WAIT_CLOSE` lets an administrator wait for connections marked for retirement while healthy replacements remain in use. See [admin commands](../reference/admin.md) and [routing writes and reports](../how-to/route.md).

The [pool registry](../../src/txn_registry.rs) reconciles logical routes after configuration changes. The [DNS cache](../../src/txn_dns.rs) tracks the resolved address in use, and [backend startup](../../src/txn_startup.rs) checks the server's status after login.
