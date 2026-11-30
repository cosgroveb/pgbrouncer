# Client admission and PostgreSQL capacity

An application can have an open client connection without occupying a PostgreSQL connection. The pooler therefore makes two separate decisions. At login it checks whether there is room for the client. When the client needs a backend it checks whether a pool can supply one.

The client consumes process capacity as soon as the pooler accepts the socket. Once the login names the database and user, the pooler can also reserve capacity for those identities. These reservations cover clients still authenticating and clients waiting for a backend. If a client exceeds its allowance, it receives a login error. Raising a PostgreSQL connection limit cannot fix that error.

On the PostgreSQL side, each pool shares the database allowance with other pools for that logical database. It also shares the backend user's allowance with pools that use the same role. A route with a fixed backend user can combine several application users into one pool. Each application user still has a separate client allowance. Backend capacity includes connections still opening, so simultaneous logins cannot each claim the same last slot.

Consider two routes for the same physical database, one for writes and one for reports. A cap on the logical reporting database leaves the write route's database allowance untouched. A cap on a backend role shared by both routes can constrain either route. The pooler counts connections in one daemon. During a rolling restart, both processes can have live PostgreSQL connections.

A client already admitted can wait for a backend when a pool is full. A reserve permits another connection after the client waits long enough, subject to the database and user allowances. Increasing the client limit alone lets more clients join that queue. The wait count in `SHOW POOLS` and the database and user counts show which decision limits progress. See [pool settings](../reference/pooling.md) and [how to diagnose a queue](../how-to/capacity.md).
