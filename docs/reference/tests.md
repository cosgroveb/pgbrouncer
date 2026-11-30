# Test commands and reports

| Command | Scope |
| --- | --- |
| `cargo test --locked` | Runs the Rust tests with the versions in `Cargo.lock`. |
| `./test/run-integration.sh` | Builds the debug executable and runs the repository's Python tests against it. Arguments go to pytest. The fixtures start PostgreSQL and the pooler. |
| `.venv/bin/python -I test/run_upstream_transaction.py` | Stages PostgreSQL pooler tests from the two bundled PgBouncer revisions. Requires a target or `--collect`. |

## Upstream runner

The default selection combines the [transaction](../../test/transaction_upstream_nodes.txt), [deployment](../../test/deployment_upstream_nodes.txt), [target selection](../../test/target_session_attrs_nodes.txt), and [limits and authentication](../../test/limits_upstream_nodes.txt) inventories. Each noncomment line identifies a pytest case. The runner checks the bundled revision markers before staging the tests. The [base test bundle](../../vendor/pgbouncer-transaction-tests/TEST_SOURCE.md) and [target selection bundle](../../vendor/pgbouncer-target-session-attrs-tests/TEST_SOURCE.md) have separate source revisions.

| Option | Effect |
| --- | --- |
| `--collect` | Collects the selected cases and checks for missing, unexpected or duplicate cases. |
| `--target rust`, `--build` | Selects the local debug binary. Adding `--build` builds it first. |
| `--target reference --upstream-root DIR` | Selects the C executable named `pgbouncer` in that directory. The runner can use the external checkout's build feature header. |
| `--bouncer-exe FILE` | Selects an existing executable. A reference target with this option requires `--reference-commit` and one of the two pinned revisions. |
| `--nodes FILE` | Replaces the default selection. Repeating the option combines inventories. The runner rejects duplicate case IDs. |
| `--report-dir DIR` | Writes the report to this directory. Each run replaces the previous runner reports there. The default is `target/transaction-upstream/` followed by the target name, `custom` or `collect`. |
| `--keep-stage` | Retains the temporary test tree and records its path in the manifest. |
| `--require-no-skips` | Fails an execution run if pytest skips any selected case. |
| `--python FILE` | Selects the Python interpreter with the test dependencies. The default is the interpreter running the script. |
| `-- ARGS` | Passes additional arguments to pytest. With multiple pytest workers, the default `--dist=loadfile` keeps each file on one worker. |

The runner changes pool modes in the staged fixtures to exercise transaction pooling. It also adapts a TCP rejection test to accept the client's protocol error while retaining the pooler's log check. The manifest records the changes for the selected cases.

A collection writes `collected.txt`, `collect.log`, and `manifest.json`. An execution writes `pytest.log`, `junit.xml`, `results.tsv`, and `manifest.json`. The manifest records the executable's SHA-256 digest, selected inventories, and reported outcomes. The tab-separated results give the case ID, outcome, and diagnostic. The runner compares reported case IDs with the selection.
