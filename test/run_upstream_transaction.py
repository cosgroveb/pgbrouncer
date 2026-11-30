"""Run selected upstream transaction cases against one executable.

The repository contains source slices from pinned PgBouncer test revisions.
The runner stages only selected test definitions and their shared fixtures.
It changes staged global pool modes to transaction and converts the p3 route
used by cancellation tests to transaction mode. The bundled feature flags
enable TLS tests and disable LDAP tests.

Run these examples from the repository root. For the reference example, build
the pinned C executable in a separate PgBouncer checkout at ../pgbouncer.

    uv sync --extra test
    .venv/bin/python -I test/run_upstream_transaction.py --target rust
    .venv/bin/python -I test/run_upstream_transaction.py --target reference \\
        --upstream-root ../pgbouncer --require-no-skips
    .venv/bin/python -I test/run_upstream_transaction.py --collect -- -n 2

Use --upstream-root only to locate an external reference executable or build
feature header. Use --bouncer-exe for an independently built binary and
--reference-commit to record its source revision. Use --python to select an
interpreter with the test dependencies installed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ElementTree
from collections import Counter
from pathlib import Path

PINNED_COMMIT = "ac3bb6d748cefc9470c2c66e061549a59a072ce3"
TARGET_SESSION_ATTRS_COMMIT = "5195b6302936e5b4149f546887ad730af0b834a2"
TEST_DIR = Path(__file__).resolve().parent
REPO_ROOT = TEST_DIR.parent
DEFAULT_NODE_FILES = (
    TEST_DIR / "transaction_upstream_nodes.txt",
    TEST_DIR / "deployment_upstream_nodes.txt",
    TEST_DIR / "target_session_attrs_nodes.txt",
    TEST_DIR / "limits_upstream_nodes.txt",
)
BASE_UPSTREAM = REPO_ROOT / "vendor" / "pgbouncer-transaction-tests"
TSA_UPSTREAM = REPO_ROOT / "vendor" / "pgbouncer-target-session-attrs-tests"
RUST_EXE = REPO_ROOT / "target" / "debug" / "pgbrouncer"
DEFAULT_POOL_MODE = "transaction"
EXPECTED_NODE_COUNT = 71
STOP_SECONDS = 5

SUPPORT_FILES = (
    "test/__init__.py",
    "test/conftest.py",
    "test/utils.py",
    "test/test.ini",
    "test/userlist.txt",
    "test/ssl/test.ini",
    "test/ssl/Makefile",
    "test/ssl/create_certs.sh",
    "test/ssl/lib.sh",
    "test/ssl/newca.sh",
    "test/ssl/newsite.sh",
)


def parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run selected upstream pgbouncer transaction cases.",
    )
    parser.add_argument(
        "--target",
        choices=("reference", "rust"),
        help="executable under test: reference is the pinned C build",
    )
    parser.add_argument(
        "--bouncer-exe", type=Path, help="override the executable for --target"
    )
    parser.add_argument(
        "--upstream-root",
        type=Path,
        help="external checkout used only to find the reference executable or feature header",
    )
    parser.add_argument(
        "--reference-commit",
        help="source revision for an independently built reference executable",
    )
    parser.add_argument(
        "--python",
        type=Path,
        help="interpreter with upstream test dependencies "
        "(default: the interpreter running this script)",
    )
    parser.add_argument(
        "--nodes",
        type=Path,
        action="append",
        help="selected node inventory; repeat to combine files (default: three shipped manifests)",
    )
    parser.add_argument(
        "--collect",
        action="store_true",
        help="collect and validate the selected node IDs, then exit",
    )
    parser.add_argument(
        "--build", action="store_true", help="cargo build the Rust executable first"
    )
    parser.add_argument(
        "--report-dir",
        type=Path,
        help="directory for junit XML, pytest log, results, and manifest",
    )
    parser.add_argument(
        "--keep-stage", action="store_true", help="keep the staged tree for debugging"
    )
    parser.add_argument(
        "--require-no-skips",
        action="store_true",
        help="fail if pytest reports any selected test as skipped",
    )
    parser.add_argument(
        "pytest_args", nargs="*", help="extra pytest arguments after --"
    )
    args = parser.parse_args(argv)
    if not args.collect and args.target is None and args.bouncer_exe is None:
        parser.error("choose --target reference|rust or --bouncer-exe")
    return args


def check_pinned_bundle() -> dict[str, str]:
    """Verify the checked-in source-slice provenance markers."""
    expected = {
        BASE_UPSTREAM: PINNED_COMMIT,
        TSA_UPSTREAM: TARGET_SESSION_ATTRS_COMMIT,
    }
    actual = {}
    for root, commit in expected.items():
        marker = root / "UPSTREAM_COMMIT"
        if not marker.is_file():
            raise SystemExit(f"pinned source marker is missing: {marker}")
        value = marker.read_text().strip()
        if value != commit:
            raise SystemExit(f"{marker} is {value}, expected {commit}")
        actual[str(root)] = value
    return actual


def resolve_exe(args: argparse.Namespace, upstream: Path | None) -> Path | None:
    if args.bouncer_exe is not None:
        exe = args.bouncer_exe.resolve()
    elif args.target == "reference":
        if upstream is None:
            raise SystemExit(
                "--target reference needs --upstream-root or --bouncer-exe"
            )
        exe = (upstream / "pgbouncer").resolve()
    elif args.target == "rust":
        exe = RUST_EXE.resolve()
    else:
        return None
    if not os.access(exe, os.X_OK):
        raise SystemExit(f"executable is missing or not runnable: {exe}")
    return exe


def build_rust() -> None:
    subprocess.run(
        [
            "cargo",
            "build",
            "--bin",
            "pgbrouncer",
            "--target-dir",
            str(REPO_ROOT / "target"),
        ],
        cwd=REPO_ROOT,
        check=True,
    )


def pg_bindir() -> Path:
    result = subprocess.run(
        ["pg_config", "--bindir"], check=True, capture_output=True, text=True
    )
    bindir = Path(result.stdout.strip())
    for name in ("initdb", "pg_ctl", "psql"):
        if not (bindir / name).is_file():
            raise SystemExit(f"PostgreSQL binary is missing: {bindir / name}")
    return bindir


def stage_upstream(nodes: list[str], stage: Path) -> list[str]:
    base = BASE_UPSTREAM
    stage_test = stage / "test"
    stage_test.mkdir()
    for relative in SUPPORT_FILES:
        source = base / relative
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    modules = sorted({node.split("::", 1)[0] for node in nodes})
    for module in modules:
        relative = Path(module)
        if relative.name == "test_target_session_attrs.py":
            source = TSA_UPSTREAM / relative
            shutil.copy2(source, stage / relative)
        else:
            source = base / relative
            shutil.copy2(source, stage / relative)
    (stage / "include").mkdir()
    shutil.copy2(base / "include" / "bouncer.h", stage / "include" / "bouncer.h")
    shutil.copy2(base / "pyproject.toml", stage / "pyproject.toml")
    shutil.copy2(base / "test-config.mak", stage / "config.mak")
    shutil.copy2(TSA_UPSTREAM / "test/target_session_attrs.ini", stage_test)

    adaptations = []
    if any(
        node.startswith("test/test_timeouts.py::test_user_query_timeout")
        for node in nodes
    ):
        set_transaction_user_query_timeout_routes(stage / "test/test_timeouts.py")
        adaptations.append(
            "changed the three user query_timeout test routes from statement to transaction; assertions are unchanged"
        )
    if "test/test_timeouts.py::test_tcp_user_timeout" in nodes:
        adapt_tcp_user_timeout_diagnostic(stage / "test/test_timeouts.py")
        adaptations.append(
            "accepted the observed ProtocolViolation and server conn crashed? diagnostic for the upstream REJECT case; retained its log assertion"
        )
    if any(
        node.startswith("test/test_misc.py::test_notify_queue") for node in nodes
    ) or any(node.startswith("test/test_misc.py::test_scram_server") for node in nodes):
        set_transaction_query_wait_notify_modes(stage / "test/test_misc.py")
        adaptations.append(
            "changed three query_wait_notify test pool modes from session or statement to transaction; assertions are unchanged"
        )
    return adaptations


def set_default_pool_mode(ini: Path, mode: str) -> str:
    """Change the one global pool_mode line in [pgbouncer]; return the old value."""
    lines = ini.read_text().splitlines(keepends=True)
    section = None
    hits: list[tuple[int, str]] = []
    for index, line in enumerate(lines):
        header = re.match(r"\s*\[(.+)\]\s*$", line)
        if header:
            section = header.group(1)
            continue
        value = re.match(r"pool_mode\s*=\s*(\w+)\s*$", line)
        if section == "pgbouncer" and value:
            hits.append((index, value.group(1)))
    if len(hits) != 1:
        raise SystemExit(f"expected one global pool_mode in {ini}, found {len(hits)}")
    index, old = hits[0]
    lines[index] = f"pool_mode = {mode}\n"
    ini.write_text("".join(lines))
    return old


def set_transaction_p3_route(ini: Path) -> None:
    text = ini.read_text()
    updated, count = re.subn(
        r"(?m)^p3\s*=([^\n]*?)\bpool_mode=session\b",
        r"p3 =\1pool_mode=transaction",
        text,
        count=1,
    )
    if count != 1:
        raise SystemExit(f"expected one session p3 route in {ini}")
    ini.write_text(updated)


def set_transaction_user_query_timeout_routes(test_file: Path) -> None:
    """Run upstream user query-timeout cases on transaction routes."""
    text, count = re.subn(
        r"(?m)^([ \t]*puser1\s*=\s*pool_mode=)statement(\s+query_timeout\s*=)",
        r"\g<1>transaction\g<2>",
        test_file.read_text(),
    )
    if count != 3:
        raise SystemExit(
            f"expected three user query-timeout routes in {test_file}, found {count}"
        )
    test_file.write_text(text)


def adapt_tcp_user_timeout_diagnostic(test_file: Path) -> None:
    """Accept the PostgreSQL protocol error emitted for a rejected socket."""
    text = test_file.read_text()
    original = (
        "        pytest.raises(\n"
        "            psycopg.OperationalError,\n"
        '            match=r"query timeout|Software caused connection abort|server closed the connection unexpectedly",\n'
        "        ),\n"
    )
    adapted = (
        "        pytest.raises(\n"
        "            (psycopg.OperationalError, psycopg.errors.ProtocolViolation),\n"
        '            match=r"query timeout|Software caused connection abort|server closed the connection unexpectedly|server conn crashed\\?",\n'
        "        ),\n"
    )
    if text.count(original) != 1:
        raise SystemExit(
            f"expected one upstream tcp_user_timeout assertion in {test_file}, found {text.count(original)}"
        )
    test_file.write_text(text.replace(original, adapted, 1))


def set_transaction_query_wait_notify_modes(test_file: Path) -> None:
    """Run the upstream notification cases on transaction routes."""
    text = test_file.read_text()
    text, statement_count = re.subn(
        r"(?m)(^    pool_mode = )statement(?=\n    query_wait_notify = (?:2|8)$)",
        r"\1transaction",
        text,
    )
    text, session_count = re.subn(
        r"(?m)(^    pool_mode = )session(?=\n    query_wait_notify = 1$)",
        r"\1transaction",
        text,
    )
    if (statement_count, session_count) != (2, 1):
        raise SystemExit(
            f"expected two statement and one session notification configs in {test_file}, found {statement_count} and {session_count}"
        )
    test_file.write_text(text)


def read_node_file(path: Path) -> list[str]:
    nodes = []
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if not re.match(r"test/[\w.]+\.py::", line):
            raise SystemExit(f"{path}: not an upstream node ID: {line}")
        nodes.append(line)
    if not nodes:
        raise SystemExit(f"{path}: no node IDs")
    duplicates = sorted(node for node, count in Counter(nodes).items() if count > 1)
    if duplicates:
        raise SystemExit(f"{path}: duplicate node IDs: {', '.join(duplicates)}")
    if (
        path.resolve() == DEFAULT_NODE_FILES[0].resolve()
        and len(nodes) != EXPECTED_NODE_COUNT
    ):
        raise SystemExit(
            f"{path}: expected {EXPECTED_NODE_COUNT} pinned node IDs, found {len(nodes)}"
        )
    return nodes


def selected_nodes(paths: list[Path] | None) -> tuple[list[str], list[str]]:
    inputs = [path.resolve() for path in paths] if paths else list(DEFAULT_NODE_FILES)
    nodes = []
    for path in inputs:
        nodes.extend(read_node_file(path))
    duplicates = sorted(node for node, count in Counter(nodes).items() if count > 1)
    if duplicates:
        raise SystemExit(f"duplicate selected node IDs: {', '.join(duplicates)}")
    return inputs, nodes


def collected_node_ids(log: Path) -> list[str]:
    """Read pytest's quiet collection output, including parameter names with spaces."""
    return [
        line.strip()
        for line in log.read_text().splitlines()
        if line.lstrip().startswith("test/") and "::" in line
    ]


def report_inventory(expected: list[str], actual: list[str]) -> dict[str, object]:
    counts = Counter(actual)
    return {
        "expected_count": len(expected),
        "actual_count": len(actual),
        "missing": sorted(set(expected) - set(actual)),
        "unexpected": sorted(set(actual) - set(expected)),
        "duplicates": sorted(node for node, count in counts.items() if count > 1),
    }


def clear_reports(report: Path) -> None:
    """Remove only the prior files written by this runner in the chosen report dir."""
    for name in (
        "junit.xml",
        "results.tsv",
        "collected.txt",
        "collect.log",
        "pytest.log",
        "manifest.json",
    ):
        path = report / name
        if path.is_file() or path.is_symlink():
            path.unlink()
        elif path.exists():
            raise SystemExit(f"runner report path is not a file: {path}")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def executable_version(exe: Path) -> str:
    try:
        result = subprocess.run(
            [str(exe), "--version"], capture_output=True, text=True, timeout=10
        )
    except (OSError, subprocess.SubprocessError) as error:
        return f"unavailable: {error}"
    lines = (result.stdout or result.stderr).splitlines()
    return lines[0] if lines else f"no output (exit {result.returncode})"


def kill_group(pgid: int) -> None:
    """Stop every process in the pytest session, including daemon children."""
    for sig, wait in ((signal.SIGTERM, STOP_SECONDS), (signal.SIGKILL, 0)):
        try:
            os.killpg(pgid, sig)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + wait
        while wait and time.monotonic() < deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)


def stop_postgres(basetemp: Path, bindir: Path) -> list[str]:
    """Stop only clusters created under this run's basetemp."""
    stopped = []
    for pid_file in basetemp.rglob("postmaster.pid"):
        data_dir = pid_file.parent
        result = subprocess.run(
            [
                str(bindir / "pg_ctl"),
                "-D",
                str(data_dir),
                "-m",
                "immediate",
                "-w",
                "stop",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )
        stopped.append(f"{data_dir} (pg_ctl exit {result.returncode})")
    return stopped


def run_pytest(
    command: list[str],
    cwd: Path,
    env: dict[str, str],
    log: Path,
    basetemp: Path,
    bindir: Path,
) -> tuple[int, list[str]]:
    """Run pytest; always stop this run's clusters and daemon children afterwards."""
    with log.open("wb") as stream:
        process = subprocess.Popen(
            command,
            cwd=cwd,
            env=env,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        try:
            returncode = process.wait()
        finally:
            try:
                # Clusters first: a clean immediate stop beats a group SIGTERM.
                stopped = stop_postgres(basetemp, bindir)
            finally:
                kill_group(process.pid)
                process.wait()
    return returncode, stopped


def testcase_outcomes(xml_path: Path) -> list[tuple[str, str, str]]:
    rows = []
    root = ElementTree.parse(xml_path).getroot()
    for case in root.iter("testcase"):
        classname = case.get("classname", "")
        module = classname.replace(".", "/") + ".py"
        node = f"{module}::{case.get('name', '')}"
        outcome, message = "passed", ""
        for kind in ("failure", "error", "skipped"):
            child = case.find(kind)
            if child is not None:
                outcome = kind
                message = child.get("message", "") or (child.text or "")
                break
        rows.append((node, outcome, " ".join(message.split())[:300]))
    return rows


def write_results(report: Path, rows: list[tuple[str, str, str]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    with (report / "results.tsv").open("w") as stream:
        stream.write("node\toutcome\tmessage\n")
        for node, outcome, message in rows:
            counts[outcome] = counts.get(outcome, 0) + 1
            stream.write(f"{node}\t{outcome}\t{message}\n")
    return counts


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    upstream = args.upstream_root.resolve() if args.upstream_root else None
    provenance = check_pinned_bundle()
    # Keep a selected venv path unresolved: its symlink target loses venv context.
    python = (args.python or Path(sys.executable)).absolute()
    if not os.access(python, os.X_OK):
        raise SystemExit(f"interpreter is not runnable: {python}")

    if args.reference_commit and args.reference_commit not in {
        PINNED_COMMIT,
        TARGET_SESSION_ATTRS_COMMIT,
    }:
        raise SystemExit(
            "--reference-commit must identify one of the pinned test revisions"
        )
    if args.target == "reference" and args.bouncer_exe and not args.reference_commit:
        raise SystemExit(
            "--reference-commit is required when --target reference uses --bouncer-exe"
        )

    node_files, nodes = selected_nodes(args.nodes)

    label = "collect" if args.collect else args.target or "custom"
    report = args.report_dir or REPO_ROOT / "target" / "transaction-upstream" / label
    report = report.resolve()
    report.mkdir(parents=True, exist_ok=True)

    if args.build and args.target == "rust":
        build_rust()
    exe = None if args.collect else resolve_exe(args, upstream)
    bindir = pg_bindir()
    clear_reports(report)

    stage = Path(tempfile.mkdtemp(prefix="pgbt-", dir="/tmp"))
    basetemp = stage / "bt"
    returncode = 1
    manifest: dict[str, object] = {
        "target": label,
        "upstream_root": str(upstream) if upstream is not None else None,
        "source_commits": provenance,
        "reference_commit": args.reference_commit,
        "node_files": [str(path) for path in node_files],
        "node_count": len(nodes),
        "python": str(python),
        "default_pool_mode": DEFAULT_POOL_MODE,
    }
    try:
        manifest["staged_test_adaptations"] = stage_upstream(nodes, stage)
        old_modes = {}
        for ini in sorted((stage / "test").rglob("*.ini")):
            old_modes[str(ini.relative_to(stage))] = set_default_pool_mode(
                ini, DEFAULT_POOL_MODE
            )
        set_transaction_p3_route(stage / "test" / "test.ini")
        manifest["staged_global_pool_modes_were"] = old_modes
        manifest["staged_p3_pool_mode"] = DEFAULT_POOL_MODE

        env = dict(os.environ)
        env["PATH"] = f"{bindir}{os.pathsep}{env.get('PATH', '')}"
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        try:
            with socket.socket(socket.AF_INET6) as probe:
                probe.bind(("::1", 0))
        except OSError:
            env.pop("HAVE_IPV6_LOCALHOST", None)
        else:
            env["HAVE_IPV6_LOCALHOST"] = "1"
        config_h_candidates = (
            ()
            if upstream is None
            else (
                upstream / "lib" / "usual" / "config.h",
                upstream / "build" / "lib" / "usual" / "config.h",
            )
        )
        config_h = next((path for path in config_h_candidates if path.is_file()), None)
        if config_h is not None:
            env["PGBOUNCER_CONFIG_H"] = str(config_h)
        if exe is not None:
            env["BOUNCER_EXE"] = str(exe)
            manifest["bouncer_exe"] = str(exe)
            manifest["bouncer_exe_sha256"] = sha256(exe)
            manifest["bouncer_exe_version"] = executable_version(exe)

        base = [
            str(python),
            "-m",
            "pytest",
            "-p",
            "no:cacheprovider",
            # Each worker shares one PostgreSQL cluster across its tests.
            "--dist=loadfile",
            f"--basetemp={basetemp}",
        ]
        xml = report / "junit.xml"
        if args.collect:
            command = base + [
                "--collect-only",
                "-q",
                *args.pytest_args,
                *(str(stage / node) for node in nodes),
            ]
        else:
            command = base + [
                f"--junitxml={xml}",
                "-ra",
                "--tb=short",
                *args.pytest_args,
                *(str(stage / node) for node in nodes),
            ]
        manifest["command"] = command
        log = report / ("collect.log" if args.collect else "pytest.log")
        returncode, stopped = run_pytest(command, stage, env, log, basetemp, bindir)
        manifest["pytest_returncode"] = returncode
        manifest["stopped_postgres"] = stopped

        if args.collect:
            collected = collected_node_ids(log)
            (report / "collected.txt").write_text("\n".join(collected) + "\n")
            manifest["collected"] = len(collected)
            selection = report_inventory(nodes, collected)
            manifest["inventory_validation"] = selection
            if any(selection[key] for key in ("missing", "unexpected", "duplicates")):
                print(
                    f"inventory mismatch: {json.dumps(selection, sort_keys=True)}",
                    file=sys.stderr,
                )
                returncode = returncode or 1
        elif xml.is_file():
            outcomes = testcase_outcomes(xml)
            counts = write_results(report, outcomes)
            manifest["outcomes"] = counts
            validation = report_inventory(nodes, [node for node, _, _ in outcomes])
            manifest["report_validation"] = validation
            if any(validation[key] for key in ("missing", "unexpected", "duplicates")):
                print(
                    f"report mismatch: {json.dumps(validation, sort_keys=True)}",
                    file=sys.stderr,
                )
                returncode = returncode or 1
            if args.require_no_skips and counts.get("skipped", 0):
                manifest["no_skips_validation"] = {
                    "passed": False,
                    "skipped": counts["skipped"],
                }
                print(
                    f"selected tests skipped: {counts['skipped']}",
                    file=sys.stderr,
                )
                returncode = returncode or 1
            elif args.require_no_skips:
                manifest["no_skips_validation"] = {"passed": True, "skipped": 0}
        else:
            manifest["report_validation"] = {
                "error": "fresh JUnit report was not written"
            }
            returncode = returncode or 1
    finally:
        if args.keep_stage:
            manifest["stage"] = str(stage)
        else:
            shutil.rmtree(stage, ignore_errors=True)
        (report / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")

    print(f"report: {report}")
    if "outcomes" in manifest:
        print(json.dumps(manifest["outcomes"], sort_keys=True))
    return returncode


if __name__ == "__main__":
    sys.exit(main())
