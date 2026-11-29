#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
project_root=$(CDPATH= cd -- "$script_dir/.." && pwd)

cd "$project_root"
cargo build --target-dir "$project_root/target" --bin pgbrouncer

PGBROUNCER_PROJECT_ROOT=$project_root
PGBROUNCER_BIN=$project_root/target/debug/pgbrouncer
export PGBROUNCER_PROJECT_ROOT PGBROUNCER_BIN

exec uv run --locked --project "$project_root" --extra test -- python -m pytest "$project_root/test" "$@"
