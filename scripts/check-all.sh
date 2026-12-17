#!/usr/bin/env bash
# The full check suite. A checkpoint requires this to pass in a fresh clone (scripts/checkpoint.sh).
set -euo pipefail
cd "$(dirname "$0")/.."
step() { echo; echo "=== $* ==="; }
step install; bun install --frozen-lockfile --ignore-scripts
step lint; bun run lint
step typecheck; bun run typecheck
step validate; bun run validate
step unit; bun run test
# The API: its recorded answers, and its rules against those of checker/.
step api; (cd rust-api && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked --release)
step build; bun run build
step e2e; bun run e2e
echo; echo "ALL CHECKS PASSED"
