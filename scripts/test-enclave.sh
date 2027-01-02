#!/usr/bin/env bash
# Runs the tests that need an enclave: both guests in the real runtime, with Bitcoin Core.
# Arguments go to `cargo test`, such as the name of one test.
set -euo pipefail
cd "$(dirname "$0")/.."

# The tests make this network, and every node in it is gone when they end. If it is still in use,
# then by the node of a `vtxos up`, and it stays.
trap 'docker network rm vtxos-enclave >/dev/null 2>&1 || true' EXIT

scripts/build-guests.sh
cargo build --package vtxos
cd runtime-test/enclave
# Each test has a node and an enclave of its own.
RUST_TEST_THREADS="${RUST_TEST_THREADS:-4}" cargo test "$@"
