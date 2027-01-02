#!/usr/bin/env bash
# Builds the offchain and settlement guests to guests/target/wasm32-wasip2/release/.
#
# Both verify signatures with Bitcoin Core's C library, and compiling that for WebAssembly takes
# wasi-sdk: in $WASI_SDK or ~/wasi-sdk, where scripts/wasi-sdk.sh of the runtime's repository puts
# it.
set -euo pipefail
cd "$(dirname "$0")/../guests"

sdk="${WASI_SDK:-$HOME/wasi-sdk}"
if [[ ! -x "$sdk/bin/clang" ]]; then
    echo "there is no wasi-sdk in $sdk" >&2
    exit 1
fi
export CC_wasm32_wasip2="$sdk/bin/clang"
export AR_wasm32_wasip2="$sdk/bin/ar"
export CFLAGS_wasm32_wasip2="--sysroot=$sdk/share/wasi-sysroot"
cargo build --release "$@"
