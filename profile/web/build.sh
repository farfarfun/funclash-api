#!/usr/bin/env bash
set -euo pipefail
src=$(cd "$(dirname "$0")/.." && pwd)
out=$(realpath "$1")
work=$(mktemp -d "${RUNNER_TEMP:?}/profile.XXXXXXXX")
cp -R "$src"/{src,Cargo.toml,Cargo.lock} "$work/"
cd "$work"
rustup target add wasm32-unknown-unknown
CARGO_PROFILE_RELEASE_STRIP=symbols CARGO_PROFILE_RELEASE_OPT_LEVEL=s \
  cargo rustc --locked --release --target wasm32-unknown-unknown --lib --crate-type cdylib
cp target/wasm32-unknown-unknown/release/funclash_profile.wasm "$out/funclash-api.wasm"
dart compile js -O2 --no-source-maps "$src/web/worker.dart" -o funclash-worker.js
cp funclash-worker.js "$out/"
node "$src/web/check.mjs" "$out"
