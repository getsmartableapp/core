#!/usr/bin/env bash
# Builds dart/bin/isolate_end_check.dart ahead of time, as the app's release
# build compiles the core's Dart side, and runs it: the end of an isolate that
# called `KeyCore.closeAllWhenThisIsolateEnds` closes every session, and
# nothing closes them before (docs/MEMORY_RESIDUE.md#tenth).
#
# Why a separate check: the JIT tests cannot see a static the AOT compiler
# drops, and the first release build with the close lost its finalizer that
# way (5 December 2026). The build hook builds the Rust crate for this Mac;
# nothing is fetched.
#
#   native/key_core/tool/check_isolate_end_aot.sh
set -euo pipefail

cd "$(dirname "$0")/../dart"
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

if ! RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true \
    dart build cli -t bin/isolate_end_check.dart -o "$out" >"$out/build.log" 2>&1; then
  cat "$out/build.log" >&2
  echo "check_isolate_end_aot: the AOT build failed" >&2
  exit 1
fi
"$out/bundle/bin/isolate_end_check"
