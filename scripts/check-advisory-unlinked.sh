#!/usr/bin/env bash
# Verifies that the code affected by two advisories ignored in deny.toml is
# not linked; if this check ever fails, the exception is no longer valid and
# must be revisited.
# * RUSTSEC-2026-0387: crypto-bigint 0.5, pulled in transitively by
#   opaque-ke 4 / elliptic-curve 0.13, must not be linked into lk-auth.
# * RUSTSEC-2026-0620: the AVX-512 backend of curve25519-dalek 4.1.3, which
#   that version compiles only with a nightly compiler (`cfg(nightly)` set by
#   its build script). Release builds use the pinned stable toolchain; the
#   AVX2 backend is the reference that the vector code is compiled at all.
#   Any AVX-512 symbol fails the check, whichever version it comes from
#   (5.1.0, used by ed25519-dalek, is fixed and compiles that backend only
#   when AVX-512 target features are enabled at compile time; we never do).
#
# Method: build the lk-auth test binaries with every crate unoptimized (no
# inlining can hide functions), then count symbols from the affected crate.
set -euo pipefail

target_dir="${CARGO_TARGET_DIR:-target}/advisory-check"
CARGO_TARGET_DIR="$target_dir" cargo test -p lk-auth --locked --no-run \
  --config 'profile.dev.package."*".opt-level=0' >/dev/null 2>&1

status=0
checked=0
for bin in "$target_dir"/debug/deps/opaque-*; do
  [[ -f "$bin" && -x "$bin" ]] || continue
  checked=$((checked + 1))
  symbols=$(nm -C "$bin")
  affected=$(grep -c 'crypto_bigint' <<<"$symbols" || true)
  reference=$(grep -c 'curve25519_dalek' <<<"$symbols" || true)
  avx512=$(grep -cE 'avx512|backend::vector::ifma' <<<"$symbols" || true)
  avx2=$(grep -cE 'spec_avx2|backend::vector::avx2' <<<"$symbols" || true)
  echo "$(basename "$bin"): crypto_bigint symbols=$affected (curve25519_dalek symbols=$reference); AVX-512 backend symbols=$avx512 (AVX2 backend symbols=$avx2)"
  if [[ "$reference" -eq 0 || "$avx2" -eq 0 ]]; then
    echo "error: reference symbols missing; the check itself is broken" >&2
    status=1
  fi
  if [[ "$affected" -ne 0 ]]; then
    echo "error: crypto_bigint code is linked; RUSTSEC-2026-0387 exception is invalid" >&2
    status=1
  fi
  if [[ "$avx512" -ne 0 ]]; then
    echo "error: the AVX-512 backend is linked; RUSTSEC-2026-0620 exception is invalid" >&2
    status=1
  fi
done
if [[ "$checked" -eq 0 ]]; then
  echo "error: no lk-auth test binary found" >&2
  status=1
fi
exit "$status"
