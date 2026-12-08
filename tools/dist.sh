#!/usr/bin/env bash
# Build the unified C/header and both Wasm modules with strict validation.
set -euo pipefail
cd "$(dirname "$0")/.."
d=${1:-dist}
mkdir -p "$d"
export CLEVER_TV=strict
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R src clever.toml "$work/"
entry="$work/src/api.clvr"
select_profile() {
  sed -E "s/^const PQ_SLH_PROFILE: U32 = [012]$/const PQ_SLH_PROFILE: U32 = $1/" \
    src/tuning/slh.clvr > "$work/src/tuning/slh.clvr"
  sed -E "s/^const PQ_WIDE_SIMD: Bool = (true|false)$/const PQ_WIDE_SIMD: Bool = $2/" \
    src/tuning/simd.clvr > "$work/src/tuning/simd.clvr"
  grep -qx "const PQ_SLH_PROFILE: U32 = $1" "$work/src/tuning/slh.clvr"
  grep -qx "const PQ_WIDE_SIMD: Bool = $2" "$work/src/tuning/simd.clvr"
}
select_profile 1 true
tools/clever.sh c "$entry" --require-noabort -o "$work/wide.c" >/dev/null
select_profile 0 false
tools/clever.sh c "$entry" --require-noabort -o "$work/narrow.c" >/dev/null

{
  cat <<'CPP'
#if defined(__x86_64__) && defined(__AVX512F__) && defined(__AVX512VL__) && defined(__AVX512BW__) && defined(__AVX512DQ__) && defined(__AVX512VBMI__) && defined(__AVX512VBMI2__) && defined(__SHA__)
CPP
  sed '/^ \* .*__builtin_trap():/d' "$work/wide.c"
  printf '%s\n' '#else'
  sed '/^ \* .*__builtin_trap():/d' "$work/narrow.c"
  printf '%s\n' '#endif'
} > "$work/clever_pq.c"
tools/clever.sh header "$entry" -o "$work/clever_pq.h"
select_profile 2 false
tools/clever.sh wasm "$entry" --direct --require-noabort -o "$work/clever_pq.wasm" >/dev/null
CLEVER_WASM_CFLAGS="-O3 -Wl,-z,stack-size=262144" \
  tools/clever.sh wasm "$entry" --require-noabort -o "$work/clever_pq.llvm.wasm" >/dev/null
for f in clever_pq.c clever_pq.h clever_pq.wasm clever_pq.llvm.wasm; do
  mv "$work/$f" "$d/$f"
done
ls -lh "$d"/clever_pq.{c,h,wasm,llvm.wasm}
