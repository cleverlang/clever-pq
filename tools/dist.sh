#!/usr/bin/env bash
# dist/: the drop-in files, regenerated from src/ by the compiler tools/clever.sh runs:
#   clever_pq.c          verified narrow and wide C, selected by the target's AVX-512 features
#   clever_pq.h          `clever header` (the exports' prototypes and host obligations)
#   clever_pq.wasm       `clever wasm --direct --require-noabort` (Clever's verified emitter)
#   clever_pq.llvm.wasm  `clever wasm --require-noabort` (LLVM SIMD128 route)
set -euo pipefail
cd "$(dirname "$0")/.."
d=${1:-dist}
mkdir -p "$d"
export CLEVER_TV=strict
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R src clever.toml "$work/"
sed 's/^const PQ_WIDE_SIMD: Bool = true$/const PQ_WIDE_SIMD: Bool = false/' \
  src/tuning/simd.clvr > "$work/src/tuning/simd.clvr"
if cmp -s src/tuning/simd.clvr "$work/src/tuning/simd.clvr"; then
  echo "dist: could not select the narrow SIMD profile" >&2
  exit 1
fi
tools/clever.sh c src/api.clvr --require-noabort -o "$work/wide.c" >/dev/null
tools/clever.sh c "$work/src/api.clvr" --require-noabort -o "$work/narrow.c" >/dev/null
{
  printf '%s\n' '#if defined(__x86_64__) && defined(__AVX512F__) && defined(__AVX512VL__) && defined(__AVX512BW__) && defined(__AVX512VBMI__) && defined(__AVX512VBMI2__)'
  cat "$work/wide.c"
  printf '%s\n' '#else'
  cat "$work/narrow.c"
  printf '%s\n' '#endif'
} > "$d/clever_pq.c"
tools/clever.sh header src/api.clvr -o "$d/clever_pq.h"
tools/clever.sh wasm src/api.clvr --direct --require-noabort -o "$d/clever_pq.wasm" > /dev/null
CLEVER_WASM_CFLAGS="-O3 -Wl,-z,stack-size=262144" \
  tools/clever.sh wasm src/api.clvr --require-noabort -o "$d/clever_pq.llvm.wasm" > /dev/null
echo "dist: $(wc -c < "$d/clever_pq.c" | tr -d ' ') B C, $(wc -c < "$d/clever_pq.wasm" | tr -d ' ') B direct wasm, $(wc -c < "$d/clever_pq.llvm.wasm" | tr -d ' ') B llvm wasm"
