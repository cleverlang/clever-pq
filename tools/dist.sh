#!/usr/bin/env bash
# dist/: the drop-in files, regenerated from src/ by the compiler tools/clever.sh runs:
#   clever_pq.c          `clever c --require-noabort` (one translation unit, no dependencies)
#   clever_pq.h          `clever header` (the exports' prototypes and host obligations)
#   clever_pq.wasm       `clever wasm --direct --require-noabort` (Clever's verified emitter)
#   clever_pq.llvm.wasm  `clever wasm --require-noabort` (LLVM SIMD128 route)
set -euo pipefail
cd "$(dirname "$0")/.."
d=${1:-dist}
mkdir -p "$d"
export CLEVER_TV=strict
tools/clever.sh c src/api.clvr --require-noabort -o "$d/clever_pq.c" > /dev/null
tools/clever.sh header src/api.clvr -o "$d/clever_pq.h"
tools/clever.sh wasm src/api.clvr --direct --require-noabort -o "$d/clever_pq.wasm" > /dev/null
CLEVER_WASM_CFLAGS="-O3 -Wl,-z,stack-size=262144" \
  tools/clever.sh wasm src/api.clvr --require-noabort -o "$d/clever_pq.llvm.wasm" > /dev/null
echo "dist: $(wc -c < "$d/clever_pq.c" | tr -d ' ') B C, $(wc -c < "$d/clever_pq.wasm" | tr -d ' ') B direct wasm, $(wc -c < "$d/clever_pq.llvm.wasm" | tr -d ' ') B llvm wasm"
