#!/usr/bin/env bash
# dist/: the drop-in files, regenerated from src/ by the compiler tools/clever.sh runs:
#   clever_pq.c          verified narrow and wide C, selected by the target's AVX-512 features
#   clever_pq.h          `clever header` (the exports' prototypes and host obligations)
#   clever_pq.wasm       `clever wasm --direct --require-noabort` (Clever's verified emitter)
#   clever_pq.llvm.wasm  `clever wasm --require-noabort` (LLVM SIMD128 route)
#   clever_slhdsa.*     standalone SLH-DSA with profiles 0 (narrow C),
#                      1 (AVX-512 + SHA-NI C), and 2 (both Wasm routes)
set -euo pipefail
cd "$(dirname "$0")/.."
d=${1:-dist}
mkdir -p "$d"
export CLEVER_TV=strict
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R src clever.toml "$work/"
select_slh() {
  sed "s/^const PQ_SLH_PROFILE: U32 = [012]$/const PQ_SLH_PROFILE: U32 = $1/" \
    src/tuning/slh.clvr > "$work/src/tuning/slh.clvr"
  if [[ $(grep -cx "const PQ_SLH_PROFILE: U32 = $1" "$work/src/tuning/slh.clvr") != 1 ]]; then
    echo "dist: could not select SLH-DSA profile $1" >&2
    exit 1
  fi
}
emit_c() {
  tools/clever.sh c "$work/src/api.clvr" --require-noabort -o "$work/pq-$1.c" >/dev/null
  tools/clever.sh c "$work/src/slhdsa/api.clvr" --require-noabort -o "$work/slhdsa-$1.c" >/dev/null
}
select_slh 1
emit_c wide
sed 's/^const PQ_WIDE_SIMD: Bool = true$/const PQ_WIDE_SIMD: Bool = false/' \
  src/tuning/simd.clvr > "$work/src/tuning/simd.clvr"
if cmp -s src/tuning/simd.clvr "$work/src/tuning/simd.clvr"; then
  echo "dist: could not select the narrow SIMD profile" >&2
  exit 1
fi
select_slh 0
emit_c narrow
write_c() {
  {
    printf '#if %s\n' "$2"
    cat "$work/$1-wide.c"
    printf '%s\n' '#else'
    cat "$work/$1-narrow.c"
    printf '%s\n' '#endif'
  } > "$d/clever_$1.c"
}
avx512='defined(__x86_64__) && defined(__AVX512F__) && defined(__AVX512VL__) && defined(__AVX512BW__) && defined(__AVX512VBMI__) && defined(__AVX512VBMI2__)'
write_c pq "$avx512"
write_c slhdsa "$avx512 && defined(__AVX512DQ__) && defined(__SHA__)"
cp src/tuning/simd.clvr "$work/src/tuning/simd.clvr"
select_slh 2
emit_abi() {
  local entry=$1 stem=$2
  tools/clever.sh header "$entry" -o "$d/$stem.h"
  tools/clever.sh wasm "$entry" --direct --require-noabort -o "$d/$stem.wasm" > /dev/null
  CLEVER_WASM_CFLAGS="-O3 -Wl,-z,stack-size=262144" \
    tools/clever.sh wasm "$entry" --require-noabort -o "$d/$stem.llvm.wasm" > /dev/null
  echo "dist: $stem $(wc -c < "$d/$stem.c" | tr -d ' ') B C, $(wc -c < "$d/$stem.wasm" | tr -d ' ') B direct wasm, $(wc -c < "$d/$stem.llvm.wasm" | tr -d ' ') B llvm wasm"
}
emit_abi "$work/src/api.clvr" clever_pq
emit_abi "$work/src/slhdsa/api.clvr" clever_slhdsa
