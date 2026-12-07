#!/usr/bin/env bash
# Full verification gate for clever-pq:
#  1. Obligations: clever check; 13 Clever kernel laws; 199+ standalone Lean 4 kernel theorems
#     (0 sorry/axiom/admit/native_decide); 31/31 @noabort(strict) exports matching tests/noabort.expect;
#     0 trap sites (C & Wasm); 0 __builtin_trap in dist/clever_pq.c; 0 reachable trap checks in
#     dist/clever_pq.wasm (direct) and dist/clever_pq.llvm.wasm (LLVM SIMD128); 0 `unsafe` in src/.
#  2. Secrets: clever secrets passes; declassify list matches tests/declassify.expect.
#  3. NIST ACVP KATs: 640 official FIPS 203 & FIPS 204 vectors (1,085 assertions) at -O3 -mcpu=native
#     AND under ASan/UBSan (-O1 -fsanitize=address,undefined).
#  4. Differential fuzzing under ASan/UBSan vs OpenSSL 4.1.0, liboqs 0.16.0, RustCrypto
#     (ml-kem 0.3.4 / ml-dsa 0.1.2), and Cryspen libcrux-ml-kem 0.0.11.
#  5. WebAssembly verification (--no-maglev) on BOTH dist/clever_pq.wasm and dist/clever_pq.llvm.wasm.
#  6. dist/ reproducibility: tools/dist.sh regenerates all 4 dist/ artifacts byte-for-byte.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${CLEVER_PQ_HEAVY_LOCKED:-} != 1 ]]; then
  exec tools/heavy.sh ./tests/run.sh "$@"
fi

export CLEVER_TV=strict
export PATH="$HOME/.elan/bin:$PATH"
C=tools/clever.sh
OUT=out/gate
mkdir -p "$OUT"
OSSL_PREFIX=${OSSL_PREFIX:-/opt/homebrew/opt/openssl@4}
OQS_PREFIX=${OQS_PREFIX:-/opt/homebrew/opt/liboqs}

fail() { echo "FAIL: $*" >&2; exit 1; }
step() { echo "== $*"; }

step "1. obligations, proofs, safety & zero traps"
$C check src/api.clvr > /dev/null
unsafe_hits=$(awk '{ sub(/\/\/.*/, ""); if (/(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)/) print FILENAME ":" FNR ":" $0 }' $(find src -name '*.clvr' | sort))
[[ -z $unsafe_hits ]] || fail "unsafe found in src/: $unsafe_hits"

for f in src/keccak/keccak.clvr src/mlkem/mlkem_arith.clvr src/mldsa/mldsa_arith.clvr; do
  tools/heavy.sh tools/prove.sh "$f" "$OUT/$(basename "$f" .clvr).proofs.json" > "$OUT/prove.log" 2>&1 \
    || { cat "$OUT/prove.log"; fail "clever prove $f"; }
  if grep -Eq '^(FAILED|failed|unproven)' "$OUT/prove.log"; then cat "$OUT/prove.log"; fail "unproven law in $f"; fi
  echo "   $f: $(grep -c '^proven' "$OUT/prove.log") Clever kernel laws proven"
done

tools/heavy.sh tools/prove.sh src/api.clvr "$OUT/api.proofs.json" > "$OUT/api_prove.log" 2>&1 \
  || { cat "$OUT/api_prove.log"; fail "clever prove src/api.clvr"; }
grep '^noabort' "$OUT/api_prove.log" | sed -E 's/ +/ /g' | diff -u tests/noabort.expect - \
  || fail "@noabort obligations differ from tests/noabort.expect"
echo "   $(wc -l < tests/noabort.expect | tr -d ' ')/31 exports @noabort(strict)"

for target in c wasm; do
  sites=$(python3 -I tools/sites.py src/api.clvr --target "$target")
  [[ -z $sites ]] || { printf '%s\n' "$sites"; fail "trap sites on $target"; }
done
echo "   tools/sites.py: 0 trap sites on both C and Wasm"

# Standalone Lean 4 proofs (0 sorry/axiom/admit/native_decide)
bad_lean=$(grep -rnE '\b(sorry|admit|native_decide)\b|^axiom\b' proofs/PqProofs.lean proofs/PqProofs/ || true)
[[ -z $bad_lean ]] || fail "forbidden Lean construct: $bad_lean"
tools/heavy.sh bash -c 'cd proofs && lake build PqProofs PqProofs.Audit' > "$OUT/lean.log" 2>&1 \
  || { cat "$OUT/lean.log"; fail "Lean 4 proofs build"; }
echo "   proofs/: Lean 4 kernel build + Axiom Audit clean (0 sorry/axiom/admit/native_decide)"

step "2. secrets & declassify audit"
python3 -I tools/declassify.py src | diff -u tests/declassify.expect - \
  || fail "declassify list differs from tests/declassify.expect"
$C secrets src/api.clvr > "$OUT/secrets.log" 2>&1 || { cat "$OUT/secrets.log"; fail "clever secrets"; }
echo "   clever secrets clean; $(wc -l < tests/declassify.expect | tr -d ' ') reviewed functions in tests/declassify.expect"

step "3. dist/ reproducibility & trap audit"
tools/heavy.sh tools/dist.sh "$OUT/dist_check"
for f in clever_pq.c clever_pq.h clever_pq.wasm clever_pq.llvm.wasm; do
  cmp -s "dist/$f" "$OUT/dist_check/$f" || fail "dist/$f is stale (run tools/dist.sh)"
done
traps=$(grep -v '^ \*' dist/clever_pq.c | grep -c '__builtin_trap' || true)
[[ $traps == 0 ]] || fail "dist/clever_pq.c has $traps __builtin_trap"
python3 -I tools/wasm_traps.py dist/clever_pq.wasm > "$OUT/traps_direct.log" \
  || { cat "$OUT/traps_direct.log"; fail "reachable trap in dist/clever_pq.wasm"; }
python3 -I tools/wasm_traps.py dist/clever_pq.llvm.wasm > "$OUT/traps_llvm.log" \
  || { cat "$OUT/traps_llvm.log"; fail "reachable trap in dist/clever_pq.llvm.wasm"; }
echo "   dist/ current; 0 C traps; 0 reachable trap checks in both Wasm modules"

step "4. NIST ACVP FIPS 203 & FIPS 204 KATs (640 vectors, -O3 + ASan/UBSan)"
bash -euo pipefail -c "
  clang -O3 -mcpu=native -w -I dist tests/c/test_acvp.c dist/clever_pq.c -o $OUT/test_acvp
  $OUT/test_acvp | grep -Fx 'ACVP SUMMARY: 1085 assertions passed, 0 failed'
  clang -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -w -I dist tests/c/test_acvp.c dist/clever_pq.c -o $OUT/test_acvp_asan
  $OUT/test_acvp_asan | grep -Fx 'ACVP SUMMARY: 1085 assertions passed, 0 failed'
"

step "5. ASan/UBSan differential fuzzing vs OpenSSL 4.1.0, liboqs 0.16.0, RustCrypto & libcrux"
bash -euo pipefail -c "
  clang -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -w \
    -I dist -I bench/rust -I $OSSL_PREFIX/include -I $OQS_PREFIX/include \
    tests/c/fuzz_diff.c dist/clever_pq.c bench/rust/target/release/librust_pq.a \
    -L$OSSL_PREFIX/lib -lcrypto -L$OQS_PREFIX/lib -loqs \
    -Wl,-rpath,$OSSL_PREFIX/lib -Wl,-rpath,$OQS_PREFIX/lib \
    -o $OUT/fuzz_diff_asan
  $OUT/fuzz_diff_asan 300 60
"

step "6. WebAssembly verification (--no-maglev, both Wasm modules)"
for wasm in dist/clever_pq.wasm dist/clever_pq.llvm.wasm; do
  wasm_log="$OUT/$(basename "$wasm").acvp.log"
  node --no-maglev tests/wasm/test_wasm.mjs "$wasm" | tee "$wasm_log"
  grep -Fxq "WASM ACVP ($wasm): 1085 passed, 0 failed" "$wasm_log" ||
    fail "unexpected ACVP assertion count on $wasm"
done

echo "ALL GATE CHECKS PASSED!"
