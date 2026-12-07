# clever-pq

Formally verified, compiler-enforced constant-time **NIST Post-Quantum Cryptography Suite** written in standalone [Clever](../cleverlang) with zero external Clever dependencies, zero heap allocation, and drop-in single-file C + WebAssembly outputs:

- **NIST FIPS 203 (ML-KEM)**: `ML-KEM-768` & `ML-KEM-1024` (`KeyGen_internal`, `Encaps_internal`, `Decaps` with constant-time implicit rejection, §7.2 `check_ek`, §7.3 `check_dk`).
- **NIST FIPS 204 (ML-DSA / Dilithium)**: `ML-DSA-44`, `ML-DSA-65`, & `ML-DSA-87` (`KeyGen_internal`, `Sign_internal`, pure `Sign` with context, `Sign_mu`, `Verify_internal`, pure `Verify` with context, `Verify_mu`).
- **NIST FIPS 202 (SHA-3 / SHAKE)** uses single-state and batched Keccak-f[1600], with AVX-512 on Zen 5 and Arm SHA-3 instructions on Apple Silicon. Public and secret state labels are preserved throughout each permutation.

## Guarantees

- **100% `@noabort(strict)`, 0 `unsafe`, 0 trap sites.** All 31 exported functions are proven `@noabort(strict)` (`tests/noabort.expect`) under `CLEVER_TV=strict`: no bounds, overflow, shift, division, or unwrap trap, no recursion, and zero heap allocation. `tools/sites.py` reports **0 trap sites** on both C and Wasm targets; `dist/clever_pq.c` contains **0 `__builtin_trap`** instructions; `tools/wasm_traps.py` confirms **0 reachable trap checks** in both `dist/clever_pq.wasm` (verified direct emitter) and `dist/clever_pq.llvm.wasm` (LLVM SIMD128).
- **Compiler-enforced `Secret<..>` constant-time types.** Every secret seed, key, noise polynomial, masking vector, intermediate commitment, decrypted message, and re-encrypted ciphertext is typed `Secret<..>`. `clever secrets` enforces no secret-dependent branch, address, index, division, or trap. The 25 functions containing `declassify` are locked by `tests/declassify.expect` and limited strictly to public protocol outputs (`rho`, `ek`/`pk`, `ct`, `sig`, `tr`), public check verdicts, ML-DSA rejection-loop abort predicates (Lyubashevsky abort sampling), and `ExpandS` nibble acceptance predicates (keeping the accepted nibbles and coefficients secret).
- **Formal Lean 4 + Clever kernel proofs (0 `sorry`, 0 custom axioms).**
  - **203 audited standalone Lean 4 (`v4.34.0`) kernel theorems** in `proofs/` (`PqProofs/MlKemArith.lean`, `PqProofs/MlDsaArith.lean`, `PqProofs/MlDsaRounding.lean`, `PqProofs/BitPacking.lean`), verified by `PqProofs/Audit.lean` (`Lean.collectAxioms`) with 0 `sorry`, 0 `axiom`, 0 `admit`, 0 `native_decide`:
    - `q = 3329` Montgomery (unsigned & signed), Barrett, Shoup, `Compress_d`/`Decompress_d` (`d=1,4,5,10,11`), CBD2/CBD3, `SampleNTT` rejection bounds, and full 7-layer 256-coeff `INTT(NTT(f)) = f mod 3329`.
    - `q = 8380417` Montgomery (`qinv=58728449`), `reduce32` sharp bound (`[-6283009, 6283008]`) and centered Barrett (`<= 2^22`), `caddq`, full 8-layer 256-coeff `INTT(NTT(f)) = f mod q`, and `RejNTTPoly`/`RejBoundedPoly`/`SampleInBall` bounds.
    - FIPS 204 `Power2Round`, `Decompose` (`gamma2 = 95232` & `gamma2 = 261888`), `HighBits`/`LowBits`, and `UseHint(MakeHint(z, r), r) = HighBits((r + z) mod q)` for `|z| <= gamma2`.
    - Exact bit-packing/unpacking bijections for ML-KEM (`d=1,4,5,10,11,12`) and ML-DSA (`t1`, `t0`, `eta=2/4`, `gamma1=2^17/2^19`, `w1=4/6`).
  - **13 Clever kernel `proof by bv` laws** in `src/` cover Keccak padding and Chi, ML-KEM reduction and compression, and ML-DSA reduction, rounding and eta-2 sampling.
- **Byte-for-byte NIST ACVP compliance + ASan/UBSan differential fuzzing.**
  - **640/640 official NIST ACVP FIPS 203 & FIPS 204 vectors** (**1,085/1,085 assertions**) pass byte-for-byte under `-O3 -mcpu=native`, `-O1 -fsanitize=address,undefined`, and both WebAssembly builds (`tests/wasm/test_wasm.mjs`).
  - Differential fuzzing under ASan/UBSan (`tests/c/fuzz_diff.c`) verifies randomized KeyGen, Encaps/Decaps (including implicit rejection on mutated ciphertexts), KeyCheck, variable-length/context Sign (deterministic & hedged), and adversarial Verify against OpenSSL 4.1.0, `liboqs 0.16.0`, RustCrypto (`ml-kem 0.3.4`, `ml-dsa 0.1.2`), and Cryspen `libcrux-ml-kem 0.0.11`.

## Apple M5 Max baseline (`2c87cbe`, `-O3 -mcpu=native`, 11 paired rounds)

**51 wins, 0 ties, 0 losses** across all 15 operations against the four tested competitors. [Current Zen 5 and M5 Max measurements, methodology, and raw logs](BENCHMARKS.md).

| Suite | Operation order | Native latency (µs) |
|---|---|---:|
| ML-KEM-768 | KeyGen / Encaps / Decaps | **4.87 / 5.46 / 6.25** |
| ML-KEM-1024 | KeyGen / Encaps / Decaps | **7.63 / 8.48 / 9.65** |
| ML-DSA-44 | KeyGen / Sign / Verify | **12.74 / 41.29 / 11.84** |
| ML-DSA-65 | KeyGen / Sign / Verify | **28.21 / 62.23 / 17.53** |
| ML-DSA-87 | KeyGen / Sign / Verify | **31.74 / 74.16 / 29.17** |

## Use from C

Copy `dist/clever_pq.c` and `dist/clever_pq.h` (single zero-dependency C translation unit, caller-owned stack/static buffers):

```c
#include "clever_pq.h"

uint8_t ek[1184], dk[2400], ct[1088], ss1[32], ss2[32], d[32], z[32], m[32];
/* Fill d, z, m from your OS CSPRNG (e.g. arc4random_buf). */
pq_mlkem768_keygen_internal(ek, dk, d, z);
pq_mlkem768_encaps_internal(ct, ss1, ek, m);
pq_mlkem768_decaps(ss2, dk, ct); /* ss1 == ss2 */

uint8_t pk[1952], sk[4032], sig[3309], seed[32], rnd[32];
pq_mldsa65_keygen_internal(pk, sk, seed);
pq_mldsa65_sign(sig, sk, msg, msg_len, ctx, ctx_len, rnd);
bool ok = pq_mldsa65_verify(pk, msg, msg_len, ctx, ctx_len, sig);
```

## Layout

| Path | Description |
|---|---|
| `src/keccak/keccak.clvr` | FIPS 202 Keccak-f[1600] with public and secret 1x/2x and interleaved public 3x, SHA3-256/512, SHAKE128/256 |
| `src/mlkem/mlkem_arith.clvr`, `src/mlkem/mlkem.clvr` | FIPS 203 ML-KEM-768 & ML-KEM-1024 + NEON `SQRDMULH` NTT/INTT/BaseMul |
| `src/mldsa/mldsa_arith.clvr`, `src/mldsa/mldsa.clvr` | FIPS 204 ML-DSA-44, ML-DSA-65 & ML-DSA-87 + NEON `SQRDMULH` NTT/INTT + vectorized Decompose/MakeHint/Norm |
| `src/api.clvr` | 31 `@noabort(strict)` C & Wasm ABI exports |
| `proofs/` | Standalone Lean 4 (`v4.34.0`) verification suite (203 audited theorems + `PqProofs/Audit.lean`) |
| `dist/` | Drop-in `clever_pq.c`, `clever_pq.h`, `clever_pq.wasm`, `clever_pq.llvm.wasm` (`tools/dist.sh`) |
| `tests/` | Verification gate (`tests/run.sh`), 640 official NIST ACVP vectors (`tests/vectors/`), ASan/UBSan fuzzer (`tests/c/fuzz_diff.c`), Wasm tests |
| `bench/` | Native & Wasm paired benchmarks (`bench/run.sh`), Rust competitor crate (`bench/rust/`), raw logs (`bench/results/`) |

## Verification & Benchmarks

Set `CLEVER_BIN` to a CleverLang compiler with PR #36 and PR #37, such as `86576ef0`.
Regenerate the distribution with `./tools/heavy.sh ./tools/dist.sh`. The C artifact selects
the wide kernels when compiled with AVX-512F, VL, BW, VBMI, and VBMI2 enabled.
Set `CLEVER_HEAVY` to the absolute path of CleverLang's `tools/heavy.sh` if the
checkout is outside `~/projects/clever/cleverlang`.

```sh
export PATH="$HOME/.elan/bin:$PATH"
./tools/heavy.sh env RUSTFLAGS="-C target-cpu=native" cargo build --manifest-path bench/rust/Cargo.toml --locked --release
./tests/run.sh      # Full gate: proofs, @noabort(strict), 0 traps, 640 ACVP KATs, ASan/UBSan fuzzing, both Wasms
./bench/run.sh 11   # 11-round paired native & Wasm benchmarks
```

## License

clever-pq is licensed under the [Apache License 2.0 with LLVM Exceptions](LICENSE) (`Apache-2.0 WITH LLVM-exception`), like the rest of CleverLang. It covers every version of this repository, including commits made before the license file was added. See [NOTICE](NOTICE).
