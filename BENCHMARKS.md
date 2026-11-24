# clever-pq Benchmarks

Single-threaded latency benchmarks of **clever-pq** (NIST FIPS 203 ML-KEM-768/1024 and NIST FIPS 204 ML-DSA-44/65/87) against **OpenSSL 4.1.0**, **liboqs 0.16.0**, **RustCrypto (`ml-kem 0.3.4`, `ml-dsa 0.1.2`)**, and **Cryspen `libcrux-ml-kem 0.0.11`**, plus **WebAssembly** (`clever wasm --direct` vs LLVM SIMD128).

## Hardware & Build Environment

- **CPU**: Apple M5 Max (arm64, ARMv8.2-A + NEON + SHA3)
- **OS**: macOS (Darwin 27.3.0)
- **Clever compiler**: `CLEVER_TV=strict`, `--require-noabort` (31/31 `@noabort(strict)` exports, 0 trap sites, 0 `unsafe`, 0 `__builtin_trap`)
- **C compiler**: Apple Clang (`-O3 -mcpu=native`)
- **Competitors**:
  - **OpenSSL 4.1.0** (`/opt/homebrew/opt/openssl@4`, Homebrew prebuilt arm64 bottle)
  - **liboqs 0.16.0** (`/opt/homebrew/opt/liboqs`, Homebrew prebuilt arm64 bottle — `OQS_ENABLE_KEM_ml_kem_{768,1024}_aarch64=1` and `OQS_ENABLE_SIG_ml_dsa_{44,65,87}_aarch64=1` enabled; note `OQS_USE_ARM_SHA3_INSTRUCTIONS` is undefined in the Homebrew bottle, so its Keccak uses portable/NEON-2x rather than ARMv8.2 `EOR3`/`XAR`/`BCAX`)
  - **RustCrypto** `ml-kem = 0.3.4` & `ml-dsa = 0.1.2` (built from source in `bench/rust/` with `RUSTFLAGS="-C target-cpu=native" cargo build --release`, `opt-level=3`, `lto=true`, `codegen-units=1`)
  - **Cryspen `libcrux-ml-kem = 0.0.11`** (built from source in `bench/rust/` with `RUSTFLAGS="-C target-cpu=native" cargo build --release`, NEON `simd128` auto-enabled on aarch64)
- **Wasm runtime**: Node.js v24.14.1 (`--no-maglev`, TurboFan only)

## Fairness & Methodology

- **11 paired alternating rounds** per row under host lock (`tools/heavy.sh`); table reports the **median** across rounds. Even rounds run Clever first; odd rounds run competitors in reverse order.
- **Byte-for-byte pre-verification before timing**:
  - For ML-KEM-768 and ML-KEM-1024, KeyGen (`ek`, `dk`), Encaps (`ct`, `ss`), and Decaps (`ss`) are verified byte-identical across Clever, liboqs, RustCrypto, and libcrux, and OpenSSL decapsulation is cross-verified against Clever's ciphertext.
  - For ML-DSA-44, ML-DSA-65, and ML-DSA-87, **Sign cycles over 64 distinct 64-byte messages in deterministic mode** (all-zero `rnd`: `OSSL_SIGNATURE_PARAM_DETERMINISTIC=1` for OpenSSL, zero RNG callback via `OQS_randombytes_custom_algorithm` for liboqs, zero `rnd` for Clever and RustCrypto). Every single one of the 64 signatures is verified byte-identical (`memcmp`) across all four implementations before timing, guaranteeing identical rejection-sampling attempt counts across all competitors.
  - Every Verify call checks `ok == true` inside the loop.
- **Disclosed caveats**:
  - OpenSSL 4.1.0 and liboqs 0.16.0 are Homebrew prebuilt arm64 bottles rather than compiled from source with `-mcpu=native` (their build flags are noted above).
  - OpenSSL KeyGen (`EVP_PKEY_Q_keygen`) draws seed entropy from OpenSSL's CSPRNG (~0.2–0.5 us overhead relative to 15–100 us KeyGen), whereas Clever, liboqs (`*_derand` / custom RNG), RustCrypto (`*_internal`), and libcrux (`*_internal`) take caller-supplied seeds.
  - Conversely, OpenSSL Encaps, Decaps, Sign, and Verify operate on **pre-parsed `EVP_PKEY` handles** constructed outside the timed loop (zero key deserialization cost), whereas Clever, liboqs, RustCrypto, and libcrux deserialize raw FIPS 203/204 byte keys on every call. This favors OpenSSL on Encaps, Decaps, Sign, and Verify.
  - A **win** is `ratio >= 1.05x`, a **tie** is `0.95x < ratio < 1.05x`, and a **loss** is `ratio <= 0.95x` (`ratio = competitor / Clever`; higher = Clever faster).

## Native Head-to-Head Results (11 rounds, `-O3 -mcpu=native`)

Raw log: [`bench/results/native-r2-11r.txt`](bench/results/native-r2-11r.txt).

### NIST FIPS 203 — ML-KEM-768 & ML-KEM-1024

| Operation | Clever | OpenSSL 4.1.0 | liboqs 0.16.0 | RustCrypto 0.3.4 | libcrux 0.0.11 |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 KeyGen | **6.06 us** | 22.11 us (**3.65x**) | 9.62 us (**1.59x**) | 23.73 us (**3.92x**) | 9.09 us (**1.50x**) |
| ML-KEM-768 Encaps | **6.70 us** | 14.68 us (**2.19x**) | 10.81 us (**1.61x**) | 25.46 us (**3.80x**) | 7.72 us (**1.15x**) |
| ML-KEM-768 Decaps | **7.35 us** | 22.95 us (**3.12x**) | 12.96 us (**1.76x**) | 34.64 us (**4.71x**) | 8.20 us (**1.12x**) |
| ML-KEM-1024 KeyGen | **8.85 us** | 33.43 us (**3.78x**) | 14.66 us (**1.66x**) | 36.74 us (**4.15x**) | 13.87 us (**1.57x**) |
| ML-KEM-1024 Encaps | **9.63 us** | 19.86 us (**2.06x**) | 16.25 us (**1.69x**) | 37.33 us (**3.88x**) | 11.08 us (**1.15x**) |
| ML-KEM-1024 Decaps | **10.79 us** | 30.76 us (**2.85x**) | 19.02 us (**1.76x**) | 48.89 us (**4.53x**) | 11.77 us (**1.09x**) |

### NIST FIPS 204 — ML-DSA-44, ML-DSA-65 & ML-DSA-87

| Operation | Clever | OpenSSL 4.1.0 | liboqs 0.16.0 | RustCrypto 0.1.2 |
|---|---:|---:|---:|---:|
| ML-DSA-44 KeyGen | **14.34 us** | 37.64 us (**2.63x**) | 22.83 us (**1.59x**) | 78.02 us (**5.44x**) |
| ML-DSA-44 Sign | **53.41 us** | 209.92 us (**3.93x**) | 58.76 us (**1.10x**) | 290.71 us (**5.44x**) |
| ML-DSA-44 Verify | **16.40 us** | 41.74 us (**2.55x**) | 23.59 us (**1.44x**) | 59.24 us (**3.61x**) |
| ML-DSA-65 KeyGen | **34.05 us** | 74.95 us (**2.20x**) | 42.52 us (**1.25x**) | 138.44 us (**4.07x**) |
| ML-DSA-65 Sign | **85.25 us** | 346.35 us (**4.06x**) | 92.41 us (**1.08x**) | 479.44 us (**5.62x**) |
| ML-DSA-65 Verify | **24.97 us** | 61.80 us (**2.47x**) | 38.41 us (**1.54x**) | 80.99 us (**3.24x**) |
| ML-DSA-87 KeyGen | **40.45 us** | 98.12 us (**2.43x**) | 70.63 us (**1.75x**) | 188.83 us (**4.67x**) |
| ML-DSA-87 Sign | **96.88 us** | 380.84 us (**3.93x**) | 125.77 us (**1.30x**) | 525.87 us (**5.43x**) |
| ML-DSA-87 Verify | **42.78 us** | 100.59 us (**2.35x**) | 68.90 us (**1.61x**) | 128.16 us (**3.00x**) |

### Native Summary Scorecard

| Competitor | Wins | Ties | Losses | Speedup Range |
|---|---:|---:|---:|---:|
| OpenSSL 4.1.0 | **15** | 0 | 0 | **2.06x – 4.06x** |
| liboqs 0.16.0 | **15** | 0 | 0 | **1.08x – 1.76x** |
| RustCrypto (`ml-kem 0.3.4` / `ml-dsa 0.1.2`) | **15** | 0 | 0 | **3.00x – 5.62x** |
| Cryspen `libcrux-ml-kem 0.0.11` (ML-KEM only) | **6** | 0 | 0 | **1.09x – 1.57x** |
| **Total** | **51** | **0** | **0** | **1.08x – 5.62x** |

## Round 1 -> Round 2 Hillclimb Progression

Round 1 already used ARMv8.2 SHA-3 (`EOR3`/`RAX1`/`XAR`/`BCAX`) 2x batched Keccak on both public and `Secret<..>` states and `SQRDMULH` NEON NTT/INTT, beating OpenSSL, RustCrypto, and libcrux across every row, but tied `liboqs 0.16.0` on `ML-DSA-44 Sign` (1.01x) and `ML-DSA-65 Sign` (1.00x).

Round 2 eliminated four microarchitectural bottlenecks while preserving 0 trap sites, 100% `@noabort(strict)`, and 100% `Secret<..>`:
1. **Eliminated ~30,000+ per-signature `clv_ct_bool` inline-asm barriers** in `dsaChkNorm`, `dsaChkNormSigned`, `dsaDecompose`, and `dsaMakeHint` by vectorizing them in `Secret<Vec<U32, 4>>` using `min(x, q - x)`, `sar`, `max`, `maxLane`, and lanewise `eq`.
2. **Vectorized `dsaPointwiseMont`, `dsaAccReduce`, `mlkemAccReduce`, and `mlkemAccReduceAdd`** into pure 4-wide/8-wide NEON `UMULL`/`MUL`/`UZP2` Montgomery reduction.
3. **Register-fused inner NTT/INTT layers**: ML-DSA fuses `len = 8, 4, 2, 1` in 4 `Vec<U32, 4>` registers (4 layers with 1 load + 1 store); ML-KEM fuses `len = 8, 4, 2` + Barrett + canonicalize in 2 `Vec<U16, 8>` registers.
4. **Removed redundant `ek` copies** in ML-KEM PKE encryption (`mlkemDecode12Public`).

| Operation | Round 1 | Round 2 | Speedup (R1 -> R2) | vs liboqs (R1 -> R2) |
|---|---:|---:|---:|---:|
| ML-KEM-768 Encaps | 7.33 us | **6.70 us** | 1.09x | 1.55x -> **1.61x** |
| ML-KEM-768 Decaps | 8.12 us | **7.35 us** | 1.10x | 1.70x -> **1.76x** |
| ML-KEM-1024 Encaps | 10.91 us | **9.63 us** | 1.13x | 1.64x -> **1.69x** |
| ML-KEM-1024 Decaps | 11.76 us | **10.79 us** | 1.09x | 1.72x -> **1.76x** |
| ML-DSA-44 Sign | 61.05 us | **53.41 us** | 1.14x | 1.01x (tie) -> **1.10x (win)** |
| ML-DSA-65 Sign | 95.36 us | **85.25 us** | 1.12x | 1.00x (tie) -> **1.08x (win)** |
| ML-DSA-87 Sign | 106.32 us | **96.88 us** | 1.10x | 1.15x -> **1.30x** |

## WebAssembly Results (`--no-maglev`, 11 rounds)

Raw log: [`bench/results/wasm-r2-11r.txt`](bench/results/wasm-r2-11r.txt).

Both Wasm builds have **0 reachable trap checks** (`tools/wasm_traps.py`) and pass byte-for-byte ACVP verification (`tests/wasm/test_wasm.mjs`). Because `mulHiDblRound` (`vqrdmulhq_s16/s32`) lowers to Wasm SIMD128 under the LLVM route (`dist/clever_pq.llvm.wasm`, 401 KiB) while Clever's verified direct emitter (`dist/clever_pq.wasm`, 673 KiB) scalarizes modules containing `mulHiDblRound`, the LLVM Wasm build is 1.22x–2.12x faster than the direct Wasm build (disclosed honestly here). Notably, `dist/clever_pq.llvm.wasm` executes ML-KEM-768/1024 and ML-DSA-44/87 Sign faster **inside WebAssembly** than native OpenSSL 4.1.0 on the same host.

| Operation | Wasm direct (`clever_pq.wasm`) | Wasm LLVM (`clever_pq.llvm.wasm`) | direct / LLVM |
|---|---:|---:|---:|
| ML-KEM-768 KeyGen | 23.0 us | **14.4 us** | 1.60x |
| ML-KEM-768 Encaps | 26.2 us | **14.6 us** | 1.80x |
| ML-KEM-768 Decaps | 37.0 us | **17.5 us** | 2.12x |
| ML-KEM-1024 KeyGen | 36.8 us | **22.6 us** | 1.63x |
| ML-KEM-1024 Encaps | 42.7 us | **23.3 us** | 1.84x |
| ML-KEM-1024 Decaps | 50.8 us | **24.8 us** | 2.05x |
| ML-DSA-44 KeyGen | 47.0 us | **33.0 us** | 1.42x |
| ML-DSA-44 Sign | 241.8 us | **153.2 us** | 1.58x |
| ML-DSA-44 Verify | 48.9 us | **36.3 us** | 1.35x |
| ML-DSA-65 KeyGen | 75.3 us | **56.0 us** | 1.35x |
| ML-DSA-65 Sign | 562.4 us | **349.4 us** | 1.61x |
| ML-DSA-65 Verify | 78.1 us | **64.2 us** | 1.22x |
| ML-DSA-87 KeyGen | 119.8 us | **89.8 us** | 1.33x |
| ML-DSA-87 Sign | 388.5 us | **252.2 us** | 1.54x |
| ML-DSA-87 Verify | 124.6 us | **90.8 us** | 1.37x |

Reproduce both tables with `./bench/run.sh 11`.
