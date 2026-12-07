# clever-pq Benchmarks

Single-threaded latency benchmarks of **clever-pq** (NIST FIPS 203 ML-KEM-768/1024 and NIST FIPS 204 ML-DSA-44/65/87) against **OpenSSL 4.1.0**, **liboqs 0.16.0**, **RustCrypto (`ml-kem 0.3.4`, `ml-dsa 0.1.2`)**, and **Cryspen `libcrux-ml-kem 0.0.11`**, plus **WebAssembly** (`clever wasm --direct` vs LLVM SIMD128).

## Hardware & Build Environment

- **CPU**: Apple M5 Max (arm64, ARMv8.2-A + NEON + SHA3)
- **OS**: macOS (Darwin 27.3.0)
- **Clever compiler**: CleverLang PR #31 at `6a4e1a96`, `CLEVER_TV=strict`, `--require-noabort` (31/31 `@noabort(strict)` exports, 0 trap sites, 0 `unsafe`, 0 `__builtin_trap`)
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

Raw log: [`bench/results/native-r3-11r.txt`](bench/results/native-r3-11r.txt).

### NIST FIPS 203 — ML-KEM-768 & ML-KEM-1024

| Operation | Clever | OpenSSL 4.1.0 | liboqs 0.16.0 | RustCrypto 0.3.4 | libcrux 0.0.11 |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 KeyGen | **4.87 us** | 22.22 us (**4.57x**) | 9.71 us (**2.00x**) | 23.71 us (**4.87x**) | 9.18 us (**1.89x**) |
| ML-KEM-768 Encaps | **5.46 us** | 14.62 us (**2.68x**) | 10.80 us (**1.98x**) | 25.02 us (**4.59x**) | 7.57 us (**1.39x**) |
| ML-KEM-768 Decaps | **6.25 us** | 22.89 us (**3.66x**) | 12.98 us (**2.08x**) | 33.82 us (**5.41x**) | 8.11 us (**1.30x**) |
| ML-KEM-1024 KeyGen | **7.63 us** | 33.14 us (**4.35x**) | 14.62 us (**1.92x**) | 36.08 us (**4.73x**) | 13.34 us (**1.75x**) |
| ML-KEM-1024 Encaps | **8.48 us** | 19.85 us (**2.34x**) | 16.27 us (**1.92x**) | 36.59 us (**4.31x**) | 10.83 us (**1.28x**) |
| ML-KEM-1024 Decaps | **9.65 us** | 30.76 us (**3.19x**) | 19.01 us (**1.97x**) | 48.04 us (**4.98x**) | 11.51 us (**1.19x**) |

### NIST FIPS 204 — ML-DSA-44, ML-DSA-65 & ML-DSA-87

| Operation | Clever | OpenSSL 4.1.0 | liboqs 0.16.0 | RustCrypto 0.1.2 |
|---|---:|---:|---:|---:|
| ML-DSA-44 KeyGen | **12.74 us** | 37.47 us (**2.94x**) | 22.84 us (**1.79x**) | 77.61 us (**6.09x**) |
| ML-DSA-44 Sign | **41.29 us** | 208.05 us (**5.04x**) | 58.41 us (**1.41x**) | 288.38 us (**6.98x**) |
| ML-DSA-44 Verify | **11.84 us** | 39.00 us (**3.29x**) | 22.05 us (**1.86x**) | 51.15 us (**4.32x**) |
| ML-DSA-65 KeyGen | **28.21 us** | 71.75 us (**2.54x**) | 40.47 us (**1.43x**) | 130.48 us (**4.63x**) |
| ML-DSA-65 Sign | **62.23 us** | 323.86 us (**5.20x**) | 89.47 us (**1.44x**) | 455.77 us (**7.32x**) |
| ML-DSA-65 Verify | **17.53 us** | 60.35 us (**3.44x**) | 37.64 us (**2.15x**) | 79.77 us (**4.55x**) |
| ML-DSA-87 KeyGen | **31.74 us** | 95.30 us (**3.00x**) | 68.49 us (**2.16x**) | 179.77 us (**5.66x**) |
| ML-DSA-87 Sign | **74.16 us** | 354.09 us (**4.77x**) | 117.67 us (**1.59x**) | 493.07 us (**6.65x**) |
| ML-DSA-87 Verify | **29.17 us** | 97.56 us (**3.34x**) | 65.90 us (**2.26x**) | 127.15 us (**4.36x**) |

### Native Summary Scorecard

| Competitor | Wins | Ties | Losses | Speedup Range |
|---|---:|---:|---:|---:|
| OpenSSL 4.1.0 | **15** | 0 | 0 | **2.34x – 5.20x** |
| liboqs 0.16.0 | **15** | 0 | 0 | **1.41x – 2.26x** |
| RustCrypto | **15** | 0 | 0 | **4.31x – 7.32x** |
| Cryspen libcrux-ml-kem 0.0.11 | **6** | 0 | 0 | **1.19x – 1.89x** |
| **Total** | **51** | **0** | **0** | **1.19x – 7.32x** |

## Round 3 Optimization Results

The baseline is commit `94e0ff2`. Its published medians and a fresh 11-round rerun are both shown. [Fresh baseline log](bench/results/native-baseline-11r.txt).

| Operation | Published baseline (µs) | Fresh baseline (µs) | Round 3 (µs) | Speedup vs published |
|---|---:|---:|---:|---:|
| ML-KEM-768 KeyGen | 6.06 | 6.29 | **4.87** | 1.24x |
| ML-KEM-768 Encaps | 6.70 | 7.13 | **5.46** | 1.23x |
| ML-KEM-768 Decaps | 7.35 | 7.71 | **6.25** | 1.18x |
| ML-KEM-1024 KeyGen | 8.85 | 9.33 | **7.63** | 1.16x |
| ML-KEM-1024 Encaps | 9.63 | 10.15 | **8.48** | 1.14x |
| ML-KEM-1024 Decaps | 10.79 | 11.35 | **9.65** | 1.12x |
| ML-DSA-44 KeyGen | 14.34 | 14.80 | **12.74** | 1.13x |
| ML-DSA-44 Sign | 53.41 | 52.80 | **41.29** | 1.29x |
| ML-DSA-44 Verify | 16.40 | 16.02 | **11.84** | 1.39x |
| ML-DSA-65 KeyGen | 34.05 | 33.39 | **28.21** | 1.21x |
| ML-DSA-65 Sign | 85.25 | 83.65 | **62.23** | 1.37x |
| ML-DSA-65 Verify | 24.97 | 25.58 | **17.53** | 1.42x |
| ML-DSA-87 KeyGen | 40.45 | 40.62 | **31.74** | 1.27x |
| ML-DSA-87 Sign | 96.88 | 94.55 | **74.16** | 1.31x |
| ML-DSA-87 Verify | 42.78 | 42.00 | **29.17** | 1.47x |

The baseline Time Profiler trace showed Keccak, public matrix rejection sampling, and ML-DSA's forward and inverse NTTs among the largest named hotspots. The trace sampled the native benchmark and attributed 45 of 437 ML-KEM samples and 130 of 1,279 ML-DSA samples directly to the public rejection loops.

- The single- and two-state permutations use PR #31's SHA-3 intrinsics. The three-state public permutation interleaves two states in NEON lanes with one in scalar registers. An experimental four-state version used two NEON pairs and moved ML-KEM-1024 KeyGen from 7.82 µs to 8.70 µs. The three-state candidate moved ML-KEM-768 KeyGen from 5.27 µs to 4.74 µs in that comparison.
- ML-DSA KeyGen and Verify expand and consume one batch of matrix polynomials at a time. Signing keeps the sampled matrix for reuse across rejection attempts. The dot products retain one Montgomery reduction per output coefficient.
- The outer 128/64/32/16 butterfly layers share one strided load/store pass in both transform directions. The inner layers retain their fused pass. The SIMD matrix samplers preserve acceptance order, and the verification path gathers signature and public-key fields and applies hints in four lanes.
- SHAKE256 consumes whole lanes when continuing a partially filled block. ML-KEM's CBD2 converts 16 input bytes at a time while retaining secret vector labels.

The alternate CleverLang compiler at `70ea26c1` was tested with explicit multiply-subtract, signed widening accumulation and typed compaction. Its native optimized build passed 1,085 ACVP assertions. ML-KEM-768 and ML-KEM-1024 KeyGen measured 5.03 µs and 7.92 µs, respectively. The checked-in artifacts use PR #31. [Alternate compiler run](bench/results/native-simd-compiler-11r.txt).

The vectorized public W1 packing candidate measured 11.72, 17.59 and 29.16 µs for ML-DSA-44, -65 and -87 Verify. The change did not show a consistent win across the three levels.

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

Raw logs: [round 3](bench/results/wasm-r3-11r.txt) and [round 2](bench/results/wasm-r2-11r.txt).

Both round 3 modules pass all 640 official ACVP vectors (1,085 assertions) and contain zero reachable trap checks. The direct module is emitted by Clever and the LLVM module is compiled with SIMD128. ML-KEM latency increased on both Wasm builds. The direct module grew from 655 KiB to 1413 KiB.

| Operation | Direct R2 (µs) | Direct R3 (µs) | LLVM R2 (µs) | LLVM R3 (µs) | R3 direct / LLVM |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 KeyGen | 23.0 | 40.8 | 14.4 | 17.7 | 2.31x |
| ML-KEM-768 Encaps | 26.2 | 42.2 | 14.6 | 18.1 | 2.33x |
| ML-KEM-768 Decaps | 37.0 | 52.6 | 17.5 | 23.5 | 2.24x |
| ML-KEM-1024 KeyGen | 36.8 | 63.8 | 22.6 | 29.3 | 2.18x |
| ML-KEM-1024 Encaps | 42.7 | 63.4 | 23.3 | 29.5 | 2.15x |
| ML-KEM-1024 Decaps | 50.8 | 72.3 | 24.8 | 31.1 | 2.33x |
| ML-DSA-44 KeyGen | 47.0 | 37.3 | 33.0 | 28.1 | 1.33x |
| ML-DSA-44 Sign | 241.8 | 196.6 | 153.2 | 127.1 | 1.55x |
| ML-DSA-44 Verify | 48.9 | 38.5 | 36.3 | 28.5 | 1.35x |
| ML-DSA-65 KeyGen | 75.3 | 86.9 | 56.0 | 40.6 | 2.14x |
| ML-DSA-65 Sign | 562.4 | 466.5 | 349.4 | 299.9 | 1.56x |
| ML-DSA-65 Verify | 78.1 | 68.4 | 64.2 | 36.7 | 1.86x |
| ML-DSA-87 KeyGen | 119.8 | 102.4 | 89.8 | 62.0 | 1.65x |
| ML-DSA-87 Sign | 388.5 | 335.0 | 252.2 | 198.3 | 1.69x |
| ML-DSA-87 Verify | 124.6 | 106.9 | 90.8 | 61.9 | 1.73x |

Reproduce both round 3 tables with `./bench/run.sh 11`.
