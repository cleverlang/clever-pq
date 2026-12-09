# clever-pq Benchmarks

Single-threaded and multi-threaded latency benchmarks of **clever-pq** (NIST FIPS 203 ML-KEM-768/1024, NIST FIPS 204 ML-DSA-44/65/87, and NIST FIPS 205 SLH-DSA all 12 parameter sets) against **OpenSSL 4.1.0**, **liboqs 0.16.0**, **RustCrypto (`ml-kem 0.3.4`, `ml-dsa 0.1.2`)**, **Cryspen `libcrux-ml-kem 0.0.11`**, and **`gakonst/fastslhdsa 0.1.0`**, across **Apple M5 Max**, **AMD EPYC 9B45 (Zen 5)**, and **WebAssembly** (`clever wasm --direct` vs LLVM SIMD128).

## NIST FIPS 205 (SLH-DSA) vs `fastslhdsa 0.1.0`

All SLH-DSA benchmarks compare unified `dist/clever_pq.{c,wasm,llvm.wasm}` against `fastslhdsa 0.1.0` (`12003f01c43f`), **hardened vs hardened** (pure mode, empty context, deterministic, 64-byte messages, 5 paired alternating rounds with byte-for-byte pre-verification before timing). Ratios above `1.00×` favor Clever (`fastslhdsa / Clever`; Sign compares against `fastslhdsa`'s prevalidated 1-thread 0-cache-layer signer, with one-shot noted separately).

### SLH-DSA Summary Scorecard (all 12 parameter sets, 36 operations/target — unified `dist/`)

| Target | Raw Log | Wins / Ties / Losses | Speedup Range | Geomean |
|---|---|---:|---:|---:|
| **Apple M5 Max (1T, `-O3 -mcpu=native`)** | [slhdsa-m5-w4-5r.txt](bench/results/slhdsa-m5-w4-5r.txt) | **36 / 0 / 0** | **1.14× – 1.64×** (**1.53×** 1-shot Sign) | **1.334×** |
| **Apple M5 Max Multi-Thread Signer (144 configs)** | [slhdsa-m5-parallel-w4.txt](bench/results/slhdsa-m5-parallel-w4.txt) | **139 W / 5 P / 0 L** | `143/144` faster medians; `128f` 16T **0.285 ms (1.14×)** | — |
| **WebAssembly Direct Verified Emitter (`--direct`, 0 LLVM)** | [slhdsa-wasm-w4-5r.txt](bench/results/slhdsa-wasm-w4-5r.txt) | **36 / 0 / 0** | **1.54× – 3.45×** | **2.191×** |
| **WebAssembly LLVM SIMD128 (`907 KB`, Node `--no-maglev`)** | [slhdsa-wasm-w4-5r.txt](bench/results/slhdsa-wasm-w4-5r.txt) | **36 / 0 / 0** | **1.54× – 2.54×** | **1.947×** |
| **AMD EPYC 9B45 Zen 5 (`clevergcp`, CPU 2, `-O3 -march=native`)** | [slhdsa-zen5-w6-5r.txt](bench/results/slhdsa-zen5-w6-5r.txt) | **36 / 0 / 0** (rev) · **36 / 0 / 0** (std) | **1.02× – 1.19×** (rev) / **1.02× – 1.19×** (std) | **1.093×** (rev) / **1.092×** (std) |

### Apple M5 Max Single-Thread (`-O3 -mcpu=native`, 5 paired rounds, Wave 4)

| Parameter Set | KeyGen (Clever vs fast) | Sign hardened (Clever vs fast signer) | Verify (Clever vs fast) |
|---|---:|---:|---:|
| **SHA2-128s** | **3.89 vs 4.63 ms (1.19×)** | **55.21 vs 65.37 ms (1.19×)** | **33.3 vs 39.6 µs (1.19×)** |
| **SHA2-128f** | **61.2 vs 72.3 µs (1.19×)** | **3.01 vs 3.56 ms (1.18×)** | **92.9 vs 114.1 µs (1.23×)** |
| **SHA2-192s** | **5.84 vs 6.69 ms (1.14×)** | **114.6 vs 145.8 ms (1.27×)** | **60.7 vs 81.2 µs (1.34×)** |
| **SHA2-192f** | **91.4 vs 105.6 µs (1.15×)** | **5.40 vs 6.69 ms (1.24×)** | **153.8 vs 194.0 µs (1.26×)** |
| **SHA2-256s** | **3.87 vs 4.81 ms (1.24×)** | **108.5 vs 148.2 ms (1.36×)** | **87.7 vs 112.2 µs (1.28×)** |
| **SHA2-256f** | **243.5 vs 284.4 µs (1.16×)** | **10.78 vs 13.43 ms (1.25×)** | **164.7 vs 208.9 µs (1.27×)** |
| **SHAKE-128s** | **14.60 vs 21.22 ms (1.45×)** | **212.7 vs 302.4 ms (1.43×)** | **119.4 vs 190.8 µs (1.60×)** |
| **SHAKE-128f** | **243.1 vs 335.8 µs (1.38×)** | **12.01 vs 16.57 ms (1.38×)** | **337.3 vs 552.9 µs (1.64×)** |
| **SHAKE-192s** | **21.52 vs 29.76 ms (1.40×)** | **380.5 vs 520.3 ms (1.37×)** | **173.4 vs 269.0 µs (1.55×)** |
| **SHAKE-192f** | **361.1 vs 470.4 µs (1.31×)** | **19.30 vs 25.66 ms (1.33×)** | **497.4 vs 787.7 µs (1.58×)** |
| **SHAKE-256s** | **14.19 vs 19.95 ms (1.41×)** | **343.3 vs 476.2 ms (1.39×)** | **259.0 vs 407.9 µs (1.57×)** |
| **SHAKE-256f** | **910.9 vs 1263.1 µs (1.39×)** | **37.53 vs 51.56 ms (1.37×)** | **514.8 vs 818.2 µs (1.59×)** |

### AMD EPYC 9B45 Zen 5 (`clevergcp`, Clang 23.1.5 `-O3 -march=native`, CPU 2, 5 paired rounds, Wave 6)

Raw log (both reversed-link unbiased control and standard link order against unified `dist/clever_pq.c`): [slhdsa-zen5-w6-5r.txt](bench/results/slhdsa-zen5-w6-5r.txt) (prior logs: [Wave 5](bench/results/slhdsa-zen5-w5-5r.txt), [Wave 4](bench/results/slhdsa-zen5-w4-5r.txt)).

- **Reversed-link control (unbiased):** **36/36 wins, 0 ties, 0 losses (`1.020× – 1.190×`, `1.093×` geomean)** — 18–0 SHA-2 sweep (`1.02× – 1.16×` vs signer, up to `1.18×` one-shot) and 18–0 SHAKE sweep (`1.04× – 1.19×`).
- **Standard link order:** **36/36 wins, 0 ties, 0 losses (`1.016× – 1.188×`, `1.092×` geomean)** — identical to reversed within 0.15% (zero link-order artifact).
- Powered by zero-spill AVX-512 `@hw` primitives in CleverLang: fused 16-compression `sha256x32WotsN16/24/32` and `sha256x32StepN16/24/32` with a ping-pong 8-round `R32..63` loop (`xchgq blk, both`, shrinking all six kernels to `12.8–13.7 KB` safely below Zen 5's 16 KB Op-Cache cliff), 2-chain ROB-interleaved `keccakP1600x8WotsPairN16/24/32`, zero-copy `sha512x16StepN24/32` (`vpshldq` + direct `p0`/`p1`), ZMM-column zero-transpose FORS (`vpermt2d`), inline constant-time WOTS+ capture (`SlhZenWotsCap`), and 32-lane (`N=24, 32`) / hoisted 16-lane (`N=16`) public Verify refill.

| Parameter Set | KeyGen (Clever vs fast, rev) | Sign hardened (Clever vs fast signer, rev) | Verify (Clever vs fast, rev) |
|---|---:|---:|---:|
| **SHA2-128s** | **2.01 vs 2.05 ms (1.02×)** | **28.88 vs 29.73 ms (1.03× / 1.09× 1-shot)** | **27.4 vs 28.4 µs (1.04×)** |
| **SHA2-128f** | **35.5 vs 38.0 µs (1.07×)** | **1.73 vs 1.99 ms (1.15×)** | **74.3 vs 78.6 µs (1.06×)** |
| **SHA2-192s** | **3.02 vs 3.15 ms (1.04×)** | **62.88 vs 67.34 ms (1.07× / 1.11× 1-shot)** | **58.6 vs 67.0 µs (1.14×)** |
| **SHA2-192f** | **52.9 vs 57.7 µs (1.09×)** | **3.07 vs 3.57 ms (1.16×)** | **137.8 vs 149.7 µs (1.09×)** |
| **SHA2-256s** | **2.02 vs 2.11 ms (1.04×)** | **60.88 vs 70.55 ms (1.16× / 1.18× 1-shot)** | **80.6 vs 91.5 µs (1.14×)** |
| **SHA2-256f** | **130.1 vs 142.4 µs (1.09×)** | **5.99 vs 6.97 ms (1.16×)** | **148.2 vs 164.2 µs (1.11×)** |
| **SHAKE-128s** | **6.60 vs 7.23 ms (1.10×)** | **94.54 vs 103.16 ms (1.09× / 1.16× 1-shot)** | **77.5 vs 88.7 µs (1.14×)** |
| **SHAKE-128f** | **103.8 vs 113.4 µs (1.09×)** | **5.21 vs 5.67 ms (1.09×)** | **200.9 vs 239.1 µs (1.19×)** |
| **SHAKE-192s** | **9.65 vs 10.58 ms (1.10×)** | **167.79 vs 179.92 ms (1.07× / 1.13× 1-shot)** | **110.9 vs 121.8 µs (1.10×)** |
| **SHAKE-192f** | **151.4 vs 165.7 µs (1.09×)** | **8.36 vs 9.04 ms (1.08×)** | **294.1 vs 332.7 µs (1.13×)** |
| **SHAKE-256s** | **6.37 vs 6.78 ms (1.07×)** | **151.04 vs 156.83 ms (1.04× / 1.08× 1-shot)** | **161.0 vs 177.8 µs (1.10×)** |
| **SHAKE-256f** | **398.5 vs 424.9 µs (1.07×)** | **16.49 vs 17.36 ms (1.05×)** | **313.2 vs 350.4 µs (1.12×)** |

### SLH-DSA WebAssembly (Node v24.14.1 `--no-maglev`, 5 paired rounds, Wave 4)

Raw log: [slhdsa-wasm-w4-5r.txt](bench/results/slhdsa-wasm-w4-5r.txt).
- **Direct verified emitter (`dist/clever_pq.wasm`, 0 LLVM!):** **36–0 sweep** (`SHA2` **2.38× – 3.45×**, `SHAKE` **1.54× – 1.75×**, **`2.191×` geomean** — faster than LLVM on all 36 cells!).
- **LLVM SIMD128 (`dist/clever_pq.llvm.wasm`, 907 KB total for ML-KEM + ML-DSA + SLH-DSA):** **36–0 sweep** (`SHA2` **2.06× – 2.54×**, `SHAKE` **1.54× – 1.71×**, **`1.947×` geomean**).

### SLH-DSA Multi-Thread Cached Signer (`bindings/c/clever_pq_signer.c`, Apple M5 Max, Wave 4)

Raw 144-config before→after log: [slhdsa-m5-parallel-w4.txt](bench/results/slhdsa-m5-parallel-w4.txt). Single dependency-driven pool epoch per signature + 4-leaf `f` tiles + startup Super/P-core SHAKE selection achieved **139 strict 95% CI wins, 5 parity, 0 losses across all 144 configs (`143/144` faster paired medians)**: `sha2_128f` 16T L=2 **0.285 vs 0.322 ms (1.139×)**, `sha2_192f` 16T L=2 **0.487 vs 0.527 ms (1.088×)**, `sha2_128s` 16T L=2 **3.08 vs 3.61 ms (1.180×)**, `shake_256s` 16T L=2 **29.27 vs 40.66 ms (1.395×)** (all 8 sanitizer combos & 3,120 ACVP assertions passed).

---

## ML-KEM & ML-DSA: Zen 5 and M5 Max (15 paired rounds)

Zen 5 latencies improved **1.35–2.28×** by the median of the paired ratios. Clever had the lowest median for **13 of 15 operations** against the tested libraries. Liboqs led ML-KEM-768 KeyGen (5.93 vs 6.06 µs) and Encaps (6.53 vs 6.58 µs). The M5 Max retained **51 of 51 head-to-head wins** on both runs. Its ML-DSA-87 Verify paired latency rose 3.5% in the first run and 0.2% in the repeat. The largest paired slowdown in the repeat was 0.24%.

The table gives the median latency for each build on the first run. The raw logs also report the median of the per-round baseline-to-candidate ratios. [Zen 5 raw log](bench/results/native-zen5-15r.txt), [M5 Max raw log](bench/results/native-m5-15r.txt), [M5 Max repeat](bench/results/native-m5-repeat-15r.txt).

| Operation | Zen 5 baseline → candidate (µs) | M5 Max baseline → candidate (µs) |
|---|---:|---:|
| ML-KEM-768 KeyGen | 8.23 → **6.06** | 4.94 → **4.87** |
| ML-KEM-768 Encaps | 8.91 → **6.58** | 5.71 → **5.36** |
| ML-KEM-768 Decaps | 9.75 → **7.06** | 6.36 → **6.22** |
| ML-KEM-1024 KeyGen | 13.06 → **7.80** | 7.89 → **7.72** |
| ML-KEM-1024 Encaps | 14.16 → **8.74** | 8.60 → **8.57** |
| ML-KEM-1024 Decaps | 15.41 → **9.44** | 9.62 → **9.51** |
| ML-DSA-44 KeyGen | 22.78 → **10.86** | 12.82 → **11.27** |
| ML-DSA-44 Sign | 81.90 → **39.21** | 41.49 → **41.73** |
| ML-DSA-44 Verify | 23.07 → **12.27** | 11.77 → **11.82** |
| ML-DSA-65 KeyGen | 45.69 → **20.06** | 29.38 → **18.45** |
| ML-DSA-65 Sign | 124.48 → **62.58** | 63.41 → **62.89** |
| ML-DSA-65 Verify | 31.26 → **19.30** | 17.78 → **17.80** |
| ML-DSA-87 KeyGen | 52.87 → **28.72** | 32.66 → **29.33** |
| ML-DSA-87 Sign | 132.65 → **65.77** | 79.38 → **78.52** |
| ML-DSA-87 Verify | 51.35 → **29.47** | 30.76 → **30.82** |

### Build and verification

- AMD EPYC 9B45, Clang 23.1.5, `-O3 -march=native`, pinned to logical CPU 3. The baseline was rebuilt from `2c87cbe` using the same CleverLang compiler (`86576ef0`). OpenSSL 4.1.1 came from the host, liboqs 0.16.0 was built with its x86-64 dispatch enabled, and the Rust competitors used `-C target-cpu=native`.
- Apple M5 Max, Apple Clang 21, `-O3 -mcpu=native`. The baseline was the C artifact from `2c87cbe`. The candidate used the narrow matrix, NTT, multiply and mask kernels on this host, with vectorized ExpandS rejection. The competitors match the baseline run below.
- The C distribution chooses its wide profile at compile time when the required AVX-512 features are enabled. The alternate profile uses the tuned Arm paths. Native Zen 5 passed all 640 ACVP vectors with and without `CLEVER_NO_HW`. Native M5 Max, ASan/UBSan, direct Wasm, and LLVM SIMD128 each passed all 1,085 assertions. The full verification gate confirmed all 31 strict no-abort obligations, zero trap sites and a clean `Secret` audit.
- Zen 5 disassembly confirmed spill-free Keccak round loops using `vpternlogq` and `vprolq`. The Arm x4 permutation lowered to two SHA-3 vector loops. The standalone permutation had no round spills, and Apple Clang emitted a few vector spills when inlining it into the eta sampler.
- Run the native comparison with `bench/pair.sh BASELINE_DIST CANDIDATE_DIST 15` after building the Rust competitors. Set `OSSL_PREFIX`, `OQS_PREFIX`, `RUST_PQ_LIB`, and `BENCH_CPU` for the host as needed.

## Apple M5 Max baseline at `2c87cbe`

### Hardware & Build Environment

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
