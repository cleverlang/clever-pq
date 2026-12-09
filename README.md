# clever-pq

Formally verified, compiler-enforced constant-time **NIST Post-Quantum Cryptography Suite** written in standalone [Clever](../cleverlang) with zero external Clever dependencies, zero heap allocation, and drop-in single-file C + WebAssembly outputs:

- **NIST FIPS 203 (ML-KEM)**: `ML-KEM-768` & `ML-KEM-1024` (`KeyGen_internal`, `Encaps_internal`, `Decaps` with constant-time implicit rejection, §7.2 `check_ek`, §7.3 `check_dk`).
- **NIST FIPS 204 (ML-DSA / Dilithium)**: `ML-DSA-44`, `ML-DSA-65`, & `ML-DSA-87` (`KeyGen_internal`, `Sign_internal`, pure `Sign` with context, `Sign_mu`, `Verify_internal`, pure `Verify` with context, `Verify_mu`).
- **NIST FIPS 205 (SLH-DSA)** covers all 12 SHA2 and SHAKE parameter sets, with pure, pre-hash, and internal signing hardened by default. The C Signer also supports parallel signing and caching.
- **NIST FIPS 202 (SHA-3 / SHAKE)** uses single-state and batched Keccak-f[1600], with AVX-512 on Zen 5 and Arm SHA-3 instructions on Apple Silicon. Public and secret state labels are preserved throughout each permutation.

## Guarantees

- **100% `@noabort(strict)`, 0 `unsafe`, 0 trap sites.** All 140 exported functions are proven `@noabort(strict)` (`tests/noabort.expect`) under `CLEVER_TV=strict`: no bounds, overflow, shift, division, or unwrap trap, no recursion, and zero heap allocation. `tools/sites.py` reports **0 trap sites** on both C and Wasm targets; `dist/clever_pq.c` contains **0 `__builtin_trap`** instructions; `tools/wasm_traps.py` confirms **0 reachable trap checks** in both `dist/clever_pq.wasm` (verified direct emitter) and `dist/clever_pq.llvm.wasm` (LLVM SIMD128).
- **Compiler-enforced `Secret<..>` constant-time types.** Every secret seed, key, noise polynomial, masking vector, intermediate commitment, decrypted message, and re-encrypted ciphertext is typed `Secret<..>`. `clever secrets` enforces no secret-dependent branch, address, index, division, or trap. The release gate pins every `declassify` site in `tests/declassify.expect`, including the SLH-DSA signing and verification release points.
- **Formal Lean 4 + Clever kernel proofs (0 `sorry`, 0 custom axioms).**
  - **542 standalone Lean 4 (`v4.34.0`) hand-written kernel theorems** (2,648 audited declarations across 11 modules) in `proofs/`, verified by module-level `PqProofs/Audit.lean` (`Lean.collectAxioms`, checking public and private declarations alike) with 0 `sorry`, 0 `axiom`, 0 `admit`, 0 `native_decide`:
    - **ML-KEM & ML-DSA (207 theorems)** (`MlKemArith.lean`, `MlDsaArith.lean`, `MlDsaRounding.lean`, `BitPacking.lean`): `q = 3329` & `q = 8380417` Montgomery/Barrett/Shoup bounds, full 7-layer/8-layer 256-coeff `INTT(NTT(f)) = f mod q`, FIPS 204 `Power2Round`/`Decompose`/`UseHint(MakeHint)`, and exact bit-packing bijections.
    - **SLH-DSA FIPS 205 (335 theorems)** (`SlhDsaParams.lean`, `SlhDsaAddress.lean`, `SlhDsaEncoding.lean`, `SlhDsaWots.lean`, `SlhDsaTrees.lean`, `SlhDsaFors.lean`, `SlhDsaSign.lean`): all 12 Table 2 parameter sets, 32-byte/22-byte ADRS encoding, live 4-lane WOTS+ scheduler termination (`count <= 67` ticks) and Alg 6/7/8 equivalence, live tiled treehash (`tileHeight = min(h, 5)`, `low = tileHeight - 2`) & heap-cache derivation, FORS Alg 14–17, HT & pure/pre-hash `M'` domain-separation injectivity (Alg 18–25), and hardened release soundness (`hardened_release_sound`, `join_release_sound`).
  - **54 Clever kernel `proof by bv` laws** in `src/` (13 covering Keccak, ML-KEM, and ML-DSA; **41 binding SLH-DSA laws** covering scalar SHA ops, ADRS projections, index masks, WOTS+ checksum digits, and padding).
- **Byte-for-byte NIST ACVP compliance + ASan/UBSan differential fuzzing + fault testing.**
  - **640 official NIST ACVP FIPS 203 & 204 vectors** (**1,085/1,085 assertions**) and **36 official NIST ACVP FIPS 205 SLH-DSA suites** (**2,784/2,784 native C assertions**, **1,248/1,248 WebAssembly assertions** on both Wasm builds) pass byte-for-byte under `-O3 -mcpu=native`, `-O1 -fsanitize=address,undefined`, and Node `--no-maglev`.
  - Differential fuzzing under ASan/UBSan (`tests/c/fuzz_diff.c`, `tests/c/fuzz_slhdsa.c`) verifies ML-KEM, ML-DSA, and all 12 SLH-DSA sets (pure, all 12 pre-hash OIDs, tamper rejection) against OpenSSL 4.1.0, `liboqs 0.16.0`, RustCrypto (`ml-kem 0.3.4`, `ml-dsa 0.1.2`), Cryspen `libcrux-ml-kem 0.0.11`, and `fastslhdsa 0.1.0`. Real-kernel fault-injection tests (`tests/c/test_slhdsa_fault.c`) and an assembly twin gate (`tools/check_slhdsa_twins.py`) verify fault detection and zero-fill across `f`, `s`, and parallel release paths.

## SLH-DSA (FIPS 205) vs `fastslhdsa 0.1.0` (hardened vs hardened, 5 paired rounds)

Measured against unified `dist/clever_pq.{c,wasm,llvm.wasm}` across all 12 parameter sets (36 operations per target). [Full SLH-DSA tables, Zen 5, parallel Signer, and raw logs](BENCHMARKS.md#nist-fips-205-slh-dsa-vs-fastslhdsa-010).

| Target | Wins / Ties / Losses | Speedup Range | Geomean |
|---|---:|---:|---:|
| **Apple M5 Max (1T, `-O3 -mcpu=native`)** | **36 / 0 / 0** | **1.14× – 1.64×** (up to **1.53×** 1-shot Sign) | **1.334×** |
| **Apple M5 Max Multi-Thread Signer (144 configs, T=1..16, L=0..2)** | **139 W / 5 P / 0 L** | `128f` 16T **0.285 ms (1.14×)**, `128s` 16T **3.08 ms (1.18×)**, `shake_256s` 16T **1.40×** | — |
| **WebAssembly Direct Verified Emitter (`--direct`, 0 LLVM)** | **36 / 0 / 0** | **1.54× – 3.45×** | **2.191×** |
| **WebAssembly LLVM SIMD128 (`907 KB`, Node `--no-maglev`)** | **36 / 0 / 0** | **1.54× – 2.54×** | **1.947×** |
| **AMD EPYC 9B45 Zen 5 (`clevergcp`, `-O3 -march=native`)** | **36 / 0 / 0** (rev) · **36 / 0 / 0** (std) | **1.02× – 1.19×** (rev, 36/36 wins on both link orders; up to **1.18×** 1-shot Sign) | **1.093×** (rev) / **1.092×** (std) |

## Apple M5 Max baseline (`2c87cbe`, `-O3 -mcpu=native`, 11 paired rounds)

**51 wins, 0 ties, 0 losses** across all 15 operations against the four tested competitors. [Current Zen 5 and M5 Max measurements, methodology, and raw logs](BENCHMARKS.md).

| Suite | Operation order | Native latency (µs) |
|---|---|---:|
| ML-KEM-768 | KeyGen / Encaps / Decaps | **4.87 / 5.46 / 6.25** |
| ML-KEM-1024 | KeyGen / Encaps / Decaps | **7.63 / 8.48 / 9.65** |
| ML-DSA-44 | KeyGen / Sign / Verify | **12.74 / 41.29 / 11.84** |
| ML-DSA-65 | KeyGen / Sign / Verify | **28.21 / 62.23 / 17.53** |
| ML-DSA-87 | KeyGen / Sign / Verify | **31.74 / 74.16 / 29.17** |

## Install & Use Everywhere (Zero CleverLang Dependency)

Every language binding compiles directly from the single-file C amalgamation [`dist/clever_pq.c`](dist/clever_pq.c) (GCC or Clang; on Windows use `clang-cl` / CMake `-T ClangCL` or MinGW-w64 for `unsigned __int128`), plus the optional POSIX multi-threaded cached SLH-DSA Signer [`bindings/c/clever_pq_signer.c`](bindings/c/clever_pq_signer.c), or runs the prebuilt WebAssembly module [`dist/clever_pq.llvm.wasm`](dist/clever_pq.llvm.wasm). **No CleverLang or Zig toolchain is required.**

| Language / Platform | Install / Build | Binding |
|---|---|---|
| **C (Linux, macOS, Windows, iOS, embedded)** | Copy `dist/clever_pq.{c,h}` or `make && make install` or `cmake -S . -B build` | [`dist/`](dist/) · [`bindings/c/`](bindings/c/) |
| **C++20** | `#include "clever_pq.hpp"` + `cmake` target `clever_pq::cpp` (or `make test-cpp`) | [`bindings/cpp/`](bindings/cpp/) |
| **Rust** | `cargo add clever-pq --git https://github.com/cleverlang/clever-pq` | [`bindings/rust/`](bindings/rust/) |
| **Python 3.10+** | `pip install "clever-pq @ git+https://github.com/cleverlang/clever-pq#subdirectory=bindings/python"` | [`bindings/python/`](bindings/python/) |
| **JS / TS / Node / Browser / Deno / Bun** | Zero-build WebAssembly (`dist/clever_pq.llvm.wasm` / `dist/clever_pq.wasm`) | [`bindings/node/`](bindings/node/) |
| **Go (cgo)** | `cd bindings/go && go test ./...` | [`bindings/go/`](bindings/go/) |
| **Zig (0.17+)** | `zig fetch --save git+https://github.com/cleverlang/clever-pq` (`zig build test` / `zig build lib`) | [`bindings/zig/`](bindings/zig/) |
| **Swift (macOS / iOS / Linux)** | `.package(url: "https://github.com/cleverlang/clever-pq.git", branch: "main")` (`swift test -c release`) | [`bindings/swift/`](bindings/swift/) |
| **Ruby (3.1+, GVL-free)** | `cd bindings/ruby/ext/clever_pq && ruby extconf.rb && make` | [`bindings/ruby/`](bindings/ruby/) |
| **Java 17+ / Kotlin (JNI)** | `cd bindings/java && make test` | [`bindings/java/`](bindings/java/) |
| **.NET 8+ / C# (P/Invoke)** | `make shared` + `dotnet run --project bindings/dotnet/tests/CleverPq.Tests` | [`bindings/dotnet/`](bindings/dotnet/) |

### Quick Start Examples

**C** — drop `dist/clever_pq.c` and `dist/clever_pq.h` into any project (or link `-lclever_pq` via `make install` / `pkg-config clever-pq` / CMake `clever_pq::clever_pq`):

```c
#include "clever_pq.h"
#include "clever_pq_signer.h"

/* FIPS 203 ML-KEM-768 */
uint8_t ek[1184], dk[2400], ct[1088], ss1[32], ss2[32], d[32], z[32], m[32];
/* Fill d, z, m from your OS CSPRNG (e.g. arc4random_buf / getrandom). */
pq_mlkem768_keygen_internal(ek, dk, d, z);
pq_mlkem768_encaps_internal(ct, ss1, ek, m);
pq_mlkem768_decaps(ss2, dk, ct); /* ss1 == ss2 */

/* FIPS 204 ML-DSA-65 */
uint8_t pk[1952], sk[4032], sig[3309], seed[32], rnd[32];
pq_mldsa65_keygen_internal(pk, sk, seed);
pq_mldsa65_sign(sig, sk, msg, msg_len, ctx, ctx_len, rnd);
bool ok = pq_mldsa65_verify(pk, msg, msg_len, ctx, ctx_len, sig);

/* FIPS 205 SLH-DSA-SHA2-128f (fault-hardened) */
uint8_t spk[32], ssk[64], ssig[17088], s1[16], s2[16], s3[16], opt[16];
pq_slhdsa_sha2_128f_keygen_internal(spk, ssk, s1, s2, s3);
pq_slhdsa_sha2_128f_sign_hardened(ssig, ssk, msg, msg_len, ctx, ctx_len, opt, true);
bool sok = pq_slhdsa_sha2_128f_verify(spk, msg, msg_len, ctx, ctx_len, ssig);
```

**Rust**
```rust
use clever_pq::slh_dsa::SlhDsaParam;
use clever_pq::Randomness;
let p = SlhDsaParam::Sha2_128f;
let (pk, sk) = p.keygen()?;
let sig = p.sign_hardened(&sk, b"hello", b"ctx", Randomness::Os)?;
assert!(p.verify(&pk, b"hello", b"ctx", &sig));
```

**Python**
```python
import clever_pq
p = clever_pq.SLH_DSA_SHA2_128F
pk, sk = p.keygen()
sig = p.sign_hardened(sk, b"hello", b"ctx")
assert p.verify(pk, b"hello", sig, b"ctx")
```

**TypeScript / JavaScript (Node, Browser, Deno, Bun — WebAssembly)**
```ts
import { load } from "clever-pq";
const pq = await load();
const slh = pq.slhDsa("SLH-DSA-SHA2-128f");
const { publicKey, secretKey } = slh.keygen();
const sig = slh.signHardened(secretKey, msg, { context });
const ok = slh.verify(publicKey, msg, sig, { context });
```

**Swift (SwiftPM — zero setup, compiles C directly)**
```swift
import CleverPQ
let kp = try SLHDSAParameterSet.sha2_128f.generateKeyPair()
let signer = try SLHDSASigner(parameterSet: .sha2_128f, secretKey: kp.secretKey, threads: 4, cachedLayers: 1)
let sig = try signer.sign(message: Array("hello".utf8))
```

**Zig (0.17+)**
```zig
const pq = @import("clever_pq");
const kp = pq.SlhDsaSha2_128f.keygenInternal(&sk_seed, &sk_prf, &pk_seed);
const sig = try pq.SlhDsaSha2_128f.sign(&kp.sk, "hello", "ctx", &opt_rand);
```

## Layout

| Path | Description |
|---|---|
| `src/keccak/keccak.clvr` | FIPS 202 Keccak-f[1600] with public and secret 1x/2x and interleaved public 3x, SHA3-256/512, SHAKE128/256 |
| `src/mlkem/mlkem_arith.clvr`, `src/mlkem/mlkem.clvr` | FIPS 203 ML-KEM-768 & ML-KEM-1024 + NEON `SQRDMULH` NTT/INTT/BaseMul |
| `src/mldsa/mldsa_arith.clvr`, `src/mldsa/mldsa.clvr` | FIPS 204 ML-DSA-44, ML-DSA-65 & ML-DSA-87 + NEON `SQRDMULH` NTT/INTT + vectorized Decompose/MakeHint/Norm |
| `src/slhdsa/` | FIPS 205 SLH-DSA (all 12 parameter sets): 3-profile ARM64/Zen 5 AVX-512/Wasm SIMD128 kernels, hardened signing, parallel job exports, 41 BV laws |
| `src/api.clvr` | 140 `@noabort(strict)` C & Wasm ABI exports |
| `bindings/` | Zero-Clever-dependency bindings for C (`bindings/c/`), C++20 (`bindings/cpp/`), Rust, Python, Go, Node/TS/Wasm, Zig, Swift, Ruby, Java/Kotlin, and .NET/C# |
| `Makefile`, `CMakeLists.txt`, `build.zig`, `Package.swift` | Native build & package manifests (static/shared libs, pkg-config, CMake, Zig, SwiftPM) |
| `proofs/` | Standalone Lean 4 (`v4.34.0`) verification suite: 542 hand-written theorems (`PqProofs/Audit.lean`) |
| `dist/` | Drop-in `clever_pq.c`, `clever_pq.h`, `clever_pq.wasm`, `clever_pq.llvm.wasm` (`tools/dist.sh`) |
| `tests/` | Verification gate (`tests/run.sh`), 640 official NIST ACVP vectors (`tests/vectors/`), ASan/UBSan fuzzer (`tests/c/fuzz_diff.c`), Wasm tests |
| `bench/` | Native & Wasm paired benchmarks (`bench/run.sh`), Rust competitor crate (`bench/rust/`), raw logs (`bench/results/`) |

## Verification & Benchmarks

Set `CLEVER_BIN` to a CleverLang compiler with SHA-NI and `keccakP1600x8` support.
Regenerate the distribution with `./tools/heavy.sh ./tools/dist.sh`. The C artifact selects
the wide kernels when compiled with AVX-512F, VL, BW, DQ, VBMI, VBMI2, and SHA enabled.
Set `CLEVER_HEAVY` to the absolute path of CleverLang's `tools/heavy.sh` if the
checkout is outside `~/projects/clever/cleverlang`.

```sh
export PATH="$HOME/.elan/bin:$PATH"
./tools/heavy.sh env RUSTFLAGS="-C target-cpu=native" cargo build --manifest-path bench/rust/Cargo.toml --locked --release
python3 tools/import_slhdsa_acvp.py ../fastslhdsa/vectors/acvp
FASTSLHDSA_PREFIX=../fastslhdsa/zig-out ./tests/run.sh   # Full C and Wasm release gate
./bench/run.sh 11   # 11-round paired native & Wasm benchmarks
```

## License

clever-pq is licensed under the [Apache License 2.0 with LLVM Exceptions](LICENSE) (`Apache-2.0 WITH LLVM-exception`), like the rest of CleverLang. It covers every version of this repository, including commits made before the license file was added. See [NOTICE](NOTICE).
