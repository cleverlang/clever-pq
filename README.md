# clever-pq

Fast, zero-allocation, formally verified **NIST Post-Quantum Cryptography** (ML-KEM, ML-DSA, SLH-DSA) written in Clever and distributed as a single zero-dependency C file + prebuilt WebAssembly, with bindings for C, C++, Rust, Python, Go, Node.js/browsers/Deno/Bun, Zig, Swift, Ruby, Java/Kotlin, and C#/.NET.

- **Complete NIST PQC suite:** FIPS 203 **ML-KEM-768/1024**, FIPS 204 **ML-DSA-44/65/87**, and FIPS 205 **SLH-DSA** (all 12 SHA-2 and SHAKE sets, pure + HashSLH-DSA, hedged + deterministic, plus a multi-threaded cached `Signer`).
- **Zero toolchain overhead:** every binding compiles [`dist/clever_pq.c`](dist/clever_pq.c) with your system C compiler (or runs [`dist/clever_pq.llvm.wasm`](dist/clever_pq.llvm.wasm)). No CleverLang or Zig required.
- **Verified & constant-time:** 140/140 `@noabort(strict)` exports, `0 unsafe`, 0 trap sites, compiler-enforced `Secret<..>` constant-time types, 542 Lean 4 theorems + 54 kernel BV laws, fault-hardened SLH-DSA signing by default, and full NIST ACVP + ASan/UBSan differential fuzzing ([proofs/](proofs/), [tests/run.sh](tests/run.sh)).

## Benchmarks

Paired alternating rounds with byte-for-byte pre-verification before timing; ratios `> 1.00×` favor `clever-pq` (`competitor / clever-pq`). Full tables, methodology, Wasm numbers, and raw logs are in **[BENCHMARKS.md](BENCHMARKS.md)**.

### SLH-DSA (FIPS 205) vs `fastslhdsa 0.1.0`

Hardened vs hardened across all 12 parameter sets (36 operations per target, 5 paired rounds):

| Target | Wins / Ties / Losses | Speedup Range | Geomean |
|---|---:|---:|---:|
| **Apple M5 Max (1T, `-O3 -mcpu=native`)** | **36 / 0 / 0** | **1.14× – 1.64×** | **1.334×** |
| **Apple M5 Max Multi-Thread Signer** (144 configs, T=1..16, L=0..2) | **139 W / 5 P / 0 L** | `128f` 16T **0.285 vs 0.322 ms** · `128s` 16T **3.08 vs 3.61 ms** | — |
| **AMD EPYC 9B45 Zen 5 (1T, `-O3 -march=native`)** | **36 / 0 / 0** (both link orders) | **1.02× – 1.19×** | **1.093×** |
| **WebAssembly Direct Emitter (`--direct`, 0 LLVM)** | **36 / 0 / 0** | **1.54× – 3.45×** | **2.191×** |
| **WebAssembly LLVM SIMD128 (`907 KB`)** | **36 / 0 / 0** | **1.54× – 2.54×** | **1.947×** |

Selected parameter sets (1T hardened vs `fastslhdsa 0.1.0` signer; [all 12 sets in BENCHMARKS.md](BENCHMARKS.md#nist-fips-205-slh-dsa-vs-fastslhdsa-010)):

| Parameter Set | Apple M5 Max — Sign / Verify | AMD EPYC Zen 5 — Sign / Verify |
|---|---:|---:|
| **SLH-DSA-SHA2-128s** | **55.21 vs 65.37 ms (1.19×)** / **33.3 vs 39.6 µs (1.19×)** | **28.88 vs 29.73 ms (1.03×)** / **27.4 vs 28.4 µs (1.04×)** |
| **SLH-DSA-SHA2-128f** | **3.01 vs 3.56 ms (1.18×)** / **92.9 vs 114.1 µs (1.23×)** | **1.73 vs 1.99 ms (1.15×)** / **74.3 vs 78.6 µs (1.06×)** |
| **SLH-DSA-SHA2-256s** | **108.5 vs 148.2 ms (1.36×)** / **87.7 vs 112.2 µs (1.28×)** | **60.88 vs 70.55 ms (1.16×)** / **80.6 vs 91.5 µs (1.14×)** |
| **SLH-DSA-SHAKE-128s** | **212.7 vs 302.4 ms (1.43×)** / **119.4 vs 190.8 µs (1.60×)** | **94.54 vs 103.16 ms (1.09×)** / **77.5 vs 88.7 µs (1.14×)** |
| **SLH-DSA-SHAKE-128f** | **12.01 vs 16.57 ms (1.38×)** / **337.3 vs 552.9 µs (1.64×)** | **5.21 vs 5.67 ms (1.09×)** / **200.9 vs 239.1 µs (1.19×)** |
| **SLH-DSA-SHAKE-256f** | **37.53 vs 51.56 ms (1.37×)** / **514.8 vs 818.2 µs (1.59×)** | **16.49 vs 17.36 ms (1.05×)** / **313.2 vs 350.4 µs (1.12×)** |

### ML-KEM (FIPS 203) vs OpenSSL, liboqs, RustCrypto & libcrux

15 paired rounds, median latency in µs ([M5 Max log](bench/results/native-m5-15r.txt), [Zen 5 log](bench/results/native-zen5-15r.txt)):

**Apple M5 Max (`-O3 -mcpu=native`):**

| Operation | clever-pq | OpenSSL 4.1.0 | liboqs 0.16.0 | RustCrypto 0.3.4 | libcrux 0.0.11 |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 KeyGen | **4.87** | 23.50 (**4.82×**) | 10.08 (**2.07×**) | 25.32 (**5.20×**) | 9.64 (**1.98×**) |
| ML-KEM-768 Encaps | **5.36** | 15.07 (**2.81×**) | 11.97 (**2.23×**) | 26.48 (**4.94×**) | 7.82 (**1.46×**) |
| ML-KEM-768 Decaps | **6.22** | 24.22 (**3.90×**) | 13.50 (**2.17×**) | 36.19 (**5.82×**) | 8.40 (**1.35×**) |
| ML-KEM-1024 KeyGen | **7.72** | 35.05 (**4.54×**) | 15.27 (**1.98×**) | 37.96 (**4.91×**) | 14.12 (**1.83×**) |
| ML-KEM-1024 Encaps | **8.57** | 20.83 (**2.43×**) | 16.88 (**1.97×**) | 38.25 (**4.46×**) | 11.13 (**1.30×**) |
| ML-KEM-1024 Decaps | **9.51** | 30.89 (**3.25×**) | 19.10 (**2.01×**) | 48.45 (**5.09×**) | 11.54 (**1.21×**) |

**AMD EPYC 9B45 Zen 5 (`-O3 -march=native`):**

| Operation | clever-pq | OpenSSL 4.1.1 | liboqs 0.16.0 | RustCrypto 0.3.4 | libcrux 0.0.11 |
|---|---:|---:|---:|---:|---:|
| ML-KEM-768 KeyGen | **6.06** | 32.84 (**5.42×**) | 5.93 (0.98×) | 52.10 (**8.60×**) | 9.37 (**1.55×**) |
| ML-KEM-768 Encaps | **6.58** | 21.15 (**3.21×**) | 6.53 (0.99×) | 51.78 (**7.87×**) | 10.06 (**1.53×**) |
| ML-KEM-768 Decaps | **7.06** | 32.79 (**4.65×**) | 8.71 (**1.23×**) | 71.15 (**10.08×**) | 8.73 (**1.24×**) |
| ML-KEM-1024 KeyGen | **7.80** | 49.44 (**6.34×**) | 7.94 (**1.02×**) | 78.64 (**10.08×**) | 12.55 (**1.61×**) |
| ML-KEM-1024 Encaps | **8.74** | 28.78 (**3.29×**) | 8.88 (**1.02×**) | 75.86 (**8.68×**) | 13.69 (**1.57×**) |
| ML-KEM-1024 Decaps | **9.44** | 43.90 (**4.65×**) | 11.79 (**1.25×**) | 101.03 (**10.70×**) | 12.16 (**1.29×**) |

### ML-DSA (FIPS 204) vs OpenSSL, liboqs & RustCrypto

15 paired rounds, median latency in µs across 64 deterministic messages ([M5 Max log](bench/results/native-m5-15r.txt), [Zen 5 log](bench/results/native-zen5-15r.txt)):

**Apple M5 Max (`-O3 -mcpu=native`):**

| Operation | clever-pq | OpenSSL 4.1.0 | liboqs 0.16.0 | RustCrypto 0.1.2 |
|---|---:|---:|---:|---:|
| ML-DSA-44 KeyGen | **11.27** | 37.79 (**3.35×**) | 22.90 (**2.03×**) | 78.40 (**6.95×**) |
| ML-DSA-44 Sign | **41.73** | 210.60 (**5.05×**) | 58.85 (**1.41×**) | 291.99 (**7.00×**) |
| ML-DSA-44 Verify | **11.82** | 39.25 (**3.32×**) | 22.12 (**1.87×**) | 51.52 (**4.36×**) |
| ML-DSA-65 KeyGen | **18.45** | 72.59 (**3.94×**) | 40.94 (**2.22×**) | 132.60 (**7.19×**) |
| ML-DSA-65 Sign | **62.89** | 329.99 (**5.25×**) | 92.20 (**1.47×**) | 464.16 (**7.38×**) |
| ML-DSA-65 Verify | **17.80** | 61.00 (**3.43×**) | 37.82 (**2.12×**) | 80.79 (**4.54×**) |
| ML-DSA-87 KeyGen | **29.33** | 99.11 (**3.38×**) | 72.41 (**2.47×**) | 187.08 (**6.38×**) |
| ML-DSA-87 Sign | **78.52** | 374.10 (**4.76×**) | 125.09 (**1.59×**) | 512.00 (**6.52×**) |
| ML-DSA-87 Verify | **30.82** | 100.70 (**3.27×**) | 69.04 (**2.24×**) | 135.16 (**4.39×**) |

**AMD EPYC 9B45 Zen 5 (`-O3 -march=native`):**

| Operation | clever-pq | OpenSSL 4.1.1 | liboqs 0.16.0 | RustCrypto 0.1.2 |
|---|---:|---:|---:|---:|
| ML-DSA-44 KeyGen | **10.86** | 26.11 (**2.40×**) | 11.36 (**1.05×**) | 161.84 (**14.90×**) |
| ML-DSA-44 Sign | **39.21** | 89.60 (**2.28×**) | 42.07 (**1.07×**) | 576.52 (**14.70×**) |
| ML-DSA-44 Verify | **12.27** | 18.85 (**1.54×**) | 13.02 (**1.06×**) | 112.49 (**9.17×**) |
| ML-DSA-65 KeyGen | **20.06** | 60.47 (**3.01×**) | 20.43 (**1.02×**) | 266.76 (**13.30×**) |
| ML-DSA-65 Sign | **62.58** | 140.74 (**2.25×**) | 67.13 (**1.07×**) | 899.45 (**14.37×**) |
| ML-DSA-65 Verify | **19.30** | 28.65 (**1.48×**) | 22.16 (**1.15×**) | 174.97 (**9.06×**) |
| ML-DSA-87 KeyGen | **28.72** | 60.83 (**2.12×**) | 30.09 (**1.05×**) | 381.06 (**13.27×**) |
| ML-DSA-87 Sign | **65.77** | 149.22 (**2.27×**) | 69.83 (**1.06×**) | 973.26 (**14.80×**) |
| ML-DSA-87 Verify | **29.47** | 45.33 (**1.54×**) | 31.82 (**1.08×**) | 277.12 (**9.40×**) |

## Install

| Language | Install / Build | Guide |
|---|---|---|
| **C** | Copy `dist/clever_pq.{c,h}` · or `make && make install` · or `cmake -S . -B build` | [dist/](dist/) · [bindings/c](bindings/c/) |
| **C++20** | `#include "clever_pq.hpp"` (CMake target `clever_pq::cpp`) | [bindings/cpp](bindings/cpp/README.md) |
| **Rust** | `cargo add clever-pq --git https://github.com/cleverlang/clever-pq` | [bindings/rust](bindings/rust/README.md) |
| **Python** | `pip install 'clever-pq @ git+https://github.com/cleverlang/clever-pq#subdirectory=bindings/python'` | [bindings/python](bindings/python/README.md) |
| **JS / TS / Browser / Deno / Bun** | Zero-build WebAssembly (`bindings/node/index.mjs` + `dist/clever_pq.llvm.wasm`) | [bindings/node](bindings/node/README.md) |
| **Go** | `cd bindings/go && go test ./...` (cgo) | [bindings/go](bindings/go/README.md) |
| **Zig (0.17+)** | `zig fetch --save git+https://github.com/cleverlang/clever-pq` | [bindings/zig](bindings/zig/README.md) |
| **Swift** | `.package(url: "https://github.com/cleverlang/clever-pq.git", branch: "main")` | [bindings/swift](bindings/swift/README.md) |
| **Ruby** | `gem "clever_pq", git: "https://github.com/cleverlang/clever-pq", glob: "bindings/ruby/*.gemspec"` | [bindings/ruby](bindings/ruby/README.md) |
| **Java / Kotlin** | `cd bindings/java && make test` (JNI) | [bindings/java](bindings/java/README.md) |
| **C# / .NET** | `make shared` + reference `bindings/dotnet/src/CleverPq/CleverPq.csproj` | [bindings/dotnet](bindings/dotnet/README.md) |

Native builds use GCC or Clang (on Windows: `clang-cl` / CMake `-T ClangCL` or MinGW-w64 for `unsigned __int128`). Each guide has the full API and build options.

## Quick start

**Python**

```python
import clever_pq

pk, sk = clever_pq.SLH_DSA_SHA2_128F.keygen()
sig = clever_pq.SLH_DSA_SHA2_128F.sign_hardened(sk, b"message", b"ctx")
assert clever_pq.SLH_DSA_SHA2_128F.verify(pk, b"message", sig, b"ctx")

ek, dk = clever_pq.ML_KEM_768.keygen()
ct, ss = clever_pq.ML_KEM_768.encaps(ek)
assert clever_pq.ML_KEM_768.decaps(dk, ct) == ss
```

**Rust**

```rust
use clever_pq::slh_dsa::SlhDsaParam;
use clever_pq::Randomness;

let p = SlhDsaParam::Sha2_128f;
let (pk, sk) = p.keygen()?;
let sig = p.sign_hardened(&sk, b"message", b"ctx", Randomness::Os)?;
assert!(p.verify(&pk, b"message", b"ctx", &sig));
```

**TypeScript / JavaScript (Node, Browser, Deno, Bun)**

```ts
import { load } from "clever-pq";

const pq = await load();
const slh = pq.slhDsa("SLH-DSA-SHA2-128f");
const { publicKey, secretKey } = slh.keygen();
const sig = slh.signHardened(secretKey, msg, { context });
slh.verify(publicKey, msg, sig, { context });
```

**Swift (zero-setup SwiftPM)**

```swift
import CleverPQ

let kp = try SLHDSAParameterSet.sha2_128f.generateKeyPair()
let signer = try SLHDSASigner(parameterSet: .sha2_128f, secretKey: kp.secretKey, threads: 4, cachedLayers: 1)
let sig = try signer.sign(message: Array("message".utf8))
```

**C**

```c
#include "clever_pq.h"

uint8_t ek[1184], dk[2400], ct[1088], ss1[32], ss2[32], d[32], z[32], m[32];
/* Fill d, z, m from your OS CSPRNG. */
pq_mlkem768_keygen_internal(ek, dk, d, z);
pq_mlkem768_encaps_internal(ct, ss1, ek, m);
pq_mlkem768_decaps(ss2, dk, ct);
```

See [bindings/zig](bindings/zig/README.md), [bindings/go](bindings/go/README.md), [bindings/cpp](bindings/cpp/README.md), [bindings/ruby](bindings/ruby/README.md), [bindings/java](bindings/java/README.md), and [bindings/dotnet](bindings/dotnet/README.md) for the remaining languages.

## Documentation

- [BENCHMARKS.md](BENCHMARKS.md): full 12-set SLH-DSA, ML-KEM, ML-DSA, multi-thread Signer, and WebAssembly tables, methodology, and raw logs.
- [proofs/](proofs/): 542 hand-written Lean 4 kernel theorems (`PqProofs/Audit.lean`, 0 `sorry`, 0 custom axioms).
- [tests/run.sh](tests/run.sh): full verification gate (no-abort, trap-site audit, `Secret` check, ACVP vectors, ASan/UBSan diff fuzzing, fault injection).
- [tools/dist.sh](tools/dist.sh): regenerate `dist/clever_pq.{c,h,wasm,llvm.wasm}` from `src/`.

## License

[Apache License 2.0 with LLVM Exceptions](LICENSE) (`Apache-2.0 WITH LLVM-exception`). See [NOTICE](NOTICE).
