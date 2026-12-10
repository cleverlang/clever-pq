# clever-pq

Fast, zero-allocation, formally verified **NIST post-quantum cryptography** written in Clever, shipped as one zero-dependency C file plus prebuilt WebAssembly, with bindings for 11 languages.

- **The complete NIST PQC suite:** FIPS 203 **ML-KEM-768/1024**, FIPS 204 **ML-DSA-44/65/87** and FIPS 205 **SLH-DSA** (all 12 SHA-2 and SHAKE sets, pure and HashSLH-DSA, hedged and deterministic, plus a multi-threaded cached `Signer`).
- **One C file, no toolchain:** every binding compiles [`dist/clever_pq.c`](dist/clever_pq.c) with your system C compiler or loads [`dist/clever_pq.llvm.wasm`](dist/clever_pq.llvm.wasm). C, C++, Rust, Python, Go, JS/TS, Zig, Swift, Ruby, Java/Kotlin and C#/.NET.
- **Verified and constant-time:** 140/140 `@noabort(strict)` exports, 0 `unsafe`, 0 trap sites, compiler-enforced `Secret<..>` constant-time types, 542 Lean 4 theorems, fault-hardened SLH-DSA signing by default, NIST ACVP vectors and ASan/UBSan differential fuzzing.

## Benchmarks

Higher / longer bar = faster. Interactive charts: **[cleverlang.org/pq](https://cleverlang.org/pq)** · full tables and raw logs: **[BENCHMARKS.md](BENCHMARKS.md)**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/geomean-overview-dark.svg">
  <img alt="clever-pq geomean speedup across ML-KEM, ML-DSA and SLH-DSA" src="docs/charts/geomean-overview-light.svg">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/slhdsa-speed-zen5-dark.svg">
  <img alt="SLH-DSA-SHA2-128s on AMD EPYC 9B45 (Zen 5): speed vs OpenSSL for clever-pq and 12 other implementations" src="docs/charts/slhdsa-speed-zen5-light.svg">
</picture>

SLH-DSA-SHA2-128s on Zen 5, OpenSSL 1 thread = 1.00×. Shipped, fault-hardened clever-pq Signer: **4.83×** (1 thread), **21.9×** (8 threads). Benchmark-only no-self-checks build: 9.66× / 43.8×. Verify **4.17×**, KeyGen **7.21×**.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/slhdsa-speed-m5-dark.svg">
  <img alt="SLH-DSA-SHA2-128s on Apple M5 Max: speed vs OpenSSL for clever-pq and 15 other implementations" src="docs/charts/slhdsa-speed-m5-light.svg">
</picture>

Same on M5 Max. Hardened Signer: **1.31×** (1 thread), **18.9×** (16 threads). No-self-checks build: 2.51× / 36.2×. Verify **1.84×**, KeyGen **1.93×**.

> [!WARNING]
> **Unhardened SLH-DSA signing is unsafe for keys that matter.** In SLH-DSA, a single transient bit-flip during signing can leak secret key material that lets an attacker forge signatures (the grafting-trees fault attack). rust-pq, OpenSSL, BoringSSL, RustCrypto, liboqs and the other grey libraries in these charts skip per-signature fault checks, and so do the amber benchmark-only "no self-checks" builds. **Do not use unhardened SLH-DSA signing** in hardware wallets, HSMs, validator or sequencer keys, firmware or code signers, or for long-lived production keys. clever-pq's public API, bindings and `dist/` always sign fault-hardened. There is no unhardened public signing path.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/charts/mlkem-mldsa-dark.svg">
  <img alt="ML-KEM and ML-DSA: clever-pq speedup vs OpenSSL, liboqs, RustCrypto and libcrux" src="docs/charts/mlkem-mldsa-light.svg">
</picture>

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

- [cleverlang.org/pq](https://cleverlang.org/pq): interactive benchmark charts.
- [BENCHMARKS.md](BENCHMARKS.md): every table, the methodology and links to the raw logs.
- [proofs/](proofs/): 542 Lean 4 kernel theorems (`PqProofs/Audit.lean`, 0 `sorry`, 0 custom axioms).
- [tests/run.sh](tests/run.sh): the full verification gate (no-abort, trap-site audit, `Secret` check, ACVP vectors, ASan/UBSan differential fuzzing, fault injection).
- [tools/dist.sh](tools/dist.sh): regenerates `dist/clever_pq.{c,h,wasm,llvm.wasm}` from `src/`.

**License:** [Apache-2.0 WITH LLVM-exception](LICENSE). See [NOTICE](NOTICE).
