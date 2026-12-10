# clever-pq

Fast, formally verified **ML-KEM**, **ML-DSA** and **SLH-DSA** (FIPS 203 / 204 / 205) written in Clever, shipped as one zero-dependency C file plus prebuilt WebAssembly for 11 languages.
140/140 `@noabort(strict)` exports, 0 `unsafe`, 542 Lean 4 theorems and compiler-enforced `Secret<..>` constant-time types, with fault-hardened SLH-DSA signing by default.

## Benchmarks

Interactive charts (all 12 SLH-DSA sets, Wasm, linear/log views): **[cleverlang.org/pq](https://cleverlang.org/pq)** · full tables and raw logs: **[BENCHMARKS.md](BENCHMARKS.md)**.

<img alt="ML-KEM and ML-DSA: geomean speedup vs OpenSSL for clever-pq, libcrux, liboqs and RustCrypto" src="docs/charts/mlkem-mldsa.png" width="920">

ML-KEM 3.52× / 4.46× and ML-DSA 3.90× / 2.05× OpenSSL (M5 Max / Zen 5), ahead of every other library in all four cards.

<img alt="SLH-DSA-SHA2-128s on AMD EPYC Zen 5: speed vs OpenSSL, library to library" src="docs/charts/slhdsa-zen5.png" width="920">

<img alt="SLH-DSA-SHA2-128s on Apple M5 Max: speed vs OpenSSL, library to library" src="docs/charts/slhdsa-m5.png" width="920">

SLH-DSA-SHA2-128s, fault-hardened clever-pq Signer: 4.83× OpenSSL on Zen 5 (21.9× on 8 threads), 1.31× on M5 Max (18.9× on 16 threads).

> [!WARNING]
> One bit-flip during unhardened SLH-DSA signing can leak the secret key. rust-pq, OpenSSL, RustCrypto, liboqs and the benchmark-only "no self-checks" builds skip fault checks, so don't use them for hardware wallets, HSMs, validator keys, code signing or long-lived keys. clever-pq always signs fault-hardened.

## Install

| Language | Install / build |
|---|---|
| **C** | Copy [`dist/clever_pq.{c,h}`](dist/) · or `make && make install` · or CMake |
| **C++20** | `#include "clever_pq.hpp"` · [bindings/cpp](bindings/cpp/README.md) |
| **Rust** | `cargo add clever-pq --git https://github.com/cleverlang/clever-pq` |
| **Python** | `pip install 'clever-pq @ git+https://github.com/cleverlang/clever-pq#subdirectory=bindings/python'` |
| **JS / TS / Wasm** | Zero-build Wasm · [bindings/node](bindings/node/README.md) |
| **Go** | cgo · [bindings/go](bindings/go/README.md) |
| **Zig** | `zig fetch --save git+https://github.com/cleverlang/clever-pq` |
| **Swift** | SwiftPM `https://github.com/cleverlang/clever-pq.git` · [bindings/swift](bindings/swift/README.md) |
| **Ruby** | `gem "clever_pq", git: "https://github.com/cleverlang/clever-pq", glob: "bindings/ruby/*.gemspec"` |
| **Java / Kotlin** | JNI · [bindings/java](bindings/java/README.md) |
| **C# / .NET** | [bindings/dotnet](bindings/dotnet/README.md) |

## Quick start

```python
import clever_pq

pk, sk = clever_pq.SLH_DSA_SHA2_128F.keygen()
sig = clever_pq.SLH_DSA_SHA2_128F.sign_hardened(sk, b"message", b"ctx")
assert clever_pq.SLH_DSA_SHA2_128F.verify(pk, b"message", sig, b"ctx")
```

```rust
use clever_pq::{slh_dsa::SlhDsaParam, Randomness};

let p = SlhDsaParam::Sha2_128f;
let (pk, sk) = p.keygen()?;
let sig = p.sign_hardened(&sk, b"message", b"ctx", Randomness::Os)?;
assert!(p.verify(&pk, b"message", b"ctx", &sig));
```

Every other language: [`bindings/`](bindings/).

## Docs & License

- [cleverlang.org/pq](https://cleverlang.org/pq): interactive benchmarks.
- [BENCHMARKS.md](BENCHMARKS.md): every table, the method and the raw logs.
- [proofs/](proofs/) and [tests/run.sh](tests/run.sh): the Lean 4 proofs and the full verification gate (ACVP, fuzzing, fault injection).

**License:** [Apache-2.0 WITH LLVM-exception](LICENSE).
