# clever-pq (Rust)

Safe Rust bindings for **clever-pq**: formally verified, constant-time FIPS 205 **SLH-DSA**
(all 12 parameter sets), FIPS 203 **ML-KEM** (768/1024) and FIPS 204 **ML-DSA** (44/65/87).

`build.rs` compiles the single-file C amalgamation `dist/clever_pq.c` with the system C
compiler (via the `cc` crate, always at `-O3`). You don't need the Clever compiler, Zig, CMake,
bindgen, or any toolchain beyond `rustc` and `cc`.

```rust
use clever_pq::slh_dsa::{PreHash, SlhDsaParam};
use clever_pq::Randomness;

let p = SlhDsaParam::Sha2_128f;                 // or "SLH-DSA-SHA2-128f".parse()?
let (pk, sk) = p.keygen()?;                     // OS randomness; sk is wiped on drop
let sig = p.sign(&sk, b"msg", b"ctx", Randomness::Os)?;  // hedged (recommended)
assert!(p.verify(&pk, b"msg", b"ctx", &sig));

let det = p.sign(&sk, b"msg", b"", Randomness::Deterministic)?;     // opt_rand = PK.seed
let kat = p.sign(&sk, b"msg", b"", Randomness::Hedged(&[0u8; 16]))?; // explicit opt_rand
let hard = p.sign_hardened(&sk, b"msg", b"", Randomness::Os)?;       // fault-checked
let ph = p.sign_prehash(&sk, b"msg", b"", PreHash::Sha2_256, Randomness::Os)?;
assert!(p.verify_prehash(&pk, b"msg", b"", PreHash::Sha2_256, &ph));
# Ok::<(), clever_pq::Error>(())
```

| SLH-DSA method (on `SlhDsaParam`) | FIPS 205 |
|---|---|
| `keygen_internal(sk_seed, sk_prf, pk_seed)` / `keygen()` | Alg. 18 / 21 |
| `sign_internal(sk, msg, rnd)` / `verify_internal(pk, msg, sig)` | Alg. 19 / 20 |
| `sign(sk, msg, ctx, rnd)` / `verify(pk, msg, ctx, sig)` | Alg. 22 / 24 |
| `sign_hardened(sk, msg, ctx, rnd)` | Alg. 22, plus recompute-and-verify before release |
| `sign_prehash(sk, msg, ctx, ph, rnd)` / `verify_prehash(pk, msg, ctx, ph, sig)` | Alg. 23 / 25, all 12 `PreHash` functions |

ML-KEM (`clever_pq::ml_kem::MlKemParam`) provides `keygen`, `keygen_internal`, `encaps`,
`encaps_internal`, `decaps`, `check_encaps_key` and `check_decaps_key`. Encapsulation and
decapsulation run the FIPS 203 §7.2/§7.3 key checks first. ML-DSA
(`clever_pq::ml_dsa::MlDsaParam`) provides `keygen`, `keygen_internal`, `sign`, `sign_internal`,
`sign_mu`, `verify`, `verify_internal` and `verify_mu`.

Every input length is checked before the FFI call; the generated C would trap on a violated
precondition. Signing returns `Result`. Verification returns `false` for any malformed input,
including wrong-length signatures (ACVP's `SIG ± 1` cases) and contexts over 255 bytes.

## Build configuration

| Variable | Meaning |
|---|---|
| `CLEVER_PQ_C` | C source(s) to compile, as a `PATH`-style list. Default: `../../dist/clever_pq.c` |
| `CLEVER_PQ_H` | matching header(s), scanned for the exported algorithm families. Default: each source with `.h` |
| `CLEVER_PQ_NATIVE=1` | add `-mcpu=native` (aarch64) / `-march=native` (others) for host builds. Otherwise, on x86, rustc's target features (`-C target-cpu=…`, `+avx2`, …) are forwarded to the C compiler (untested so far; the bindings were developed on arm64) |

| Cargo feature (all on by default) | |
|---|---|
| `slh-dsa`, `ml-kem`, `ml-dsa` | one per algorithm family |
| `os-rng` | `keygen()` / `Randomness::Os` via `getrandom` |

A family's module (`clever_pq::slh_dsa`, `ml_kem`, `ml_dsa`) exists only if its feature is
enabled **and** the header exports it. An enabled but absent family is compiled out with a
`cargo:warning`; a partial family or no family at all is a build error. The generated C needs
clang or gcc on a 64-bit little-endian target (it uses `unsigned __int128`).

## Testing

Until SLH-DSA is merged into `dist/clever_pq.c`, point the build at the standalone source:

```sh
# SLH-DSA only (12 sets: round trip, tamper rejection, ACVP keyGen/sigGen/sigVer);
# ML-KEM/ML-DSA are compiled out with a warning because slhdsa.h does not export them
CLEVER_PQ_C=../../out/slh_bench/slhdsa.c cargo test

# everything: ML-KEM/ML-DSA from dist plus SLH-DSA from the standalone source
CLEVER_PQ_C=../../dist/clever_pq.c:../../out/slh_bench/slhdsa.c cargo test

# all 624 ACVP sigGen cases instead of one per (test group, hash)
CLEVER_PQ_ACVP_FULL=1 CLEVER_PQ_C=../../out/slh_bench/slhdsa.c \
  cargo test --release --no-default-features --features slh-dsa,os-rng --test slhdsa acvp
```

Once `dist/clever_pq.c` exports SLH-DSA, a plain `cargo test` covers everything.

ACVP vectors are read from `<repo>/tests/vectors`.
