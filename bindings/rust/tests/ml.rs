//! ML-KEM and ML-DSA: round trip, tamper rejection and NIST ACVP keyGen / encapsulation checks
//! against `<repo>/tests/vectors`.

use std::collections::HashMap;
use std::path::PathBuf;

type Vector = HashMap<String, String>;

#[allow(dead_code)]
fn vectors(name: &str) -> Vec<Vector> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/vectors").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let text = text.replace("\r\n", "\n");
    text.split("\n\n")
        .map(|stanza| {
            stanza
                .lines()
                .filter(|l| !l.starts_with('#') && l.contains('='))
                .map(|l| {
                    let (k, v) = l.split_once('=').unwrap();
                    (k.to_owned(), v.to_owned())
                })
                .collect::<Vector>()
        })
        .filter(|v| !v.is_empty())
        .collect()
}

#[allow(dead_code)]
fn hex(v: &Vector, k: &str) -> Vec<u8> {
    let s = &v[k];
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

#[cfg(all(cpq_mlkem, feature = "os-rng"))]
mod ml_kem {
    use super::*;
    use clever_pq::ml_kem::MlKemParam;
    use clever_pq::Error;

    #[test]
    fn roundtrip_and_tamper() {
        for p in MlKemParam::ALL {
            let (ek, dk) = p.keygen().unwrap();
            assert!(p.check_encaps_key(&ek) && p.check_decaps_key(&dk));
            let (ct, ss) = p.encaps(&ek).unwrap();
            assert_eq!(p.decaps(&dk, &ct).unwrap().as_bytes(), ss.as_bytes(), "{}", p.name());
            let mut bad = ct.clone();
            bad[0] ^= 1;
            assert_ne!(p.decaps(&dk, &bad).unwrap().as_bytes(), ss.as_bytes(), "implicit rejection");
            let mut bad_dk = dk.to_vec();
            bad_dk[p.decaps_key_len() - 40] ^= 1; // inside H(ek)
            assert_eq!(p.decaps(&bad_dk, &ct), Err(Error::InvalidKey));
            let bad_ek = vec![0xff; p.encaps_key_len()]; // coefficients >= q
            assert_eq!(p.encaps(&bad_ek).map(|_| ()), Err(Error::InvalidKey));
            assert!(matches!(p.decaps(&dk, &ct[1..]), Err(Error::InvalidLength { .. })));
        }
    }

    #[test]
    fn acvp() {
        for (p, tag) in [(MlKemParam::MlKem768, "768"), (MlKemParam::MlKem1024, "1024")] {
            for v in vectors(&format!("mlkem{tag}_keygen.vec")) {
                let (ek, dk) = p.keygen_internal(&hex(&v, "d"), &hex(&v, "z")).unwrap();
                assert_eq!(ek, hex(&v, "ek"));
                assert_eq!(dk.as_bytes(), &hex(&v, "dk")[..]);
            }
            let mut n = 0;
            for v in vectors(&format!("mlkem{tag}_encapdecap.vec")) {
                if v.get("function").map(String::as_str) == Some("encapsulation") {
                    let (ct, ss) = p.encaps_internal(&hex(&v, "ek"), &hex(&v, "m")).unwrap();
                    assert_eq!(ct, hex(&v, "c"), "tcId={}", v["tcId"]);
                    assert_eq!(ss.as_bytes(), &hex(&v, "k")[..]);
                    n += 1;
                }
            }
            assert!(n > 0);
        }
    }
}

#[cfg(all(cpq_mldsa, feature = "os-rng"))]
mod ml_dsa {
    use super::*;
    use clever_pq::ml_dsa::MlDsaParam;
    use clever_pq::{Error, Randomness};

    #[test]
    fn roundtrip_and_tamper() {
        for p in MlDsaParam::ALL {
            let (pk, sk) = p.keygen().unwrap();
            let sig = p.sign(&sk, b"msg", b"ctx", Randomness::Os).unwrap();
            assert!(p.verify(&pk, b"msg", b"ctx", &sig), "{}", p.name());
            assert!(!p.verify(&pk, b"msG", b"ctx", &sig));
            assert!(!p.verify(&pk, b"msg", b"", &sig));
            let mut bad = sig.clone();
            bad[7] ^= 1;
            assert!(!p.verify(&pk, b"msg", b"ctx", &bad));
            assert!(!p.verify(&pk, b"msg", b"ctx", &sig[1..]));
            let d1 = p.sign(&sk, b"", b"", Randomness::Deterministic).unwrap();
            assert_eq!(d1, p.sign(&sk, b"", b"", Randomness::Deterministic).unwrap());
            assert!(p.verify(&pk, b"", b"", &d1));
            let isig = p.sign_internal(&sk, b"raw", Randomness::Os).unwrap();
            assert!(p.verify_internal(&pk, b"raw", &isig));
            let mu = [7u8; 64];
            let msig = p.sign_mu(&sk, &mu, Randomness::Os).unwrap();
            assert!(p.verify_mu(&pk, &mu, &msig));
            assert!(!p.verify_mu(&pk, &[8u8; 64], &msig));
            assert_eq!(p.sign(&sk, b"m", &[0u8; 256], Randomness::Os), Err(Error::ContextTooLong(256)));
        }
    }

    #[test]
    fn acvp_keygen() {
        for (p, tag) in [(MlDsaParam::MlDsa44, "44"), (MlDsaParam::MlDsa65, "65"), (MlDsaParam::MlDsa87, "87")] {
            for v in vectors(&format!("mldsa{tag}_keygen.vec")) {
                let (pk, sk) = p.keygen_internal(&hex(&v, "seed")).unwrap();
                assert_eq!(pk, hex(&v, "pk"));
                assert_eq!(sk.as_bytes(), &hex(&v, "sk")[..]);
            }
        }
    }
}
