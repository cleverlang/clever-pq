//! FIPS 203 ML-KEM (module-lattice key encapsulation): ML-KEM-768 and ML-KEM-1024.

#[cfg(feature = "os-rng")]
use crate::Scratch;
use crate::{check_len, Error, Result, SecretBytes, SecretKey, SharedSecret};

type KeygenFn = unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *const u8);
type EncapsFn = unsafe extern "C" fn(*mut u8, *mut u8, *const u8, *const u8);
type DecapsFn = unsafe extern "C" fn(*mut u8, *const u8, *const u8);
type CheckFn = unsafe extern "C" fn(*const u8) -> bool;

struct Fns {
    keygen_internal: KeygenFn,
    encaps_internal: EncapsFn,
    decaps: DecapsFn,
    check_ek: CheckFn,
    check_dk: CheckFn,
}

macro_rules! ffi_set {
    ($module:ident, $tag:literal) => {
        mod $module {
            extern "C" {
                #[link_name = concat!("pq_mlkem", $tag, "_keygen_internal")]
                pub fn keygen_internal(ek: *mut u8, dk: *mut u8, d: *const u8, z: *const u8);
                #[link_name = concat!("pq_mlkem", $tag, "_encaps_internal")]
                pub fn encaps_internal(ct: *mut u8, ss: *mut u8, ek: *const u8, m: *const u8);
                #[link_name = concat!("pq_mlkem", $tag, "_decaps")]
                pub fn decaps(ss: *mut u8, dk: *const u8, ct: *const u8);
                #[link_name = concat!("pq_mlkem", $tag, "_check_ek")]
                pub fn check_ek(ek: *const u8) -> bool;
                #[link_name = concat!("pq_mlkem", $tag, "_check_dk")]
                pub fn check_dk(dk: *const u8) -> bool;
            }
            pub(super) static FNS: super::Fns =
                super::Fns { keygen_internal, encaps_internal, decaps, check_ek, check_dk };
        }
    };
}

ffi_set!(mlkem768, "768");
ffi_set!(mlkem1024, "1024");

/// Shared secret length in bytes.
pub const SHARED_SECRET_LEN: usize = 32;

/// An ML-KEM parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlKemParam {
    /// ML-KEM-768
    MlKem768,
    /// ML-KEM-1024
    MlKem1024,
}

impl MlKemParam {
    /// Both parameter sets.
    pub const ALL: [MlKemParam; 2] = [Self::MlKem768, Self::MlKem1024];

    fn fns(self) -> &'static Fns {
        match self {
            Self::MlKem768 => &mlkem768::FNS,
            Self::MlKem1024 => &mlkem1024::FNS,
        }
    }
    /// `"ML-KEM-768"` or `"ML-KEM-1024"`.
    pub const fn name(self) -> &'static str {
        match self {
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }
    /// Encapsulation key length.
    pub const fn encaps_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 1184,
            Self::MlKem1024 => 1568,
        }
    }
    /// Decapsulation key length.
    pub const fn decaps_key_len(self) -> usize {
        match self {
            Self::MlKem768 => 2400,
            Self::MlKem1024 => 3168,
        }
    }
    /// Ciphertext length.
    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::MlKem768 => 1088,
            Self::MlKem1024 => 1568,
        }
    }

    /// FIPS 203 Algorithm 16: derives `(ek, dk)` from the 32-byte seeds `d` and `z`.
    pub fn keygen_internal(self, d: &[u8], z: &[u8]) -> Result<(Vec<u8>, SecretKey)> {
        check_len("d", d, 32)?;
        check_len("z", z, 32)?;
        let mut ek = vec![0u8; self.encaps_key_len()];
        let mut dk = SecretBytes::zeroed(self.decaps_key_len());
        // SAFETY: buffer lengths match the parameter set.
        unsafe { (self.fns().keygen_internal)(ek.as_mut_ptr(), dk.0.as_mut_ptr(), d.as_ptr(), z.as_ptr()) };
        Ok((ek, dk))
    }

    /// FIPS 203 Algorithm 19: a fresh `(encapsulation_key, decapsulation_key)` from OS randomness.
    #[cfg(feature = "os-rng")]
    pub fn keygen(self) -> Result<(Vec<u8>, SecretKey)> {
        let mut seeds = Scratch([0u8; 64]);
        crate::fill_random(&mut seeds.0)?;
        self.keygen_internal(&seeds.0[..32], &seeds.0[32..])
    }

    /// FIPS 203 §7.2 encapsulation-key check (length, then modulus check).
    pub fn check_encaps_key(self, ek: &[u8]) -> bool {
        // SAFETY: length checked first.
        ek.len() == self.encaps_key_len() && unsafe { (self.fns().check_ek)(ek.as_ptr()) }
    }

    /// FIPS 203 §7.3 decapsulation-key check (length, then hash check).
    pub fn check_decaps_key(self, dk: &[u8]) -> bool {
        // SAFETY: length checked first.
        dk.len() == self.decaps_key_len() && unsafe { (self.fns().check_dk)(dk.as_ptr()) }
    }

    /// FIPS 203 Algorithm 17 with explicit 32-byte randomness `m`, after the §7.2 key check.
    /// Returns `(ciphertext, shared_secret)`.
    pub fn encaps_internal(self, ek: &[u8], m: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
        check_len("encapsulation key", ek, self.encaps_key_len())?;
        check_len("m", m, 32)?;
        if !self.check_encaps_key(ek) {
            return Err(Error::InvalidKey);
        }
        let mut ct = vec![0u8; self.ciphertext_len()];
        let mut ss = SecretBytes::zeroed(SHARED_SECRET_LEN);
        // SAFETY: buffer lengths match the parameter set.
        unsafe { (self.fns().encaps_internal)(ct.as_mut_ptr(), ss.0.as_mut_ptr(), ek.as_ptr(), m.as_ptr()) };
        Ok((ct, ss))
    }

    /// FIPS 203 Algorithm 20 (`ML-KEM.Encaps`) with OS randomness.
    #[cfg(feature = "os-rng")]
    pub fn encaps(self, ek: &[u8]) -> Result<(Vec<u8>, SharedSecret)> {
        let mut m = Scratch([0u8; 32]);
        crate::fill_random(&mut m.0)?;
        self.encaps_internal(ek, &m.0)
    }

    /// FIPS 203 Algorithm 21 (`ML-KEM.Decaps`), after the §7.3 key check. A tampered
    /// ciphertext yields the implicit-rejection secret, not an error.
    pub fn decaps(self, dk: &[u8], ct: &[u8]) -> Result<SharedSecret> {
        check_len("decapsulation key", dk, self.decaps_key_len())?;
        check_len("ciphertext", ct, self.ciphertext_len())?;
        if !self.check_decaps_key(dk) {
            return Err(Error::InvalidKey);
        }
        let mut ss = SecretBytes::zeroed(SHARED_SECRET_LEN);
        // SAFETY: buffer lengths match the parameter set.
        unsafe { (self.fns().decaps)(ss.0.as_mut_ptr(), dk.as_ptr(), ct.as_ptr()) };
        Ok(ss)
    }
}
