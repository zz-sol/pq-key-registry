//! Hardened derivation of per-key seeds from a master secret.
//!
//! ```text
//! PRK  = HKDF-Extract(salt = SALT, IKM = master_secret)
//! seed = HKDF-Expand(PRK,
//!                    info = INFO_PREFIX || account_index:u32le
//!                                       || scheme_id:u16le || key_index:u16le,
//!                    L    = scheme.keygen_seed_len())
//! ```
//!
//! There is no public (non-hardened) derivation: every key needs the master
//! secret. `account_index` gives each wallet address its own key tree, so
//! revealing a key for one address reveals nothing about another.

use {
    hkdf::Hkdf,
    pq_key_registry_interface::scheme::SchemeId,
    sha2::Sha256,
    zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing},
};

pub const SALT: &[u8] = b"pq-key-registry/v1/master";
pub const INFO_PREFIX: &[u8] = b"pq-key-registry/v1/keygen";

/// Minimum master secret length in bytes.
pub const MIN_MASTER_SECRET_LEN: usize = 32;

/// The root secret all keys are derived from. Zeroized on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterSecret(Vec<u8>);

impl MasterSecret {
    /// A fresh 32-byte master secret from the operating system's CSPRNG.
    ///
    /// TODO: derive the master secret from the wallet's BIP39 mnemonic on a
    /// dedicated path instead, so no separate backup is needed.
    pub fn generate() -> Self {
        let mut bytes = Zeroizing::new([0u8; MIN_MASTER_SECRET_LEN]);
        crate::backend::os_random(&mut bytes[..]);
        Self(bytes.to_vec())
    }

    /// The raw secret bytes, e.g. to back them up.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Wraps raw secret bytes. Must be at least [`MIN_MASTER_SECRET_LEN`]
    /// bytes.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        (bytes.len() >= MIN_MASTER_SECRET_LEN).then(|| Self(bytes.to_vec()))
    }

    /// Derives the seed fed to `scheme`'s deterministic key generation.
    pub fn keygen_seed(
        &self,
        account_index: u32,
        scheme: SchemeId,
        key_index: u16,
    ) -> Zeroizing<Vec<u8>> {
        let hk = Hkdf::<Sha256>::new(Some(SALT), &self.0);
        let mut info = Vec::with_capacity(INFO_PREFIX.len() + 8);
        info.extend_from_slice(INFO_PREFIX);
        info.extend_from_slice(&account_index.to_le_bytes());
        info.extend_from_slice(&scheme.to_u16().to_le_bytes());
        info.extend_from_slice(&key_index.to_le_bytes());
        let mut out = Zeroizing::new(vec![0u8; scheme.keygen_seed_len()]);
        hk.expand(&info, &mut out)
            .expect("seed lengths are far below the HKDF-SHA256 limit");
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_short_secret() {
        assert!(MasterSecret::from_bytes(&[0u8; 31]).is_none());
        assert!(MasterSecret::from_bytes(&[0u8; 32]).is_some());
    }

    #[test]
    fn seeds_are_deterministic_and_domain_separated() {
        let m = MasterSecret::from_bytes(&[7u8; 64]).unwrap();
        let a = m.keygen_seed(0, SchemeId::MlDsa44, 0);
        assert_eq!(*a, *m.keygen_seed(0, SchemeId::MlDsa44, 0));
        assert_eq!(a.len(), 32);
        assert_ne!(*a, *m.keygen_seed(1, SchemeId::MlDsa44, 0));
        assert_ne!(*a, *m.keygen_seed(0, SchemeId::MlDsa44, 1));
        assert_ne!(*a, m.keygen_seed(0, SchemeId::MlDsa65, 0)[..]);
        assert_eq!(m.keygen_seed(0, SchemeId::SlhDsaShake256s, 0).len(), 96);
    }
}
