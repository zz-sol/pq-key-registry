//! Signature scheme backends.

use {crate::Error, pq_key_registry_interface::scheme::SchemeId, zeroize::Zeroizing};

pub struct KeyPair {
    pub public_key: Vec<u8>,
    pub secret_key: Zeroizing<Vec<u8>>,
}

/// A provider of post-quantum signature schemes.
///
/// `keypair_from_seed` must be a pure function of `(scheme, seed)`: the
/// registry commits to its output, and the same master secret must reproduce
/// the same public keys years later, possibly on a different backend.
pub trait SignatureBackend {
    fn supports(&self, scheme: SchemeId) -> bool;
    fn keypair_from_seed(&self, scheme: SchemeId, seed: &[u8]) -> Result<KeyPair, Error>;
    fn sign(&self, scheme: SchemeId, secret_key: &[u8], message: &[u8]) -> Result<Vec<u8>, Error>;
    fn verify(
        &self,
        scheme: SchemeId,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, Error>;
}

/// liboqs-backed implementation. Placeholder.
///
/// TODO: wire up liboqs (via the `oqs` crate or direct FFI). liboqs keygen
/// reads from `OQS_randombytes`; deterministic keygen needs either a
/// seeded-keygen API or a scoped custom RNG. See the README.
#[derive(Default)]
pub struct LiboqsBackend;

impl SignatureBackend for LiboqsBackend {
    fn supports(&self, _scheme: SchemeId) -> bool {
        false
    }

    fn keypair_from_seed(&self, scheme: SchemeId, _seed: &[u8]) -> Result<KeyPair, Error> {
        Err(Error::UnsupportedScheme(scheme))
    }

    fn sign(&self, scheme: SchemeId, _sk: &[u8], _msg: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::UnsupportedScheme(scheme))
    }

    fn verify(
        &self,
        scheme: SchemeId,
        _pk: &[u8],
        _msg: &[u8],
        _sig: &[u8],
    ) -> Result<bool, Error> {
        Err(Error::UnsupportedScheme(scheme))
    }
}
