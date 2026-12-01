//! Signature scheme identifiers and key tree dimensions.
//!
//! Every distinct parameter set gets its own ID. IDs are never reused: if a
//! scheme's encoding changes (for example round-3 Falcon vs. final FIPS 206
//! FN-DSA) it gets a new ID.

/// Height of the key tree.
pub const TREE_HEIGHT: usize = 10;
/// Number of leaves in the key tree, i.e. the maximum number of committed
/// keys.
///
/// Positions are not tied to schemes: each leaf hash binds its own scheme ID
/// and key index, so any scheme can occupy any leaf.
pub const NUM_LEAVES: usize = 1 << TREE_HEIGHT;

/// Signature scheme identifier, encoded as a little-endian `u16`.
///
/// High byte = family, low byte = parameter set. `0` is reserved for "none".
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SchemeId {
    // ML-DSA (FIPS 204)
    MlDsa44 = 0x0101,
    MlDsa65 = 0x0102,
    MlDsa87 = 0x0103,
    // Falcon, round-3 key format. Final FN-DSA (FIPS 206) will get new IDs
    // (0x0211..).
    Falcon512 = 0x0201,
    Falcon1024 = 0x0202,
    // SLH-DSA (FIPS 205), "small" parameter sets
    SlhDsaSha2_128s = 0x0301,
    SlhDsaShake128s = 0x0302,
    SlhDsaSha2_192s = 0x0303,
    SlhDsaShake192s = 0x0304,
    SlhDsaSha2_256s = 0x0305,
    SlhDsaShake256s = 0x0306,
}

impl SchemeId {
    pub const ALL: [SchemeId; 11] = [
        SchemeId::MlDsa44,
        SchemeId::MlDsa65,
        SchemeId::MlDsa87,
        SchemeId::Falcon512,
        SchemeId::Falcon1024,
        SchemeId::SlhDsaSha2_128s,
        SchemeId::SlhDsaShake128s,
        SchemeId::SlhDsaSha2_192s,
        SchemeId::SlhDsaShake192s,
        SchemeId::SlhDsaSha2_256s,
        SchemeId::SlhDsaShake256s,
    ];

    pub const fn to_u16(self) -> u16 {
        self as u16
    }

    pub fn from_u16(v: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.to_u16() == v)
    }

    /// Encoded public key length in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 => 1312,
            SchemeId::MlDsa65 => 1952,
            SchemeId::MlDsa87 => 2592,
            SchemeId::Falcon512 => 897,
            SchemeId::Falcon1024 => 1793,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 32,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 48,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 64,
        }
    }

    /// Maximum encoded signature length in bytes.
    pub const fn max_signature_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 => 2420,
            SchemeId::MlDsa65 => 3309,
            SchemeId::MlDsa87 => 4627,
            SchemeId::Falcon512 => 752,
            SchemeId::Falcon1024 => 1462,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 7856,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 16224,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 29792,
        }
    }

    /// Length of the seed fed to the scheme's deterministic key generation.
    ///
    /// - ML-DSA: the 32-byte `ξ` of FIPS 204 `ML-DSA.KeyGen_internal`.
    /// - SLH-DSA: `SK.seed || SK.prf || PK.seed`, `3n` bytes (FIPS 205).
    /// - Falcon: the 32-byte seed of the `fn-dsa` crate's keygen (no
    ///   standardized seeded keygen exists; see README).
    pub const fn keygen_seed_len(self) -> usize {
        match self {
            SchemeId::MlDsa44 | SchemeId::MlDsa65 | SchemeId::MlDsa87 => 32,
            SchemeId::Falcon512 | SchemeId::Falcon1024 => 32,
            SchemeId::SlhDsaSha2_128s | SchemeId::SlhDsaShake128s => 48,
            SchemeId::SlhDsaSha2_192s | SchemeId::SlhDsaShake192s => 72,
            SchemeId::SlhDsaSha2_256s | SchemeId::SlhDsaShake256s => 96,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_roundtrip_and_are_unique() {
        for s in SchemeId::ALL {
            assert_eq!(SchemeId::from_u16(s.to_u16()), Some(s));
        }
        assert_eq!(SchemeId::from_u16(0), None);
    }
}
