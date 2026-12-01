//! Registry account layout.
//!
//! One registry account per wallet, at PDA `[REGISTRY_SEED, wallet]`. The
//! account exists only while the wallet has a registered root: closing it
//! removes the registration and refunds the rent. It is a fixed 128-byte
//! header, optionally followed by the bytes of a staged or promoted public
//! key (see the README's `WritePromotedKey` / `Promote`).
//!
//! ```text
//! off  size  field
//!   0     1  account_version         (= ACCOUNT_VERSION; 0 = uninitialized)
//!   1     1  bump
//!   2     2  promoted_scheme         (u16 le, 0 = none)
//!   4     2  promoted_key_index      (u16 le)
//!   6     2  reserved
//!   8     4  staged_key_len          (u32 le)
//!  12    20  reserved
//!  32    32  wallet
//!  64    32  root
//!  96    32  reserved
//! 128     *  staged / promoted public key bytes
//! ```

use crate::merkle::Hash32;

pub const ACCOUNT_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryHeader {
    pub account_version: u8,
    pub bump: u8,
    pub promoted_scheme: u16,
    pub promoted_key_index: u16,
    pub staged_key_len: u32,
    pub wallet: [u8; 32],
    pub root: Hash32,
}

impl RegistryHeader {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let d = data.get(..HEADER_LEN)?;
        let u16_at = |o: usize| u16::from_le_bytes([d[o], d[o + 1]]);
        Some(Self {
            account_version: d[0],
            bump: d[1],
            promoted_scheme: u16_at(2),
            promoted_key_index: u16_at(4),
            staged_key_len: u32::from_le_bytes(d[8..12].try_into().unwrap()),
            wallet: d[32..64].try_into().unwrap(),
            root: d[64..96].try_into().unwrap(),
        })
    }

    /// Writes the header into `data[..HEADER_LEN]`. Reserved bytes are zeroed.
    pub fn pack(&self, data: &mut [u8]) -> Option<()> {
        let d = data.get_mut(..HEADER_LEN)?;
        d.fill(0);
        d[0] = self.account_version;
        d[1] = self.bump;
        d[2..4].copy_from_slice(&self.promoted_scheme.to_le_bytes());
        d[4..6].copy_from_slice(&self.promoted_key_index.to_le_bytes());
        d[8..12].copy_from_slice(&self.staged_key_len.to_le_bytes());
        d[32..64].copy_from_slice(&self.wallet);
        d[64..96].copy_from_slice(&self.root);
        Some(())
    }

    pub fn is_initialized(&self) -> bool {
        self.account_version != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = RegistryHeader {
            account_version: ACCOUNT_VERSION,
            bump: 254,
            promoted_scheme: 0x0201,
            promoted_key_index: 5,
            staged_key_len: 897,
            wallet: [1; 32],
            root: [2; 32],
        };
        let mut buf = [0xffu8; HEADER_LEN];
        h.pack(&mut buf).unwrap();
        assert_eq!(RegistryHeader::unpack(&buf), Some(h));
        assert!(buf[96..].iter().all(|b| *b == 0));
    }
}
