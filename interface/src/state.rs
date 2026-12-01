//! Registry account layout.
//!
//! One registry account per wallet, at PDA `[REGISTRY_SEED, wallet]`. The
//! account is a fixed 160-byte header, optionally followed by the bytes of the
//! promoted public key (see the README's `WritePromotedKey` / `Promote`).
//!
//! ```text
//! off  size  field
//!   0     1  account_version         (= ACCOUNT_VERSION)
//!   1     1  status                  (Status)
//!   2     1  reserved
//!   3     1  bump
//!   4     1  flags                   (FLAG_*)
//!   5     3  reserved
//!   8    32  wallet
//!  40    32  root
//!  72    32  pending_root
//! 104     8  pending_effective_slot  (u64 le)
//! 112     2  promoted_scheme         (u16 le, 0 = none)
//! 114     2  promoted_key_index      (u16 le)
//! 116     4  staged_key_len          (u32 le)
//! 120    40  reserved
//! 160     *  staged / promoted public key bytes
//! ```

use crate::merkle::Hash32;

pub const ACCOUNT_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 160;

/// A root update (or revocation) is pending.
pub const FLAG_PENDING_UPDATE: u8 = 1 << 0;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Uninitialized = 0,
    Active = 1,
    Revoked = 2,
}

impl Status {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Status::Uninitialized),
            1 => Some(Status::Active),
            2 => Some(Status::Revoked),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistryHeader {
    pub account_version: u8,
    pub status: Status,
    pub bump: u8,
    pub flags: u8,
    pub wallet: [u8; 32],
    pub root: Hash32,
    pub pending_root: Hash32,
    pub pending_effective_slot: u64,
    pub promoted_scheme: u16,
    pub promoted_key_index: u16,
    pub staged_key_len: u32,
}

impl RegistryHeader {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let d = data.get(..HEADER_LEN)?;
        let arr32 = |o: usize| -> [u8; 32] { d[o..o + 32].try_into().unwrap() };
        Some(Self {
            account_version: d[0],
            status: Status::from_u8(d[1])?,
            bump: d[3],
            flags: d[4],
            wallet: arr32(8),
            root: arr32(40),
            pending_root: arr32(72),
            pending_effective_slot: u64::from_le_bytes(d[104..112].try_into().unwrap()),
            promoted_scheme: u16::from_le_bytes(d[112..114].try_into().unwrap()),
            promoted_key_index: u16::from_le_bytes(d[114..116].try_into().unwrap()),
            staged_key_len: u32::from_le_bytes(d[116..120].try_into().unwrap()),
        })
    }

    /// Writes the header into `data[..HEADER_LEN]`. Reserved bytes are zeroed.
    pub fn pack(&self, data: &mut [u8]) -> Option<()> {
        let d = data.get_mut(..HEADER_LEN)?;
        d.fill(0);
        d[0] = self.account_version;
        d[1] = self.status as u8;
        d[3] = self.bump;
        d[4] = self.flags;
        d[8..40].copy_from_slice(&self.wallet);
        d[40..72].copy_from_slice(&self.root);
        d[72..104].copy_from_slice(&self.pending_root);
        d[104..112].copy_from_slice(&self.pending_effective_slot.to_le_bytes());
        d[112..114].copy_from_slice(&self.promoted_scheme.to_le_bytes());
        d[114..116].copy_from_slice(&self.promoted_key_index.to_le_bytes());
        d[116..120].copy_from_slice(&self.staged_key_len.to_le_bytes());
        Some(())
    }

    pub fn has_pending_update(&self) -> bool {
        self.flags & FLAG_PENDING_UPDATE != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let h = RegistryHeader {
            account_version: ACCOUNT_VERSION,
            status: Status::Active,
            bump: 254,
            flags: FLAG_PENDING_UPDATE,
            wallet: [1; 32],
            root: [2; 32],
            pending_root: [3; 32],
            pending_effective_slot: 42,
            promoted_scheme: 0x0201,
            promoted_key_index: 5,
            staged_key_len: 897,
        };
        let mut buf = [0xffu8; HEADER_LEN];
        h.pack(&mut buf).unwrap();
        assert_eq!(RegistryHeader::unpack(&buf), Some(h));
    }
}
