//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! little-endian fields. See the README for the account lists.

use crate::{
    merkle::{Hash32, MerkleProof},
    scheme::TREE_HEIGHT,
};

// `Promote` carries the 320-byte proof inline; fine on the 4 KiB SBF stack.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryInstruction<'a> {
    /// `[0, root:[u8;32]]`
    ///
    /// Accounts: `[s] wallet`, `[sw] payer`, `[w] registry`, `[] system_program`.
    Create { root: Hash32 },

    /// `[1, new_root:[u8;32]]`. Starts the update timelock.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    ProposeUpdate { new_root: Hash32 },

    /// `[2]`. Proposes the zero root (revocation); same timelock as an update.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    Revoke,

    /// `[3]`. Drops a pending update or revocation.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    CancelUpdate,

    /// `[4]`. Permissionless: applies a pending update once the timelock has
    /// elapsed.
    ///
    /// Accounts: `[w] registry`.
    ApplyUpdate,

    /// `[5, offset:u32, bytes...]`. Writes a chunk of the public key to be
    /// promoted into the registry account. `offset` must be 0 (new key) or
    /// the current `staged_key_len` (append).
    ///
    /// Accounts: `[s] wallet`, `[sw] payer`, `[w] registry`, `[] system_program`.
    WritePromotedKey { offset: u32, bytes: &'a [u8] },

    /// `[6, scheme_id:u16, key_index:u16, leaf_index:u16,
    /// proof:[[u8;32];TREE_HEIGHT]]`. Checks that the staged key is the
    /// committed leaf at `leaf_index` and marks it promoted.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    Promote {
        scheme_id: u16,
        key_index: u16,
        leaf_index: u16,
        proof: MerkleProof,
    },
}

pub mod tag {
    pub const CREATE: u8 = 0;
    pub const PROPOSE_UPDATE: u8 = 1;
    pub const REVOKE: u8 = 2;
    pub const CANCEL_UPDATE: u8 = 3;
    pub const APPLY_UPDATE: u8 = 4;
    pub const WRITE_PROMOTED_KEY: u8 = 5;
    pub const PROMOTE: u8 = 6;
}

impl<'a> RegistryInstruction<'a> {
    pub fn unpack(data: &'a [u8]) -> Option<Self> {
        let (&t, rest) = data.split_first()?;
        let h32 = |b: &[u8]| -> Option<Hash32> { b.try_into().ok() };
        Some(match t {
            tag::CREATE => Self::Create { root: h32(rest)? },
            tag::PROPOSE_UPDATE => Self::ProposeUpdate {
                new_root: h32(rest)?,
            },
            tag::REVOKE if rest.is_empty() => Self::Revoke,
            tag::CANCEL_UPDATE if rest.is_empty() => Self::CancelUpdate,
            tag::APPLY_UPDATE if rest.is_empty() => Self::ApplyUpdate,
            tag::WRITE_PROMOTED_KEY => {
                let offset = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?);
                Self::WritePromotedKey {
                    offset,
                    bytes: &rest[4..],
                }
            }
            tag::PROMOTE => {
                if rest.len() != 6 + 32 * TREE_HEIGHT {
                    return None;
                }
                let scheme_id = u16::from_le_bytes([rest[0], rest[1]]);
                let key_index = u16::from_le_bytes([rest[2], rest[3]]);
                let leaf_index = u16::from_le_bytes([rest[4], rest[5]]);
                let mut proof = [[0u8; 32]; TREE_HEIGHT];
                for (i, p) in proof.iter_mut().enumerate() {
                    *p = h32(&rest[6 + 32 * i..6 + 32 * (i + 1)])?;
                }
                Self::Promote {
                    scheme_id,
                    key_index,
                    leaf_index,
                    proof,
                }
            }
            _ => return None,
        })
    }

    #[cfg(feature = "std")]
    pub fn pack(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Self::Create { root } => {
                v.push(tag::CREATE);
                v.extend_from_slice(root);
            }
            Self::ProposeUpdate { new_root } => {
                v.push(tag::PROPOSE_UPDATE);
                v.extend_from_slice(new_root);
            }
            Self::Revoke => v.push(tag::REVOKE),
            Self::CancelUpdate => v.push(tag::CANCEL_UPDATE),
            Self::ApplyUpdate => v.push(tag::APPLY_UPDATE),
            Self::WritePromotedKey { offset, bytes } => {
                v.push(tag::WRITE_PROMOTED_KEY);
                v.extend_from_slice(&offset.to_le_bytes());
                v.extend_from_slice(bytes);
            }
            Self::Promote {
                scheme_id,
                key_index,
                leaf_index,
                proof,
            } => {
                v.push(tag::PROMOTE);
                v.extend_from_slice(&scheme_id.to_le_bytes());
                v.extend_from_slice(&key_index.to_le_bytes());
                v.extend_from_slice(&leaf_index.to_le_bytes());
                for p in proof {
                    v.extend_from_slice(p);
                }
            }
        }
        v
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let cases = [
            RegistryInstruction::Create { root: [9; 32] },
            RegistryInstruction::ProposeUpdate { new_root: [8; 32] },
            RegistryInstruction::Revoke,
            RegistryInstruction::CancelUpdate,
            RegistryInstruction::ApplyUpdate,
            RegistryInstruction::WritePromotedKey {
                offset: 512,
                bytes: &[1, 2, 3],
            },
            RegistryInstruction::Promote {
                scheme_id: 0x0201,
                key_index: 3,
                leaf_index: 700,
                proof: [[4; 32]; TREE_HEIGHT],
            },
        ];
        for ix in cases {
            let bytes = ix.pack();
            assert_eq!(RegistryInstruction::unpack(&bytes), Some(ix));
        }
    }

    #[test]
    fn rejects_trailing_bytes() {
        assert_eq!(RegistryInstruction::unpack(&[tag::REVOKE, 0]), None);
        assert_eq!(
            RegistryInstruction::unpack(&[tag::PROPOSE_UPDATE; 34]),
            None
        );
        assert_eq!(RegistryInstruction::unpack(&[]), None);
    }
}
