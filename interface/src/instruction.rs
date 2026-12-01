//! Instruction encoding: a one-byte discriminator followed by fixed-layout
//! little-endian fields. See the README for the account lists.

use crate::merkle::Hash32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryInstruction {
    /// `[0, root:[u8;32]]`. Creates the registry and stores a non-zero root.
    ///
    /// Accounts: `[s] wallet`, `[sw] payer`, `[w] registry`, `[] system_program`.
    Create { root: Hash32 },

    /// `[1, new_root:[u8;32]]`. Replaces the root immediately (non-zero).
    ///
    /// Accounts: `[s] wallet`, `[w] registry`.
    Update { new_root: Hash32 },

    /// `[2]`. Deletes the registry and sends its lamports to `destination`.
    ///
    /// Accounts: `[s] wallet`, `[w] registry`, `[w] destination`.
    Close,
}

pub mod tag {
    pub const CREATE: u8 = 0;
    pub const UPDATE: u8 = 1;
    pub const CLOSE: u8 = 2;
}

impl RegistryInstruction {
    pub fn unpack(data: &[u8]) -> Option<Self> {
        let (&t, rest) = data.split_first()?;
        let h32 = |b: &[u8]| -> Option<Hash32> { b.try_into().ok() };
        Some(match t {
            tag::CREATE => Self::Create { root: h32(rest)? },
            tag::UPDATE => Self::Update {
                new_root: h32(rest)?,
            },
            tag::CLOSE if rest.is_empty() => Self::Close,
            _ => return None,
        })
    }

    #[cfg(feature = "std")]
    pub fn pack(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(33);
        match self {
            Self::Create { root } => {
                v.push(tag::CREATE);
                v.extend_from_slice(root);
            }
            Self::Update { new_root } => {
                v.push(tag::UPDATE);
                v.extend_from_slice(new_root);
            }
            Self::Close => v.push(tag::CLOSE),
        }
        v
    }
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        for ix in [
            RegistryInstruction::Create { root: [9; 32] },
            RegistryInstruction::Update { new_root: [8; 32] },
            RegistryInstruction::Close,
        ] {
            assert_eq!(RegistryInstruction::unpack(&ix.pack()), Some(ix));
        }
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(RegistryInstruction::unpack(&[tag::CLOSE, 0]), None);
        assert_eq!(RegistryInstruction::unpack(&[tag::UPDATE; 34]), None);
        assert_eq!(RegistryInstruction::unpack(&[tag::CREATE; 32]), None);
        assert_eq!(RegistryInstruction::unpack(&[3]), None);
        assert_eq!(RegistryInstruction::unpack(&[]), None);
    }
}
