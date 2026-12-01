//! Program error codes, surfaced as `ProgramError::Custom(code)`.

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// The handler exists in the interface but is not implemented yet.
    NotImplemented = 0,
    /// The registry account does not match `[REGISTRY_SEED, wallet]`.
    InvalidRegistryAddress = 1,
    /// The registry account is already initialized.
    AlreadyInitialized = 2,
    /// The registry account is not initialized.
    Uninitialized = 3,
    /// The registry has been revoked.
    Revoked = 4,
    /// Unknown signature scheme.
    UnsupportedScheme = 5,
    /// Leaf index outside the key tree.
    LeafIndexOutOfRange = 6,
    /// The Merkle proof does not lead to the stored root.
    InvalidMerkleProof = 7,
    /// No update is pending.
    NoPendingUpdate = 8,
    /// The pending update's timelock has not elapsed.
    TimelockNotElapsed = 9,
    /// The staged public key has the wrong length for the scheme.
    InvalidPublicKeyLength = 10,
}

impl From<RegistryError> for u32 {
    fn from(e: RegistryError) -> Self {
        e as u32
    }
}
