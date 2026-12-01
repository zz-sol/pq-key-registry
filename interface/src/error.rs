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
    /// The root is the zero root.
    ZeroRoot = 4,
}

impl From<RegistryError> for u32 {
    fn from(e: RegistryError) -> Self {
        e as u32
    }
}
