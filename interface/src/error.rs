//! Program error codes, surfaced as `ProgramError::Custom(code)`.

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Reserved. Returned by no handler since v1 was implemented.
    NotImplemented = 0,
    /// The registry account does not match `[REGISTRY_SEED, wallet]`.
    InvalidRegistryAddress = 1,
    /// The registry account is already initialized.
    AlreadyInitialized = 2,
    /// The registry account is not initialized.
    Uninitialized = 3,
    /// The root is the zero root.
    ZeroRoot = 4,
    /// The signing wallet is not the one the registry belongs to.
    WalletMismatch = 5,
    /// `Close` was asked to send the lamports to the registry itself.
    InvalidDestination = 6,
}

impl From<RegistryError> for u32 {
    fn from(e: RegistryError) -> Self {
        e as u32
    }
}
