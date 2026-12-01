#![no_std]

//! PQ key registry program.
//!
//! Binds a wallet address to a Merkle root committing to post-quantum public
//! keys. See the repository README for the protocol. Every handler below is
//! a placeholder that returns [`RegistryError::NotImplemented`].
//!
//! The program never sees public keys or Merkle proofs: it only stores the
//! root. Proofs are checked by the patched runtime after Q-day.

use {
    pinocchio::{error::ProgramError, program_entrypoint, AccountView, Address, ProgramResult},
    pq_key_registry_interface::{error::RegistryError, instruction::RegistryInstruction},
};

#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::no_allocator!();
#[cfg(any(target_os = "solana", target_arch = "bpf"))]
pinocchio::nostd_panic_handler!();
program_entrypoint!(process_instruction);

pub fn process_instruction(
    program_id: &Address,
    accounts: &mut [AccountView],
    instruction_data: &[u8],
) -> ProgramResult {
    let ix = RegistryInstruction::unpack(instruction_data)
        .ok_or(ProgramError::InvalidInstructionData)?;
    match ix {
        RegistryInstruction::Create { root } => process_create(program_id, accounts, &root),
        RegistryInstruction::Update { new_root } => process_update(program_id, accounts, &new_root),
        RegistryInstruction::Close => process_close(program_id, accounts),
    }
}

fn not_implemented() -> ProgramResult {
    Err(ProgramError::Custom(RegistryError::NotImplemented.into()))
}

/// TODO:
/// - wallet is signer; registry == PDA([REGISTRY_SEED, wallet]); registry empty
/// - root != ZERO_ROOT
/// - CPI system_program::create_account(payer -> registry, ACCOUNT_LEN,
///   rent-exempt minimum), assign to this program
/// - write account: account_version = ACCOUNT_VERSION, bump, wallet, root
fn process_create(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _root: &[u8; 32],
) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet is signer and matches registry.wallet; registry initialized
/// - new_root != ZERO_ROOT
/// - root = new_root
fn process_update(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _new_root: &[u8; 32],
) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet is signer and matches registry.wallet; registry initialized
/// - move all lamports from registry to destination
/// - zero the data, resize to 0, assign to the system program
fn process_close(_program_id: &Address, _accounts: &mut [AccountView]) -> ProgramResult {
    not_implemented()
}
