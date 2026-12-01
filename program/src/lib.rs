#![no_std]

//! PQ key registry program.
//!
//! Binds a wallet address to a Merkle root committing to post-quantum public
//! keys. See the repository README for the protocol. Every handler below is
//! a placeholder that returns [`RegistryError::NotImplemented`].

use {
    pinocchio::{error::ProgramError, program_entrypoint, AccountView, Address, ProgramResult},
    pq_key_registry_interface::{
        error::RegistryError, instruction::RegistryInstruction, merkle::MerkleProof,
    },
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
        RegistryInstruction::WritePromotedKey { offset, bytes } => {
            process_write_promoted_key(program_id, accounts, offset, bytes)
        }
        RegistryInstruction::Promote {
            scheme_id,
            key_index,
            leaf_index,
            proof,
        } => process_promote(
            program_id, accounts, scheme_id, key_index, leaf_index, &proof,
        ),
    }
}

fn not_implemented() -> ProgramResult {
    Err(ProgramError::Custom(RegistryError::NotImplemented.into()))
}

/// TODO:
/// - wallet is signer; registry == PDA([REGISTRY_SEED, wallet]); registry empty
/// - root != ZERO_ROOT
/// - CPI system_program::create_account(payer -> registry, HEADER_LEN,
///   rent-exempt minimum), assign to this program
/// - write header: account_version = ACCOUNT_VERSION, bump, wallet, root
fn process_create(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _root: &[u8; 32],
) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet is signer and matches header.wallet; registry initialized
/// - new_root != ZERO_ROOT
/// - root = new_root
/// - clear staged / promoted key (committed under the old root):
///   promoted_scheme = 0, staged_key_len = 0, shrink account to HEADER_LEN
///   and refund the excess lamports to the wallet
fn process_update(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _new_root: &[u8; 32],
) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet is signer and matches header.wallet; registry initialized
/// - move all lamports from registry to destination
/// - zero the data, resize to 0, assign to the system program
fn process_close(_program_id: &Address, _accounts: &mut [AccountView]) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet signer; registry initialized
/// - offset == 0 (start a new key) or offset == staged_key_len (append)
/// - staged_key_len = offset + len; resize account to HEADER_LEN +
///   staged_key_len (payer tops up rent)
/// - copy bytes; reset promoted_scheme to 0 (staged, not yet promoted)
fn process_write_promoted_key(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _offset: u32,
    _bytes: &[u8],
) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet signer; registry initialized
/// - scheme_id is a known SchemeId; staged_key_len == scheme.public_key_len()
/// - leaf = leaf_hash(scheme, key_index, sha256(staged key))
/// - verify_proof(root, leaf, leaf_index, proof) (rejects leaf_index >= NUM_LEAVES)
/// - promoted_scheme = scheme_id, promoted_key_index = key_index
fn process_promote(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _scheme_id: u16,
    _key_index: u16,
    _leaf_index: u16,
    _proof: &MerkleProof,
) -> ProgramResult {
    not_implemented()
}
