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
        RegistryInstruction::ProposeUpdate { new_root } => {
            process_propose_update(program_id, accounts, &new_root)
        }
        RegistryInstruction::Revoke => process_propose_update(program_id, accounts, &[0u8; 32]),
        RegistryInstruction::CancelUpdate => process_cancel_update(program_id, accounts),
        RegistryInstruction::ApplyUpdate => process_apply_update(program_id, accounts),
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
/// - CPI system_program::create_account(payer -> registry, HEADER_LEN), assign
/// - write header: status = Active
fn process_create(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _root: &[u8; 32],
) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet is signer and matches header.wallet; status == Active
/// - pending_root = new_root, pending_effective_slot = now + UPDATE_DELAY_SLOTS
/// - set FLAG_PENDING_UPDATE (overwrites an earlier pending update)
fn process_propose_update(
    _program_id: &Address,
    _accounts: &mut [AccountView],
    _new_root: &[u8; 32],
) -> ProgramResult {
    not_implemented()
}

/// TODO: wallet signer; clear FLAG_PENDING_UPDATE.
fn process_cancel_update(_program_id: &Address, _accounts: &mut [AccountView]) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - FLAG_PENDING_UPDATE set and Clock::slot >= pending_effective_slot
/// - root = pending_root; ZERO_ROOT => status = Revoked
/// - clear promoted key (it was committed under the old root)
fn process_apply_update(_program_id: &Address, _accounts: &mut [AccountView]) -> ProgramResult {
    not_implemented()
}

/// TODO:
/// - wallet signer; status == Active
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
/// - wallet signer; status == Active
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
