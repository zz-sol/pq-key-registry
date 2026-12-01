#![cfg_attr(not(feature = "std"), no_std)]

//! Shared definitions for the post-quantum key registry.
//!
//! This crate is `no_std` and builds for SBF. It is the single source of truth
//! for everything that must agree between the on-chain program, the off-chain
//! key derivation tooling and, eventually, the validator runtime:
//!
//! - [`scheme`]: signature scheme identifiers and tree dimensions.
//! - [`merkle`]: leaf/node hashing and proof verification.
//! - [`state`]: the registry account layout.
//! - [`instruction`]: instruction encoding.
//!
//! See the repository README for the full protocol.

pub mod error;
pub mod instruction;
pub mod merkle;
pub mod scheme;
pub mod state;

/// Program ID. Placeholder until a keypair is generated for deployment.
pub const PROGRAM_ID: [u8; 32] = [0u8; 32];

/// Seed prefix for registry PDAs: `[REGISTRY_SEED, wallet_address]`.
pub const REGISTRY_SEED: &[u8] = b"registry";

/// Number of slots a proposed root update must wait before it can be applied.
///
/// Placeholder value (~1 day at 400ms slots); see the README's open questions.
pub const UPDATE_DELAY_SLOTS: u64 = 216_000;
