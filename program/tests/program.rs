//! Runs the compiled program (`target/deploy/pq_key_registry_program.so`)
//! under Mollusk. Build it first: `cargo build-sbf --manifest-path
//! program/Cargo.toml`.

use {
    mollusk_svm::{
        program::{keyed_account_for_system_program, loader_keys::LOADER_V3},
        result::ProgramResult,
        Mollusk,
    },
    pq_key_registry_interface::{
        error::RegistryError,
        instruction::RegistryInstruction,
        state::{Registry, ACCOUNT_LEN, ACCOUNT_VERSION},
        REGISTRY_SEED,
    },
    solana_account::Account,
    solana_instruction::{AccountMeta, Instruction},
    solana_program_error::ProgramError,
    solana_pubkey::Pubkey,
};

const SYSTEM_PROGRAM: Pubkey = Pubkey::new_from_array([0; 32]);
const SOL: u64 = 1_000_000_000;

struct Env {
    mollusk: Mollusk,
    program_id: Pubkey,
    wallet: Pubkey,
    payer: Pubkey,
    registry: Pubkey,
    bump: u8,
}

fn setup() -> Env {
    let elf_path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../target/deploy/pq_key_registry_program.so"
    );
    let elf = std::fs::read(elf_path).unwrap_or_else(|e| {
        panic!("{elf_path}: {e}. Run `cargo build-sbf --manifest-path program/Cargo.toml` first.")
    });
    let program_id = Pubkey::new_unique();
    let mut mollusk = Mollusk::default();
    mollusk.add_program_with_loader_and_elf(&program_id, &LOADER_V3, &elf);
    let wallet = Pubkey::new_unique();
    let (registry, bump) =
        Pubkey::find_program_address(&[REGISTRY_SEED, wallet.as_ref()], &program_id);
    Env {
        mollusk,
        program_id,
        wallet,
        payer: Pubkey::new_unique(),
        registry,
        bump,
    }
}

fn system_account(lamports: u64) -> Account {
    Account::empty(lamports, &SYSTEM_PROGRAM)
}

fn custom(e: RegistryError) -> ProgramResult {
    ProgramResult::Failure(ProgramError::Custom(e as u32))
}

impl Env {
    fn rent(&self) -> u64 {
        self.mollusk.sysvars().rent.minimum_balance(ACCOUNT_LEN)
    }

    fn create_ix(&self, wallet: Pubkey, registry: Pubkey, root: [u8; 32]) -> Instruction {
        Instruction::new_with_bytes(
            self.program_id,
            &RegistryInstruction::Create { root }.pack(),
            vec![
                AccountMeta::new_readonly(wallet, true),
                AccountMeta::new(self.payer, true),
                AccountMeta::new(registry, false),
                AccountMeta::new_readonly(SYSTEM_PROGRAM, false),
            ],
        )
    }

    fn update_ix(&self, wallet: Pubkey, registry: Pubkey, new_root: [u8; 32]) -> Instruction {
        Instruction::new_with_bytes(
            self.program_id,
            &RegistryInstruction::Update { new_root }.pack(),
            vec![
                AccountMeta::new_readonly(wallet, true),
                AccountMeta::new(registry, false),
            ],
        )
    }

    fn close_ix(&self, wallet: Pubkey, registry: Pubkey, destination: Pubkey) -> Instruction {
        Instruction::new_with_bytes(
            self.program_id,
            &RegistryInstruction::Close.pack(),
            vec![
                AccountMeta::new_readonly(wallet, true),
                AccountMeta::new(registry, false),
                AccountMeta::new(destination, false),
            ],
        )
    }

    /// Runs `Create` against a registry account in state `registry_account`
    /// and returns the result and the resulting registry account.
    fn create(&self, registry_account: Account, root: [u8; 32]) -> (ProgramResult, Account) {
        let r = self.mollusk.process_instruction(
            &self.create_ix(self.wallet, self.registry, root),
            &[
                (self.wallet, system_account(SOL)),
                (self.payer, system_account(SOL)),
                (self.registry, registry_account),
                keyed_account_for_system_program(),
            ],
        );
        let acct = r.get_account(&self.registry).unwrap().clone();
        (r.program_result, acct)
    }

    /// A registry account as `Create` leaves it.
    fn registered(&self, root: [u8; 32]) -> Account {
        let (r, acct) = self.create(Account::default(), root);
        assert_eq!(r, ProgramResult::Success);
        acct
    }
}

#[test]
fn create_update_close() {
    let env = setup();

    // Create.
    let acct = env.registered([7; 32]);
    assert_eq!(acct.owner, env.program_id);
    assert_eq!(acct.lamports, env.rent());
    assert_eq!(
        Registry::unpack(&acct.data).unwrap(),
        Registry {
            account_version: ACCOUNT_VERSION,
            bump: env.bump,
            wallet: env.wallet.to_bytes(),
            root: [7; 32],
        }
    );

    // Update.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, env.registry, [8; 32]),
        &[(env.wallet, system_account(SOL)), (env.registry, acct)],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    let acct = r.get_account(&env.registry).unwrap().clone();
    assert_eq!(Registry::unpack(&acct.data).unwrap().root, [8; 32]);

    // Close.
    let dest = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, env.registry, dest),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct),
            (dest, system_account(5)),
        ],
    );
    assert_eq!(r.program_result, ProgramResult::Success);
    assert_eq!(r.get_account(&dest).unwrap().lamports, 5 + env.rent());
    let closed = r.get_account(&env.registry).unwrap();
    assert_eq!(closed.lamports, 0);
    assert!(closed.data.is_empty());
    assert_eq!(closed.owner, SYSTEM_PROGRAM);
}

#[test]
fn prefunded_registry_can_still_be_created() {
    let env = setup();
    // Less than rent: topped up to exactly rent.
    let (r, acct) = env.create(system_account(1), [7; 32]);
    assert_eq!(r, ProgramResult::Success);
    assert_eq!(acct.owner, env.program_id);
    assert_eq!(acct.lamports, env.rent());
    assert_eq!(Registry::unpack(&acct.data).unwrap().root, [7; 32]);
    // More than rent: nothing is taken from the payer.
    let (r, acct) = env.create(system_account(env.rent() + 1), [7; 32]);
    assert_eq!(r, ProgramResult::Success);
    assert_eq!(acct.lamports, env.rent() + 1);
}

#[test]
fn create_rejects_bad_input() {
    let env = setup();
    assert_eq!(
        env.create(Account::default(), [0; 32]).0,
        custom(RegistryError::ZeroRoot)
    );
    assert_eq!(
        env.create(env.registered([7; 32]), [9; 32]).0,
        custom(RegistryError::AlreadyInitialized)
    );

    // The registry of another wallet.
    let other = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &env.create_ix(other, env.registry, [7; 32]),
        &[
            (other, system_account(SOL)),
            (env.payer, system_account(SOL)),
            (env.registry, Account::default()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidRegistryAddress)
    );

    // The wallet did not sign.
    let mut ix = env.create_ix(env.wallet, env.registry, [7; 32]);
    ix.accounts[0].is_signer = false;
    let r = env.mollusk.process_instruction(
        &ix,
        &[
            (env.wallet, system_account(SOL)),
            (env.payer, system_account(SOL)),
            (env.registry, Account::default()),
            keyed_account_for_system_program(),
        ],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::MissingRequiredSignature)
    );
}

#[test]
fn update_and_close_check_ownership() {
    let env = setup();
    let acct = env.registered([7; 32]);
    let other = Pubkey::new_unique();

    // Another wallet cannot update or close this registry.
    let r = env.mollusk.process_instruction(
        &env.update_ix(other, env.registry, [9; 32]),
        &[(other, system_account(SOL)), (env.registry, acct.clone())],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));
    let r = env.mollusk.process_instruction(
        &env.close_ix(other, env.registry, other),
        &[(other, system_account(SOL)), (env.registry, acct.clone())],
    );
    assert_eq!(r.program_result, custom(RegistryError::WalletMismatch));

    // Zero root.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, env.registry, [0; 32]),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::ZeroRoot));

    // Closing into the registry itself.
    let r = env.mollusk.process_instruction(
        &env.close_ix(env.wallet, env.registry, env.registry),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, acct.clone()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::InvalidDestination));

    // No registration.
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, env.registry, [9; 32]),
        &[
            (env.wallet, system_account(SOL)),
            (env.registry, Account::default()),
        ],
    );
    assert_eq!(r.program_result, custom(RegistryError::Uninitialized));

    // Valid-looking registry data at an address that is not the PDA.
    let fake = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, fake, [9; 32]),
        &[(env.wallet, system_account(SOL)), (fake, acct.clone())],
    );
    assert_eq!(
        r.program_result,
        custom(RegistryError::InvalidRegistryAddress)
    );

    // An account owned by another program.
    let mut foreign = acct;
    foreign.owner = Pubkey::new_unique();
    let r = env.mollusk.process_instruction(
        &env.update_ix(env.wallet, env.registry, [9; 32]),
        &[(env.wallet, system_account(SOL)), (env.registry, foreign)],
    );
    assert_eq!(
        r.program_result,
        ProgramResult::Failure(ProgramError::IllegalOwner)
    );
}
