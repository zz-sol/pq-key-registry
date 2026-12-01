//! `pq-key-registry` command line tool. Placeholder: commands that need a
//! signature backend or an RPC connection are not implemented yet.

use {
    clap::{Parser, Subcommand},
    pq_key_registry_interface::{instruction::RegistryInstruction, scheme::SchemeId},
    pq_key_registry_keygen::{backend::LiboqsBackend, derive::MasterSecret, keyset::KeySet, tree},
    std::process::ExitCode,
};

#[derive(Parser)]
#[command(version, about = "Post-quantum key registry tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List supported signature schemes and their IDs.
    Schemes,
    /// Self-check every key of an account and print the resulting root.
    Root {
        /// Master secret, hex. TODO: read from a file / BIP39 mnemonic prompt.
        #[arg(long)]
        master_secret: String,
        #[arg(long, default_value_t = 0)]
        account_index: u32,
        /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex
        /// (e.g. `0x0101=64,0x0301=16`). Defaults to 64 keys of every scheme.
        /// The same value is needed to rebuild the root later.
        #[arg(long, default_value_t = KeySet::default())]
        keys: KeySet,
    },
    /// Offline check: re-derive, sign and verify every key, compare roots.
    SelfCheck {
        #[arg(long)]
        master_secret: String,
        #[arg(long, default_value_t = 0)]
        account_index: u32,
        /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex
        /// (e.g. `0x0101=64,0x0301=16`). Defaults to 64 keys of every scheme.
        /// The same value is needed to rebuild the root later.
        #[arg(long, default_value_t = KeySet::default())]
        keys: KeySet,
        /// Expected root, hex.
        #[arg(long)]
        root: String,
    },
    /// Self-check every key, then register the resulting root on chain.
    ///
    /// There is deliberately no way to pass a root in: the registered root is
    /// always the one this command has just rebuilt and self-checked. Sending
    /// the transaction is not implemented yet.
    Register {
        #[arg(long)]
        master_secret: String,
        #[arg(long, default_value_t = 0)]
        account_index: u32,
        /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex.
        /// Defaults to 64 keys of every scheme. Back this value up with the
        /// master secret if it is not the default.
        #[arg(long, default_value_t = KeySet::default())]
        keys: KeySet,
    },
    /// Propose a root update or revocation. TODO.
    Update,
    /// Stage and promote one key. TODO.
    Promote,
}

fn parse_master(hex_str: &str) -> Result<MasterSecret, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("master secret: {e}"))?;
    MasterSecret::from_bytes(&bytes).ok_or_else(|| "master secret must be >= 32 bytes".into())
}

fn run(cli: Cli) -> Result<(), String> {
    let backend = LiboqsBackend;
    match cli.command {
        Command::Schemes => {
            for s in SchemeId::ALL {
                println!(
                    "0x{:04x}  {:<18} pk={:>5}B  sig<={:>5}B",
                    s.to_u16(),
                    format!("{s:?}"),
                    s.public_key_len(),
                    s.max_signature_len()
                );
            }
            Ok(())
        }
        Command::Root {
            master_secret,
            account_index,
            keys,
        } => {
            let master = parse_master(&master_secret)?;
            let root = tree::checked_root(&backend, &master, account_index, &keys)
                .map_err(|e| format!("self-check failed: {e}"))?;
            println!("{}", hex::encode(root));
            Ok(())
        }
        Command::SelfCheck {
            master_secret,
            account_index,
            keys,
            root,
        } => {
            let master = parse_master(&master_secret)?;
            let root: [u8; 32] = hex::decode(&root)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("root must be 32 bytes hex")?;
            tree::self_check(&backend, &master, account_index, &keys, &root)
                .map_err(|e| e.to_string())?;
            println!("ok");
            Ok(())
        }
        Command::Register {
            master_secret,
            account_index,
            keys,
        } => {
            let master = parse_master(&master_secret)?;
            eprintln!("self-checking {} keys...", keys.len());
            let root = tree::checked_root(&backend, &master, account_index, &keys)
                .map_err(|e| format!("self-check failed, not registering: {e}"))?;
            eprintln!("self-check ok");
            println!("root: {}", hex::encode(root));
            println!("keys: {keys}");
            println!(
                "create instruction data: {}",
                hex::encode(RegistryInstruction::Create { root }.pack())
            );
            // TODO: build and send the Create transaction.
            Err("sending the transaction is not implemented yet".into())
        }
        Command::Update | Command::Promote => Err("not implemented".into()),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
