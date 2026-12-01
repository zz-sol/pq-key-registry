//! `pq-key-registry` command line tool. Commands that need an RPC connection
//! stop after preparing the instruction; sending it is not implemented yet.

use {
    clap::{Args, Parser, Subcommand},
    pq_key_registry_interface::{
        instruction::RegistryInstruction, merkle::Hash32, scheme::SchemeId,
    },
    pq_key_registry_keygen::{
        backend::RustCryptoBackend, derive::MasterSecret, keyset::KeySet, tree,
    },
    std::{process::ExitCode, time::Instant},
};

#[derive(Parser)]
#[command(version, about = "Post-quantum key registry tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Which keys to derive.
#[derive(Args)]
struct KeyArgs {
    /// Master secret, hex. TODO: read from a file / derive from a BIP39
    /// mnemonic.
    #[arg(long)]
    master_secret: String,
    #[arg(long, default_value_t = 0)]
    account_index: u32,
    /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex
    /// (e.g. `0x0101=1,0x0301=4`). Defaults to one ML-DSA-44, one
    /// Falcon-512 and one SLH-DSA-SHA2-128s key. Back up a non-default value
    /// with the master secret: it is needed to rebuild the root.
    #[arg(long, default_value_t = KeySet::default())]
    keys: KeySet,
}

#[derive(Subcommand)]
enum Command {
    /// List supported signature schemes and their IDs.
    Schemes,
    /// Generate a random master secret and print it as hex.
    NewSecret,
    /// Self-check every key and print the resulting root.
    Root(KeyArgs),
    /// Self-check every key and compare against an expected root.
    SelfCheck {
        #[command(flatten)]
        keys: KeyArgs,
        /// Expected root, hex.
        #[arg(long)]
        root: String,
    },
    /// Self-check every key, then register the resulting root.
    ///
    /// There is deliberately no way to pass a root in: the registered root is
    /// always the one this command has just rebuilt and self-checked.
    Register(KeyArgs),
    /// Self-check every key, then replace the registered root with the
    /// resulting one. Takes no root as input, like `register`.
    Update(KeyArgs),
    /// Close the registry and reclaim its rent. TODO.
    Close,
    /// Stage and promote one key. TODO.
    Promote,
}

fn parse_master(hex_str: &str) -> Result<MasterSecret, String> {
    let bytes = hex::decode(hex_str).map_err(|e| format!("master secret: {e}"))?;
    MasterSecret::from_bytes(&bytes).ok_or_else(|| "master secret must be >= 32 bytes".into())
}

/// The only way this tool produces a root: derive and self-check every key.
fn checked_root(args: &KeyArgs) -> Result<Hash32, String> {
    let master = parse_master(&args.master_secret)?;
    eprintln!("self-checking {} keys ({})...", args.keys.len(), args.keys);
    let start = Instant::now();
    let root = tree::checked_root(&RustCryptoBackend, &master, args.account_index, &args.keys)
        .map_err(|e| format!("self-check failed: {e}"))?;
    eprintln!("self-check ok ({:.2?})", start.elapsed());
    Ok(root)
}

fn print_instruction(root: &Hash32, keys: &KeySet, ix: RegistryInstruction) -> Result<(), String> {
    println!("root: {}", hex::encode(root));
    println!("keys: {keys}");
    println!("instruction data: {}", hex::encode(ix.pack()));
    // TODO: build and send the transaction.
    Err("sending the transaction is not implemented yet".into())
}

fn run(cli: Cli) -> Result<(), String> {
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
        Command::NewSecret => {
            println!("{}", hex::encode(MasterSecret::generate().as_bytes()));
            Ok(())
        }
        Command::Root(args) => {
            println!("{}", hex::encode(checked_root(&args)?));
            Ok(())
        }
        Command::SelfCheck { keys, root } => {
            let expected: Hash32 = hex::decode(&root)
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("root must be 32 bytes hex")?;
            if checked_root(&keys)? != expected {
                return Err("rebuilt root does not match expected root".into());
            }
            println!("ok");
            Ok(())
        }
        Command::Register(args) => {
            let root = checked_root(&args)?;
            print_instruction(&root, &args.keys, RegistryInstruction::Create { root })
        }
        Command::Update(args) => {
            let new_root = checked_root(&args)?;
            print_instruction(
                &new_root,
                &args.keys,
                RegistryInstruction::Update { new_root },
            )
        }
        Command::Close | Command::Promote => Err("not implemented".into()),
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
