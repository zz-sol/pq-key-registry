//! `pq-key-registry` command line tool. Commands that need an RPC connection
//! stop after preparing the instruction; sending it is not implemented yet.
//!
//! DEMO ONLY: secrets (`--mnemonic`, `--bip39-passphrase`, `--master-secret`)
//! are passed as command-line arguments, which leak into shell history and the
//! process list. A production tool must read them from a file, stdin or a
//! prompt, and zeroize every copy.

use {
    clap::{Args, Parser, Subcommand},
    pq_key_registry_interface::{
        instruction::RegistryInstruction, merkle::Hash32, scheme::SchemeId,
    },
    pq_key_registry_keygen::{
        backend::RustCryptoBackend, derive::MasterSecret, kat, keyfile::KeyFile, keyset::KeySet,
        tree,
    },
    std::{fs, io::Write, path::PathBuf, process::ExitCode, time::Instant},
};

#[derive(Parser)]
#[command(version, about = "Post-quantum key registry tooling")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// Where the master secret comes from: exactly one of `--mnemonic` or
/// `--master-secret`.
///
/// WARNING (demo only): secrets on the command line leak into shell history
/// and the process list. Do not use real funds' secrets with this tool.
#[derive(Args)]
#[group(required = true, multiple = false)]
struct SecretArgs {
    /// The wallet's BIP39 mnemonic (English). The master secret is derived
    /// from its BIP39 seed (see README). DEMO ONLY: leaks via argv.
    #[arg(long)]
    mnemonic: Option<String>,
    /// A raw master secret, hex, from `new-secret`, for wallets without a
    /// mnemonic. DEMO ONLY: leaks via argv.
    #[arg(long)]
    master_secret: Option<String>,
}

/// Which keys to derive.
#[derive(Args)]
struct KeyArgs {
    #[command(flatten)]
    secret: SecretArgs,
    /// BIP39 passphrase ("25th word"), if the wallet uses one. Only with
    /// `--mnemonic`. DEMO ONLY: leaks via argv.
    #[arg(long)]
    bip39_passphrase: Option<String>,
    /// Which wallet's key tree. By convention, the wallet at Solana path
    /// `m/44'/501'/<account-index>'/0'`.
    #[arg(long, default_value_t = 0)]
    account_index: u32,
    /// Keys to commit: comma-separated `scheme_id=count`, IDs in hex
    /// (e.g. `0x0101=1,0x0301=4`). Defaults to one ML-DSA-44, one
    /// Falcon-512 and one SLH-DSA-SHA2-128s key. Back up a non-default value
    /// with the master secret: it is needed to rebuild the root.
    #[arg(long, default_value_t = KeySet::default())]
    keys: KeySet,
    /// Write every public key and its Merkle path to this JSON file (no
    /// secrets). Refuses to overwrite an existing file.
    #[arg(long)]
    key_file: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// List supported signature schemes and their IDs.
    Schemes,
    /// Generate a random master secret and print it as hex (for wallets
    /// without a BIP39 mnemonic; back it up separately).
    NewSecret,
    /// Check the signature backend against every known-answer vector.
    Kat,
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
    /// Check a key file offline: every leaf and Merkle proof against its
    /// root. Needs no secret.
    CheckKeyFile {
        /// Path to the key file.
        path: PathBuf,
    },
}

fn master_secret(args: &KeyArgs) -> Result<MasterSecret, String> {
    match (&args.secret.mnemonic, &args.secret.master_secret) {
        (Some(words), _) => {
            let passphrase = args.bip39_passphrase.as_deref().unwrap_or("");
            MasterSecret::from_mnemonic(words, passphrase).map_err(|e| e.to_string())
        }
        (None, Some(_)) if args.bip39_passphrase.is_some() => {
            Err("--bip39-passphrase only applies with --mnemonic".into())
        }
        (None, Some(hex_str)) => {
            let bytes = hex::decode(hex_str).map_err(|e| format!("master secret: {e}"))?;
            MasterSecret::from_bytes(&bytes)
                .ok_or_else(|| "master secret must be >= 32 bytes".into())
        }
        (None, None) => unreachable!("clap requires one secret source"),
    }
}

/// The only way this tool produces a root: derive and self-check every key.
/// Also writes the key file if one was requested.
fn checked_root(args: &KeyArgs) -> Result<Hash32, String> {
    let master = master_secret(args)?;
    let schemes: Vec<SchemeId> = args.keys.entries().iter().map(|(s, _)| *s).collect();
    kat::check(&RustCryptoBackend, &schemes).map_err(|e| e.to_string())?;
    eprintln!("self-checking {} keys ({})...", args.keys.len(), args.keys);
    let start = Instant::now();
    let c = tree::checked_commitment(&RustCryptoBackend, &master, args.account_index, &args.keys)
        .map_err(|e| format!("self-check failed: {e}"))?;
    eprintln!("self-check ok ({:.2?})", start.elapsed());
    if let Some(path) = &args.key_file {
        let mut f = fs::File::create_new(path).map_err(|e| format!("{}: {e}", path.display()))?;
        f.write_all(KeyFile::from_commitment(&c).to_json().as_bytes())
            .map_err(|e| format!("{}: {e}", path.display()))?;
        eprintln!("wrote key file {}", path.display());
    }
    Ok(c.root())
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
        Command::Kat => {
            kat::check_all(&RustCryptoBackend).map_err(|e| e.to_string())?;
            println!("ok: every scheme matches its known answers");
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
        Command::CheckKeyFile { path } => {
            let json = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let f = KeyFile::from_json(&json).map_err(|e| e.to_string())?;
            println!("ok: {} keys ({}), root {}", f.keys.len(), f.key_set, f.root);
            Ok(())
        }
        Command::Close => Err("not implemented".into()),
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
