# pq-key-registry

Lets a Solana wallet commit, today, to a set of post-quantum (PQ) public keys,
so that if ed25519 is ever broken the wallet can still be controlled with those
keys.

> **Status:** demo. The interface (scheme IDs, Merkle format, account and
> instruction layouts), key derivation (including from a BIP39 mnemonic), the
> pure-Rust signature backend with its known-answer tests, the offline
> self-check, the on-chain `Create`, `Update` and `Close` handlers and the
> CLI that sends them are implemented and tested.

> [!WARNING]
> **Experimental cryptography.** The PQ signature implementations come from
> RustCrypto (`ml-dsa`, `slh-dsa`) and `fn-dsa`. They are pre-1.0 or
> pre-release, unaudited, and used here for experimentation only. TODO:
> implement our own Falcon (FN-DSA-R3) and replace every RustCrypto PQ
> dependency. Any replacement must pass the known-answer tests in
> [`keygen/kat/`](keygen/kat) unchanged, so existing roots stay valid.

> [!WARNING]
> **Demo only: secrets on the command line.** The CLI takes the mnemonic, the
> BIP39 passphrase and the raw master secret as command-line arguments
> (`--mnemonic`, `--bip39-passphrase`, `--master-secret`). They end up in
> shell history and are visible to other processes (`ps`,
> `/proc/*/cmdline`), and the CLI does not zeroize every copy. Do not use it
> with a wallet that holds real funds. Before production, read secrets from a
> file, stdin or a prompt, and zeroize them.

## Quickstart

With the Solana CLI installed (`solana`, `solana-test-validator`,
`cargo build-sbf`):

```sh
scripts/demo.sh
```

It builds the program and the CLI, starts a local validator with the program
deployed at the ID of `target/deploy/pq_key_registry_program-keypair.json`,
funds a fee payer, and then, for the wallet of a public BIP39 test mnemonic:

1. `register`: derives and self-checks the default key set, writes a key
   file, and registers its root.
2. `status --key-file`: confirms, with no secret, that the registered root
   matches the key file.
3. `update`: rotates to a different key set, then checks it with `status`
   and `check-key-file`.
4. `close`: deletes the registry and refunds the rent deposit; `status` then
   shows no registered root.

Each command is printed before it runs. The key files and the validator log
stay in the work directory printed at the end. Set `RPC_PORT` to use another
port, or `KEEP=1` to leave the validator running.

## Overview

1. **Off-chain:** the user derives up to 1024 PQ key pairs from one master
   secret and commits to their public keys in a Merkle root.
2. **Before Q-day:** the user registers that root for their wallet address in a
   registry account, authorized with the wallet's ed25519 signature. They can
   replace it or close the account.
3. **Q-day (future, not this repo):** the cluster is halted, validators are
   patched, and the cluster restarts. Patched validators stop trusting ed25519
   signatures. They instead accept a PQ signature from *any* key committed in
   the wallet's registered root, with its Merkle proof, and treat the wallet
   as having signed.

There is no feature gate and no on-chain cutoff. At the halt, the cluster
restores the registry from a snapshot taken at the last slot that is still
considered secure, before ed25519 forgeries are possible. That snapshot is
what the patched validators trust (see [Lifecycle](#lifecycle)).

The registry program on its own cannot move funds. A wallet is a System
Program account, and every program (System, Token, Stake, ...) decides
authority by whether the wallet *signed*, which only the runtime decides. The
validator patch makes that decision; this program only records the commitment
it reads.

## Repository layout

| Crate | Path | Purpose |
|---|---|---|
| `pq-key-registry-interface` | [`interface/`](interface) | `no_std`, SBF-safe. Scheme IDs, Merkle hashing, account layout, instruction encoding; with `std`, instruction builders and the registry PDA. Shared with the program, the client and, later, the runtime. |
| `pq-key-registry-program` | [`program/`](program) | On-chain program (pinocchio): `Create`, `Update`, `Close`. |
| `pq-key-registry-keygen` | [`keygen/`](keygen) | Off-chain: BIP39 mnemonic → master secret → per-key seeds → key pairs → Merkle tree over a key set; offline self-check; key file; known-answer tests (`kat`). Signature schemes go through a `SignatureBackend` trait, implemented with pure-Rust crates (RustCrypto `ml-dsa`, `slh-dsa`; `fn-dsa`). |
| `pq-key-registry-cli` | [`cli/`](cli) | `pq-key-registry` binary: `schemes`, `new-secret`, `kat`, `root`, `self-check`, `check-key-file` (offline); `register`, `update`, `close` and `status` (on chain). |

```sh
cargo build-sbf --manifest-path program/Cargo.toml  # the program tests run this .so
cargo test --workspace --release   # includes the known-answer tests
```

`rust-toolchain.toml` pins rustc 1.98.1, which the program tests' harness
(mollusk-svm 0.18, Agave 4.4) needs. `cargo build-sbf` uses its own toolchain.

## Usage

```sh
M="word1 word2 ... word24"            # the wallet's BIP39 mnemonic (demo only, see above)
pq-key-registry register --mnemonic "$M" --program-id <ID> -u devnet --key-file keys.json
pq-key-registry status   --wallet <ADDRESS> --key-file keys.json --program-id <ID> -u devnet
pq-key-registry update   --mnemonic "$M" --keys 0x0101=2,0x0201=2 --program-id <ID> -u devnet
pq-key-registry close    --mnemonic "$M" --program-id <ID> -u devnet
```

- The wallet that signs is derived from the same mnemonic and
  `--account-index` (`m/44'/501'/<index>'/0'`), so a key tree is always
  registered for its own wallet. `--keypair <file>` uses a `solana-keygen`
  keypair file instead; it is required with `--master-secret`.
- `--fee-payer <file>` pays the fees and the rent deposit instead of the wallet.
- `--program-id` is required until a real program ID is set in the interface
  crate.
- `status` needs no secret. With `--key-file` or `--root` it fails unless the
  registered root matches, so a wallet can confirm what is on chain before
  Q-day.

## Protocol

All integers are little-endian. `H` is SHA-256, chosen because Solana already
uses it and exposes it as a syscall, so on-chain Merkle checks are cheap. Its
quantum collision resistance is about 85 bits (BHT); a stronger hash would need
a new leaf/node tag version.

### Signature schemes

Every parameter set has its own `u16` ID: the high byte is the family, the low
byte the parameter set. `0` means "none". An ID fixes everything a wallet and
the runtime must agree on: key generation from the seed, the public key
encoding, and how signatures are made and verified. IDs are never reused. If
any of that changes, it gets a new ID; for example, final FIPS 206 FN-DSA will
be `0x0211..` if it differs from FN-DSA-R3.

| ID | Scheme | pk (B) | max sig (B) | keygen seed (B) |
|---|---|---|---|---|
| `0x0101` | ML-DSA-44 | 1312 | 2420 | 32 (`ξ`) |
| `0x0102` | ML-DSA-65 | 1952 | 3309 | 32 |
| `0x0103` | ML-DSA-87 | 2592 | 4627 | 32 |
| `0x0201` | FN-DSA-R3-512 | 897 | 752 | 32 |
| `0x0202` | FN-DSA-R3-1024 | 1793 | 1462 | 32 |
| `0x0301` | SLH-DSA-SHA2-128s | 32 | 7856 | 48 |
| `0x0302` | SLH-DSA-SHAKE-128s | 32 | 7856 | 48 |
| `0x0303` | SLH-DSA-SHA2-192s | 48 | 16224 | 72 |
| `0x0304` | SLH-DSA-SHAKE-192s | 48 | 16224 | 72 |
| `0x0305` | SLH-DSA-SHA2-256s | 64 | 29792 | 96 |
| `0x0306` | SLH-DSA-SHAKE-256s | 64 | 29792 | 96 |

The keygen seed is the input to the scheme's deterministic key generation:

- ML-DSA: `ξ` (FIPS 204 `KeyGen_internal`), via RustCrypto `ml-dsa`.
  Signatures are pure ML-DSA with an empty context.
- SLH-DSA: `SK.seed‖SK.prf‖PK.seed` (FIPS 205 `slh_keygen_internal`), via
  RustCrypto `slh-dsa`. Signatures are pure SLH-DSA with an empty context.
- FN-DSA-R3: Falcon exactly as the `fn-dsa` 0.4.0 crate implements it. That
  crate tracks FN-DSA (FIPS 206), which is not final, so FN-DSA-R3 is defined
  by that version, not by a standard:
  - Keygen: `fn-dsa` 0.4.0's keygen with the 32-byte seed as its only
    randomness.
  - Encodings: round-3 Falcon (public key header `0x00 + logn`, signature
    header `0x30 + logn`, 40-byte nonce, compressed `s2`).
  - Message hashing: `fn-dsa`'s, which round-3 Falcon verifiers reject:
    `mu = SHAKE256(SHAKE256(pk)[..64] ‖ 0x00 ‖ 0x00 ‖ msg)[..64]`, then
    `c = HashToPoint(SHAKE256(nonce ‖ mu))` with 16-bit samples read
    little-endian (raw-message mode, empty context).

  If final FIPS 206 differs in any of these, it gets new IDs (`0x0211..`), and
  `0x0201`/`0x0202` keep meaning what they mean today.

The crate versions are pinned exactly (`=x.y.z`), and keygen output must never
change for an existing ID. The pins only bind this repository's own builds
(through `Cargo.lock`); a crate using `pq-key-registry-keygen` as a library
resolves its own transitive dependencies. So the known answers ship inside the
library ([`keygen/kat/`](keygen/kat)) and `keygen::kat::check(backend, schemes)`
checks them at run time:

- ML-DSA and SLH-DSA: NIST ACVP keyGen vectors, two per parameter set.
- FN-DSA-R3: `SHA-256(pk)` for a fixed seed (pins keygen) and a fixed
  signature (pins verification), both from `fn-dsa` 0.4.0.

The CLI runs the check for every scheme in the key set before computing a
root, and `pq-key-registry kat` checks all of them. Other clients must do the
same.

### Key derivation

```text
PRK  = HKDF-Extract(salt = "pq-key-registry/v1/master", IKM = master_secret)
seed = HKDF-Expand(PRK,
                   info = "pq-key-registry/v1/keygen"
                          || account_index:u32 || scheme_id:u16 || key_index:u16,
                   L    = keygen_seed_len(scheme))
(pk, sk) = Scheme.KeyGen(seed)
```

- `master_secret` is at least 32 bytes. It normally comes from the wallet's
  BIP39 mnemonic (below). Wallets without one can use
  `pq-key-registry new-secret`, which prints 32 random bytes from the
  operating system's CSPRNG; that secret needs its own backup.
- All derivation is hardened. There is no PQ equivalent of a BIP32 xpub, so
  every key needs the master secret.
- `account_index` gives each wallet address its own independent tree. Revealing
  keys for one address reveals nothing that links it to another.
- `Scheme.KeyGen(seed)` must produce the same output forever. The registry
  commits to its output, and recovery years later depends on reproducing it
  exactly.

**Master secret from BIP39.** So the wallet's existing mnemonic backup also
covers its PQ keys:

```text
bip39_seed    = BIP39 seed(mnemonic, passphrase)       (PBKDF2-HMAC-SHA512, 64 bytes)
master_secret = HMAC-SHA512(key = "pq-key-registry/v1/bip39", bip39_seed)
```

- It is derived from the BIP39 seed, never from the wallet's ed25519 key. A
  quantum attacker recovers the ed25519 scalar from the wallet address (which
  *is* the public key), but the scalar comes out of a one-way hash of the
  seed, so the seed and this master secret stay secret.
- By convention, `account_index` `i` is the key tree of the wallet at Solana
  path `m/44'/501'/i'/0'` (the account path common Solana wallets use), so a wallet restored from the mnemonic finds
  its trees without extra metadata. A wallet using the seed directly (no
  derivation path) uses `account_index` 0.
- CLI: `--mnemonic "<words>" [--bip39-passphrase <p>]`, or
  `--master-secret <hex>` for a raw secret (see the warning at the top).

### Key tree

The tree has a fixed height of 10, so it holds up to 1024 keys. A leaf's
position has no meaning. Each leaf hash binds its own scheme ID and key
index, and a proof states the leaf index it opens. Any scheme can therefore
sit at any position, and the on-chain program and the runtime need no table
that maps schemes to positions.

Which keys go into a tree is set by a *key set*: a list of
`(scheme_id, count)` entries, committing keys `0..count` of each scheme.
Leaves are packed from index 0 in canonical order (by `scheme_id`, then
`key_index`), and the remaining leaves are empty. The CLI writes a key set as
`0x0101=1,0x0201=4,...`.

The default key set is one key from each family:

| Scheme | Why |
|---|---|
| ML-DSA-44 | Main FIPS lattice scheme. |
| FN-DSA-R3-512 | Smallest signatures, so the cheapest post-Q-day transactions. |
| SLH-DSA-SHA2-128s | Hash-based, so it survives a break of lattices. |

Each key can sign many times, so one per scheme is enough. A wallet that wants
spare keys, for example to rotate without re-registering, uses a larger key
set.

The root is a function of `(master_secret, account_index, key_set)`. The
chain stores only the root: it never sees the key set and never derives
public keys. The key set is needed only off-chain, to rebuild the tree and
produce proofs.

Adding or deprecating schemes needs no protocol change:

- **New scheme:** assign a new ID. Old roots are unaffected; wallets that want
  it commit a new key set and rotate their root.
- **Broken scheme:** patched validators refuse its ID. Wallets rotate to a key
  set without it, and the freed leaves go to the remaining schemes.

Hashing:

```text
leaf  = H("pq-key-registry/v1/leaf" || scheme_id:u16 || key_index:u16 || H(pk))
node  = H("pq-key-registry/v1/node" || left || right)
empty = [0; 32]
```

The leaf and node tags differ, so a leaf can never be passed off as an inner
node. A Merkle proof is a `leaf_index:u16` plus exactly 10 sibling hashes,
listed from the leaf up to the root. The bits of `leaf_index` say whether each
sibling sits on the left or the right. A proof is invalid if `leaf_index` is
1024 or more.

### Key file

`root`, `self-check`, `register` and `update` take `--key-file <path>` and,
after the self-check passes, write a JSON
file listing every committed public key with its leaf index, leaf hash and
Merkle proof, plus the account index, key set and root. It contains no
secrets. It lets a wallet build a post-Q-day spend for any key without
re-deriving the tree, and it records the key set, so a custom key set needs
no separate backup. Signing still needs the master secret.

`pq-key-registry check-key-file <path>` verifies a key file offline, with no
secret: every leaf hash, every proof against the root, and that the keys are
exactly the key set. The CLI never overwrites an existing key file.

```json
{
  "format": "pq-key-registry/v1/keys",
  "account_index": 0,
  "key_set": "0x0101=1,0x0201=1,0x0301=1",
  "root": "<hex>",
  "keys": [
    { "scheme_id": "0x0101", "scheme": "MlDsa44", "key_index": 0, "leaf_index": 0,
      "public_key": "<hex>", "leaf": "<hex>", "proof": ["<hex>", "... 10 hashes"] }
  ]
}
```

### Offline self-check

`pq-key-registry self-check --mnemonic … --account-index … [--keys …] --root …`
runs the known-answer tests for the key set's schemes, re-derives every key, checks the public-key length, signs and verifies
`"pq-key-registry/v1/self-check"` with each key, rebuilds the tree and compares
the root. It runs entirely offline. It proves the master secret controls the
registered root and that every committed key actually works.

SLH-DSA "s" parameter sets dominate the run time. Measured on an Apple
Silicon laptop (release build, derive + keygen + sign + verify per key):

| Key | Time |
|---|---|
| ML-DSA-44 | ~1 ms |
| FN-DSA-R3-512 | ~4 ms |
| SLH-DSA-SHA2-128s | ~90 ms |
| SLH-DSA-SHAKE-128s | ~630 ms |
| Default key set (3 keys) | ~85 ms |
| 64 keys each of the three default schemes | ~5.4 s |

The chain cannot do this check. `Create` and `Update` store whatever 32 bytes
the wallet signs; the program never sees a public key. A root whose keys
cannot be reproduced or do not work goes unnoticed until Q-day, when it can no
longer be fixed. The
self-check is therefore **required before registering**:

- `pq-key-registry register --mnemonic … --account-index … [--keys …]`
  takes no root as input. It re-derives and self-checks every key, and only
  if that succeeds does it register the root it just built. There is no flag
  to skip the check.
- Other clients (wallets, SDKs) must do the same: compute the root with
  `keygen::tree::checked_commitment`, the only API that returns a root, and
  never accept a root from elsewhere.

### Registry account

One account per wallet, at PDA `[b"registry", wallet]` of the registry
program. The account exists only while the wallet has a registered root. It
is 72 bytes:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `account_version` (= 1; 0 = uninitialized) |
| 1 | 1 | `bump` |
| 2 | 6 | reserved |
| 8 | 32 | `wallet` |
| 40 | 32 | `root` |

Because the PDA is derived from the wallet address, the runtime can find a
wallet's registry without an index: `find_program_address([b"registry", X])`.

### Rent

Balances on Solana are counted in lamports: 1 SOL = 10⁹ lamports. Solana no
longer charges rent over time. Instead, every account must hold a one-time,
refundable deposit proportional to its size (the rent-exempt minimum):
currently `(128 + data_len) × 6960` lamports, where 128 is a fixed per-account
overhead. For the 72-byte registry that is 1,392,000 lamports, about
0.0014 SOL. There is no recurring cost, and `Close` returns the whole deposit.

### Instructions

The first byte is the discriminator; the remaining fields are fixed-layout.
`[s]` = signer, `[w]` = writable.

| # | Instruction | Data | Accounts | Effect |
|---|---|---|---|---|
| 0 | `Create` | `root:[32]` | `[s] wallet`, `[sw] payer`, `[w] registry`, `system_program` | Creates the PDA, funded by `payer`, and stores the root, which must not be the zero root. If someone already sent lamports to the PDA, it is topped up to rent-exempt and allocated and assigned instead, so pre-funding cannot block registration. |
| 1 | `Update` | `new_root:[32]` | `[s] wallet`, `[w] registry` | Replaces the root immediately; the new root must not be zero. |
| 2 | `Close` | — | `[s] wallet`, `[w] registry`, `[w] destination` | Deletes the registry and sends its lamports to `destination`. The wallet no longer has a registered root. |

Every instruction is authorized by the wallet's ed25519 signature. `Update`
and `Close` also check that the registry is owned by the program, is
initialized, belongs to the signing wallet and sits at its PDA; `Close`
refuses `destination == registry`. Errors are `ProgramError::Custom(code)`
with the codes in [`interface/src/error.rs`](interface/src/error.rs). After the
Q-day restart, patched validators no longer accept ed25519, so these
instructions stop working on their own.

### Lifecycle

```text
Create ──▶ Registered ──Update──▶ Registered (new root)
               └──Close──▶ (no account, rent refunded)

────────────── Q-day: halt, patch validators, restart ──────────────
  Registry state reverted to the snapshot at the last secure slot.
  ed25519 no longer trusted.
  Patched validators accept a PQ signature from any key in the registered root.
```

There is no timelock: `Update` and `Close` take effect immediately. Once
attackers can forge ed25519 signatures, they can replace or delete a wallet's
root, but that does not survive the restart: the cluster reverts every
registry account to a snapshot taken at the last slot considered secure,
before such forgeries were possible, and the patched validators trust that
snapshot. Consequences:

- Choosing the snapshot slot is a decision made at the halt, outside this
  program.
- Legitimate `Create`, `Update` and `Close` after the snapshot slot are
  discarded too. A wallet keeps the root it had at the snapshot.

### After the restart (future work, in the validator patch)

- Spend: a transaction carries `(wallet, scheme, key_index, leaf_index, pk,
  proof, pq_signature)` for any committed key. The patched runtime loads
  `registry(wallet)`, checks that the runtime still accepts `scheme`, checks
  `leaf_hash(scheme, key_index, H(pk))` and the proof against the root,
  verifies the signature with `pk`, and marks `wallet` as a signer. This
  covers SOL, token accounts, stake and every other authority at once. No
  proof of possession is needed beforehand: the owner committed the root, so
  inclusion already shows the key is theirs.
- Spend size. The PQ part alone is `6 + pk + 320 + sig` bytes: about 2.0 KB
  for FN-DSA-R3-512, 4.1 KB for ML-DSA-44 and 8.2 KB for SLH-DSA-128s, all above
  today's 1232-byte transaction limit. Solana is raising the transaction size
  limit separately; that is out of scope for this registry.
- Rotating the root, authorized by a PQ signature.
- Fast PQ verification, ideally as syscalls in
  [`solana-program/cryptography`](https://github.com/solana-program/cryptography).

## TODO

- Our own Falcon (FN-DSA-R3) implementation, and replace every RustCrypto
  PQ dependency (see the warning at the top).
- Production secret handling: read the mnemonic and passphrase from a file,
  stdin or a prompt instead of argv, and zeroize every copy.
- A real program ID (`PROGRAM_ID` is all zeros).

## License

Apache-2.0
