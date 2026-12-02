#!/usr/bin/env bash
# End-to-end demo on a local validator: register a PQ key root for a wallet,
# check it, rotate it to a new key set, and close the registry.
#
#   scripts/demo.sh
#
# Needs the Solana CLI (`solana`, `solana-keygen`, `solana-test-validator`,
# `cargo build-sbf`) on PATH. Env:
#   RPC_PORT   validator RPC port (default 8899)
#   KEEP=1     leave the validator running after the demo
#
# DEMO ONLY: the mnemonic below is a public BIP39 test vector. Never put a
# real wallet's mnemonic on the command line (see the README warning).

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RPC_PORT="${RPC_PORT:-8899}"
URL="http://127.0.0.1:${RPC_PORT}"
MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

PROGRAM_SO="$REPO/target/deploy/pq_key_registry_program.so"
PROGRAM_KEYPAIR="$REPO/target/deploy/pq_key_registry_program-keypair.json"
CLI="$REPO/target/release/pq-key-registry"
TMP_ROOT="${TMPDIR:-/tmp}"
WORK="$(mktemp -d "${TMP_ROOT%/}/pq-key-registry-demo.XXXXXX")"
VALIDATOR_PID=""

step() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }
run() { printf '$ %s\n' "$*" | sed "s|$CLI|pq-key-registry|; s|$MNEMONIC|<test mnemonic>|"; "$@"; }

cleanup() {
    if [[ -n "$VALIDATOR_PID" && -z "${KEEP:-}" ]]; then
        kill "$VALIDATOR_PID" 2>/dev/null || true
        wait "$VALIDATOR_PID" 2>/dev/null || true
    fi
    echo
    echo "work dir (key files, validator log): $WORK"
}
trap cleanup EXIT

for tool in solana solana-keygen solana-test-validator cargo-build-sbf; do
    command -v "$tool" >/dev/null || { echo "error: $tool not found on PATH" >&2; exit 1; }
done
if solana -u "$URL" cluster-version >/dev/null 2>&1; then
    echo "error: something is already serving RPC on port $RPC_PORT; stop it or set RPC_PORT" >&2
    exit 1
fi

step "Build the program and the CLI"
run cargo build-sbf --manifest-path "$REPO/program/Cargo.toml"
run cargo build --release --manifest-path "$REPO/Cargo.toml" -p pq-key-registry-cli
PROGRAM_ID="$(solana-keygen pubkey "$PROGRAM_KEYPAIR")"
echo "program ID: $PROGRAM_ID"

step "Start a local validator with the registry program"
solana-test-validator --reset --quiet \
    --ledger "$WORK/ledger" --rpc-port "$RPC_PORT" \
    --bpf-program "$PROGRAM_ID" "$PROGRAM_SO" \
    >"$WORK/validator.log" 2>&1 &
VALIDATOR_PID=$!
for _ in $(seq 1 60); do
    solana -u "$URL" cluster-version >/dev/null 2>&1 && break
    kill -0 "$VALIDATOR_PID" 2>/dev/null || { echo "error: validator exited, see $WORK/validator.log" >&2; exit 1; }
    sleep 1
done
solana -u "$URL" cluster-version >/dev/null || { echo "error: validator did not start" >&2; exit 1; }
echo "validator up at $URL"

# Everything below runs in the work dir, so file names stay short.
cd "$WORK"

# The wallet (derived from the mnemonic) only signs. A separate fee payer
# pays fees and the rent deposit, so the wallet needs no SOL.
step "Fund a fee payer"
solana-keygen new --no-bip39-passphrase --silent --force -o payer.json >/dev/null
run solana -u "$URL" airdrop 2 "$(solana-keygen pubkey payer.json)"

NET=(-u "$URL" --program-id "$PROGRAM_ID")
SIGN=(--mnemonic "$MNEMONIC" --fee-payer payer.json)

step "Register: derive and self-check the default key set, then create the registry"
run "$CLI" register "${SIGN[@]}" "${NET[@]}" --key-file keys-v1.json | tee register.out
WALLET="$(awk '/^wallet:/ {print $2}' register.out)"

step "Status: the registered root matches the key file (no secret needed)"
run "$CLI" status --wallet "$WALLET" "${NET[@]}" --key-file keys-v1.json

step "Update: rotate to two keys each of ML-DSA-44 and FN-DSA-R3-512"
run "$CLI" update "${SIGN[@]}" "${NET[@]}" --keys 0x0101=2,0x0201=2 --key-file keys-v2.json
# The key file names its wallet, so --wallet is not needed.
run "$CLI" status "${NET[@]}" --key-file keys-v2.json
run "$CLI" check-key-file keys-v2.json

step "Close: delete the registry and refund the deposit to the wallet"
run "$CLI" close "${SIGN[@]}" "${NET[@]}"
run "$CLI" status --wallet "$WALLET" "${NET[@]}"

step "Done"
if [[ -n "${KEEP:-}" ]]; then
    echo "validator still running (pid $VALIDATOR_PID) at $URL"
fi
