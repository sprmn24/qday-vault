#!/usr/bin/env bash
# End-to-end run on a local anvil chain: deploy the core contracts, create keys
# with the CLI, register the key, create and fund a vault, withdraw with both
# signatures, and show that the published ECDSA key alone cannot withdraw.
#
# Usage: script/e2e-local.sh      (needs foundry, node 22+, python3)
set -euo pipefail

cd "$(dirname "$0")/.."
export FOUNDRY_DISABLE_NIGHTLY_WARNING=1

PORT="${E2E_PORT:-8546}"
RPC="http://127.0.0.1:${PORT}"
CHAIN_ID=31337
# anvil's first well-known test account; it only pays gas on the local chain.
FUNDER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
RECIPIENT=0x000000000000000000000000000000000000dEaD
WORK="$(mktemp -d)"
QDAY="node cli/bin/qday.mjs"
const() { node -p "require('./cli/src/constants.json').$1"; }

# Refuse to run against anything already listening on the port.
if cast chain-id --rpc-url "$RPC" >/dev/null 2>&1; then
  echo "something is already listening on $RPC; set E2E_PORT to a free port" >&2
  exit 1
fi
anvil --host 127.0.0.1 --port "$PORT" --chain-id "$CHAIN_ID" --silent &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true; rm -rf "$WORK"' EXIT
for _ in $(seq 100); do
  kill -0 "$ANVIL_PID" 2>/dev/null || { echo "anvil exited during startup" >&2; exit 1; }
  cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break
  sleep 0.1
done
[ "$(cast chain-id --rpc-url "$RPC")" = "$CHAIN_ID" ] || { echo "anvil did not start" >&2; exit 1; }

step() { printf '\n== %s\n' "$*"; }
codehash() { cast keccak "$(cast code "$1" --rpc-url "$RPC")"; }

step "deploy verifier and factory"
forge script script/DeployCore.s.sol --rpc-url "$RPC" --private-key "$FUNDER_KEY" --broadcast >/dev/null
FACTORY=$(const factory)
[ "$(codehash "$FACTORY")" = "$(const factoryCodehash)" ] || { echo "factory code differs" >&2; exit 1; }
[ "$(codehash "$(const verifier)")" = "$(const verifierCodehash)" ] || { echo "verifier code differs" >&2; exit 1; }

step "generate owner keys"
$QDAY keygen --out "$WORK/owner" >/dev/null
OWNER_ADDR=$(node -p "require('$WORK/owner/public.json').ecdsaAddress")
BLOB=$(node -p "require('$WORK/owner/public.json').blobAddress")
BLOB_HASH=$(node -p "require('$WORK/owner/public.json').blobCodehash")
SALT=$(cast keccak "e2e")

step "register key and create vault"
cast send "$FACTORY" "registerKey(bytes,bytes)" "$(cat "$WORK/owner/mldsa.pub")" "$(cat "$WORK/owner/blob.hex")" \
  --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
cast send "$FACTORY" "createVault(address,address,bytes32,bytes32)" "$OWNER_ADDR" "$BLOB" "$BLOB_HASH" "$SALT" \
  --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
VAULT=$(cast call "$FACTORY" "vaultAddress(address,address,bytes32,bytes32)(address)" "$OWNER_ADDR" "$BLOB" "$BLOB_HASH" "$SALT" --rpc-url "$RPC")
cast send "$VAULT" --value 5ether --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
echo "vault $VAULT"

step "check the vault and the key"
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/owner"
$QDAY check-key --public-key "$WORK/owner/mldsa.pub" --blob-address "$BLOB" --rpc "$RPC" --chain-id "$CHAIN_ID" | tee "$WORK/public-check.log"
grep -q '^SKIP  seed binding' "$WORK/public-check.log" || { echo "public check must mark the seed binding as skipped" >&2; exit 1; }
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" | grep -q '^SKIP  key checks' \
  || { echo "check-vault without a key must mark key checks as skipped" >&2; exit 1; }

step "refuse a node that reports a different chain"
if $QDAY check-vault --vault "$VAULT" --rpc "$RPC" >/dev/null 2>&1; then
  echo "check-vault accepted the wrong chain" >&2; exit 1
fi
echo "refused: default chain is $(const chainId), node is $CHAIN_ID"

step "withdraw 1 ether with both signatures"
$QDAY sign --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/owner" --to "$RECIPIENT" \
  --value-ether 1 --out "$WORK/withdraw.calldata" >/dev/null 2>&1
cast send "$VAULT" "$(cat "$WORK/withdraw.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
[ "$(cast balance "$RECIPIENT" --rpc-url "$RPC")" = "1000000000000000000" ] || { echo "withdrawal did not arrive" >&2; exit 1; }
echo "recipient received 1 ether"

step "withdraw 0.5 ether with the ECDSA half signed externally (EIP-712 typed data)"
DEADLINE=$(( $(date +%s) + 3600 ))
SIGN_ARGS=(--vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/owner" --to "$RECIPIENT" --value-ether 0.5 --deadline "$DEADLINE")
$QDAY sign "${SIGN_ARGS[@]}" --typed-data >"$WORK/typed.json" 2>/dev/null
# cast is an independent EIP-712 implementation, standing in for a wallet.
EXT_SIG=$(cast wallet sign --data --from-file "$WORK/typed.json" --private-key "$(cat "$WORK/owner/ecdsa.key")")
$QDAY sign "${SIGN_ARGS[@]}" --ecdsa-signature "$EXT_SIG" --out "$WORK/external.calldata" >/dev/null 2>&1
cast send "$VAULT" "$(cat "$WORK/external.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
[ "$(cast balance "$RECIPIENT" --rpc-url "$RPC")" = "1500000000000000000" ] || { echo "external withdrawal did not arrive" >&2; exit 1; }
echo "recipient received 0.5 ether more"

step "Q-Day: attacker knows the ECDSA key but not the ML-DSA-44 seed"
$QDAY keygen --out "$WORK/attacker" >/dev/null
node script/e2e-attack.mjs "$RPC" "$VAULT" "$WORK/attacker/mldsa.seed" "$WORK/owner/ecdsa.key" "$RECIPIENT" 3500000000000000000 \
  >"$WORK/attack.calldata"
if cast send "$VAULT" "$(cat "$WORK/attack.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >"$WORK/attack.log" 2>&1; then
  echo "attack succeeded: this must never happen" >&2; exit 1
fi
BAD_MLDSA=$(cast sig "BadMldsaSignature()")
grep -q -i -E "BadMldsaSignature|${BAD_MLDSA}" "$WORK/attack.log" || { echo "unexpected failure:" >&2; cat "$WORK/attack.log" >&2; exit 1; }
echo "attack rejected by the vault: BadMldsaSignature"
[ "$(cast balance "$VAULT" --rpc-url "$RPC")" = "3500000000000000000" ] || { echo "vault balance changed" >&2; exit 1; }
echo "vault still holds 3.5 ether"

step "all end-to-end checks passed"
