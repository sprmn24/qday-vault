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
# anvil's first well-known test account; it pays gas and never touches the vault keys.
FUNDER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
RECIPIENT=0x000000000000000000000000000000000000dEaD
WORK="$(mktemp -d)"
QDAY="node cli/bin/qday.mjs"

anvil --port "$PORT" --silent &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true; rm -rf "$WORK"' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done

step() { printf '\n== %s\n' "$*"; }

step "deploy verifier and factory"
forge script script/DeployCore.s.sol --rpc-url "$RPC" --private-key "$FUNDER_KEY" --broadcast >/dev/null
FACTORY=$(node -p "require('./cli/src/constants.json').factory")
cast code "$FACTORY" --rpc-url "$RPC" | grep -q . || { echo "factory missing"; exit 1; }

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
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --dir "$WORK/owner"
$QDAY check-key --public-key "$WORK/owner/mldsa.pub" --blob-address "$BLOB" --rpc "$RPC"

step "withdraw 1 ether with both signatures"
$QDAY sign --vault "$VAULT" --rpc "$RPC" --dir "$WORK/owner" --to "$RECIPIENT" --value-ether 1 --out "$WORK/withdraw.calldata" >/dev/null 2>&1
cast send "$VAULT" "$(cat "$WORK/withdraw.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
[ "$(cast balance "$RECIPIENT" --rpc-url "$RPC")" = "1000000000000000000" ] || { echo "withdrawal did not arrive"; exit 1; }
echo "recipient received 1 ether"

step "Q-Day: attacker knows the ECDSA key but not the ML-DSA-44 seed"
$QDAY keygen --out "$WORK/attacker" >/dev/null
cp "$WORK/owner/ecdsa.key" "$WORK/attacker/ecdsa.key.leaked"
chmod u+w "$WORK/attacker/ecdsa.key" && cp "$WORK/attacker/ecdsa.key.leaked" "$WORK/attacker/ecdsa.key"
$QDAY sign --vault "$VAULT" --rpc "$RPC" --dir "$WORK/attacker" --to "$RECIPIENT" --value-ether 4 \
  --allow-key-mismatch --out "$WORK/attack.calldata" >/dev/null 2>&1
if cast send "$VAULT" "$(cat "$WORK/attack.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >"$WORK/attack.log" 2>&1; then
  echo "attack succeeded: this must never happen"; exit 1
fi
BAD_MLDSA=$(cast sig "BadMldsaSignature()")
grep -q -i -E "BadMldsaSignature|${BAD_MLDSA}" "$WORK/attack.log" || { echo "unexpected failure:"; cat "$WORK/attack.log"; exit 1; }
echo "attack rejected by the vault: BadMldsaSignature"
[ "$(cast balance "$VAULT" --rpc-url "$RPC")" = "4000000000000000000" ] || { echo "vault balance changed"; exit 1; }
echo "vault still holds 4 ether"

step "all end-to-end checks passed"
