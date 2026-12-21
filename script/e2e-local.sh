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
rejects() { # rejects PATTERN COMMAND ARGS...: the qday command must fail, and for the stated reason
  local pattern="$1"; shift
  if $QDAY "$@" >"$WORK/rejected.log" 2>&1; then echo "passed, expected: $pattern" >&2; exit 1; fi
  grep -q -- "$pattern" "$WORK/rejected.log" || { cat "$WORK/rejected.log" >&2; exit 1; }
}
codehash() { cast keccak "$(cast code "$1" --rpc-url "$RPC")"; }

step "deploy verifier and factory"
forge script script/DeployCore.s.sol --rpc-url "$RPC" --private-key "$FUNDER_KEY" --broadcast >/dev/null
FACTORY=$(const factory)
[ "$(codehash "$FACTORY")" = "$(const factoryCodehash)" ] || { echo "factory code differs" >&2; exit 1; }
[ "$(codehash "$(const verifier)")" = "$(const verifierCodehash)" ] || { echo "verifier code differs" >&2; exit 1; }
# The deploy script's own checks run in simulation; this re-checks the chain.
$QDAY check-deployment --rpc "$RPC" --chain-id "$CHAIN_ID"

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
echo "vault $VAULT"

step "check the vault and the key"
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/owner" --salt "$SALT"
# Public mode, exactly as the challenge page asks: everything passes except the seed binding.
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --public-key "$WORK/owner/mldsa.pub" \
  --ecdsa-address "$OWNER_ADDR" --salt "$SALT" | tee "$WORK/public-vault.log"
grep -q '^OK: .* 0 failed, 1 skipped$' "$WORK/public-vault.log" && grep -q '^SKIP  seed binding' "$WORK/public-vault.log" \
  || { echo "public vault check must pass with only the seed binding skipped" >&2; exit 1; }
$QDAY check-key --public-key "$WORK/owner/mldsa.pub" --blob-address "$BLOB" --rpc "$RPC" --chain-id "$CHAIN_ID" | tee "$WORK/public-check.log"
grep -q '^SKIP  seed binding' "$WORK/public-check.log" || { echo "public check must mark the seed binding as skipped" >&2; exit 1; }
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" | grep -q '^SKIP  key checks' \
  || { echo "check-vault without a key must mark key checks as skipped" >&2; exit 1; }
VAULT_ARGS=(--vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --public-key "$WORK/owner/mldsa.pub")
rejects "^FAIL  vault's ECDSA signer" check-vault "${VAULT_ARGS[@]}" --ecdsa-address "$RECIPIENT"

step "a replaced helper, verifier or factory is noticed"
for NAME in keccakHelper verifier factory; do
  ADDR=$(const "$NAME"); CODE=$(cast code "$ADDR" --rpc-url "$RPC")
  cast rpc anvil_setCode "$ADDR" 0x00 --rpc-url "$RPC" >/dev/null
  rejects "^FAIL  .*$ADDR" check-deployment --rpc "$RPC" --chain-id "$CHAIN_ID"
  [ "$NAME" != factory ] || rejects "^FAIL  factory $ADDR has the pinned code" check-vault "${VAULT_ARGS[@]}" --salt "$SALT"
  cast rpc anvil_setCode "$ADDR" "$CODE" --rpc-url "$RPC" >/dev/null
done
$QDAY check-deployment --rpc "$RPC" --chain-id "$CHAIN_ID" >/dev/null
echo "each one refused"

step "fund the vault, now that it is checked"
cast send "$VAULT" --value 5ether --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
echo "vault holds 5 ether"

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

step "withdraw 0.5 ether with the ECDSA half signed in a wallet (no ecdsa.key in the key directory)"
mkdir -m 700 "$WORK/wallet-owner"
cp "$WORK/owner/"{mldsa.seed,mldsa.pub,blob.hex,public.json} "$WORK/wallet-owner/"
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/wallet-owner" | tee "$WORK/wallet-check.log"
grep -q "^PASS  vault's ECDSA signer is $OWNER_ADDR (public.json)" "$WORK/wallet-check.log" \
  || { echo "owner check without ecdsa.key must compare the signer from public.json" >&2; exit 1; }
DEADLINE=$(( $(date +%s) + 3600 ))
SIGN_ARGS=(--vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/wallet-owner" --to "$RECIPIENT" --value-ether 0.5 --deadline "$DEADLINE")
$QDAY sign "${SIGN_ARGS[@]}" --typed-data >"$WORK/typed.json" 2>/dev/null
# cast is an independent EIP-712 implementation, standing in for the wallet that holds the ECDSA key.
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

step "a contract with the genuine code but forged storage is not reported as a genuine vault"
VAULT_CODE=$(cast code "$VAULT" --rpc-url "$RPC")
FAKE=0x00000000000000000000000000000000000fa4e1
cast rpc anvil_setCode "$FAKE" "$VAULT_CODE" --rpc-url "$RPC" >/dev/null
cast rpc anvil_setStorageAt "$FAKE" 0x1 "$(cast to-uint256 "$BLOB")" --rpc-url "$RPC" >/dev/null
cast rpc anvil_setStorageAt "$FAKE" 0x2 "$BLOB_HASH" --rpc-url "$RPC" >/dev/null
# Slot 0 (ecdsaSigner) stays zero: the constructor would have refused that.
FAKE_ARGS=(--vault "$FAKE" --rpc "$RPC" --chain-id "$CHAIN_ID" --public-key "$WORK/owner/mldsa.pub" --ecdsa-address "$OWNER_ADDR" --salt "$SALT")
if $QDAY check-vault "${FAKE_ARGS[@]}" >"$WORK/fake.log"; then cat "$WORK/fake.log" >&2; echo "forged vault passed" >&2; exit 1; fi
grep -q '^FAIL  vault has a non-zero ECDSA signer' "$WORK/fake.log" || { cat "$WORK/fake.log" >&2; exit 1; }
# With the owner's signer written in as well, only the factory provenance check can tell.
cast rpc anvil_setStorageAt "$FAKE" 0x0 "$(cast to-uint256 "$OWNER_ADDR")" --rpc-url "$RPC" >/dev/null
if $QDAY check-vault "${FAKE_ARGS[@]}" >"$WORK/fake.log"; then cat "$WORK/fake.log" >&2; echo "forged vault passed" >&2; exit 1; fi
grep -q '^FAIL  pinned factory .* created this vault' "$WORK/fake.log" || { cat "$WORK/fake.log" >&2; exit 1; }
echo "forged vault refused: zero signer, then factory provenance"

step "rotate both keys"
$QDAY keygen --out "$WORK/next" >/dev/null
NEXT_ADDR=$(node -p "require('$WORK/next/public.json').ecdsaAddress")
NEXT_BLOB=$(node -p "require('$WORK/next/public.json').blobAddress")
NEXT_HASH=$(node -p "require('$WORK/next/public.json').blobCodehash")
ROTATE=$(cast calldata "rotateKeys(address,address,bytes32)" "$NEXT_ADDR" "$NEXT_BLOB" "$NEXT_HASH")
ROT_ARGS=(--vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/owner" --to "$VAULT" --data "$ROTATE")
rejects '^FAIL  new blob is deployed' sign "${ROT_ARGS[@]}" --new-dir "$WORK/next"
cast send "$FACTORY" "registerKey(bytes,bytes)" "$(cat "$WORK/next/mldsa.pub")" "$(cat "$WORK/next/blob.hex")" \
  --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
if $QDAY sign "${ROT_ARGS[@]}" >/dev/null 2>&1; then echo "rotation signed without --new-dir" >&2; exit 1; fi
if $QDAY sign "${ROT_ARGS[@]}" --new-dir "$WORK/attacker" >/dev/null 2>&1; then echo "rotation signed for a key that is not in the calldata" >&2; exit 1; fi
rejects 'node reports nonce 2' sign "${ROT_ARGS[@]}" --new-dir "$WORK/next" --nonce 7
rejects 'node reports key epoch 0' sign "${ROT_ARGS[@]}" --new-dir "$WORK/next" --key-epoch 1
$QDAY sign "${ROT_ARGS[@]}" --new-dir "$WORK/next" --nonce 2 --key-epoch 0 --out "$WORK/rotate.calldata" >/dev/null 2>&1
cast send "$VAULT" "$(cat "$WORK/rotate.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
[ "$(cast call "$VAULT" "keyEpoch()(uint256)" --rpc-url "$RPC")" = "1" ] || { echo "key epoch did not advance" >&2; exit 1; }
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/next" >/dev/null
if $QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/owner" >/dev/null; then
  echo "old keys still pass after rotation" >&2; exit 1
fi
# Provenance that was asked for but cannot be established is a failure, not a skipped check.
rejects '^FAIL  factory provenance' check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/next" --salt "$SALT"
$QDAY sign --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/next" --to "$RECIPIENT" \
  --value-ether 0.5 --out "$WORK/after-rotation.calldata" >/dev/null 2>&1
cast send "$VAULT" "$(cat "$WORK/after-rotation.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
[ "$(cast balance "$VAULT" --rpc-url "$RPC")" = "3000000000000000000" ] || { echo "withdrawal with the new keys failed" >&2; exit 1; }
echo "rotated; the new keys withdraw and the old ones no longer match"

step "rotate to a signer held in a wallet, which must first prove control of its address"
$QDAY keygen --out "$WORK/wallet-next" >/dev/null
WALLET_KEY=$(cat "$WORK/wallet-next/ecdsa.key"); rm "$WORK/wallet-next/ecdsa.key"
W_ADDR=$(node -p "require('$WORK/wallet-next/public.json').ecdsaAddress")
W_BLOB=$(node -p "require('$WORK/wallet-next/public.json').blobAddress")
W_HASH=$(node -p "require('$WORK/wallet-next/public.json').blobCodehash")
cast send "$FACTORY" "registerKey(bytes,bytes)" "$(cat "$WORK/wallet-next/mldsa.pub")" "$(cat "$WORK/wallet-next/blob.hex")" \
  --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
W_ROTATE=$(cast calldata "rotateKeys(address,address,bytes32)" "$W_ADDR" "$W_BLOB" "$W_HASH")
W_ARGS=(--vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/next" --to "$VAULT" --data "$W_ROTATE" --new-dir "$WORK/wallet-next")
rejects '^FAIL  control of the new ECDSA key' sign "${W_ARGS[@]}"
rejects 'does not accept a value' sign "${W_ARGS[@]}" --value 1
$QDAY sign "${W_ARGS[@]}" --new-typed-data >"$WORK/accept.json" 2>/dev/null
WRONG_SIG=$(cast wallet sign --data --from-file "$WORK/accept.json" --private-key "$FUNDER_KEY")
rejects '^FAIL  control of the new ECDSA key' sign "${W_ARGS[@]}" --new-ecdsa-signature "$WRONG_SIG"
ACCEPT_SIG=$(cast wallet sign --data --from-file "$WORK/accept.json" --private-key "$WALLET_KEY")
$QDAY sign "${W_ARGS[@]}" --new-ecdsa-signature "$ACCEPT_SIG" --out "$WORK/wallet-rotate.calldata" >/dev/null 2>&1
cast send "$VAULT" "$(cat "$WORK/wallet-rotate.calldata")" --rpc-url "$RPC" --private-key "$FUNDER_KEY" >/dev/null
[ "$(cast call "$VAULT" "ecdsaSigner()(address)" --rpc-url "$RPC")" = "$W_ADDR" ] || { echo "wallet signer not in place" >&2; exit 1; }
$QDAY check-vault --vault "$VAULT" --rpc "$RPC" --chain-id "$CHAIN_ID" --dir "$WORK/wallet-next" >/dev/null
echo "refused without proof and with another wallet's signature; rotated with the right one"

step "all end-to-end checks passed"
