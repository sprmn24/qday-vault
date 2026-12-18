// Test harness for script/e2e-local.sh, not part of the CLI. Builds the
// calldata an attacker would send on Q-Day: a valid signature from the
// vault's leaked ECDSA key and an ML-DSA-44 signature from the attacker's own
// key. The CLI refuses to produce this; the vault must refuse to accept it.
//
// Usage: node script/e2e-attack.mjs RPC VAULT ATTACKER_SEED_FILE LEAKED_ECDSA_KEY_FILE TO VALUE_WEI
import { readFileSync } from 'node:fs';
import * as mldsa from '../cli/src/mldsa.mjs';
import * as ecdsa from '../cli/src/ecdsa.mjs';
import { executeDigest, hexToBytes } from '../cli/src/eip712.mjs';
import { Rpc, encodeExecute, readVault } from '../cli/src/chain.mjs';

const [url, vault, seedFile, keyFile, to, value] = process.argv.slice(2);
const hexFile = (p) => hexToBytes('0x' + readFileSync(p, 'utf8').trim().replace(/^0x/, ''));

const rpc = new Rpc(url);
const chainId = await rpc.chainId();
const state = await readVault(rpc, vault, await rpc.pinBlock());
const deadline = BigInt(Math.floor(Date.now() / 1000) + 3600);
const digest = executeDigest({ chainId, vault, to, value, data: '0x', nonce: state.nonce, deadline, keyEpoch: state.keyEpoch });

const ecdsaSignature = ecdsa.signDigest(digest, hexFile(keyFile));
if (ecdsa.verifiedSigner(digest, ecdsaSignature) !== state.ecdsaSigner) throw new Error('leaked key is not the vault ECDSA key');
const mldsaSignature = mldsa.signDigest(digest, mldsa.keygenFromSeed(hexFile(seedFile)).secretKey);

process.stdout.write(encodeExecute({ to, value, data: '0x', deadline }, ecdsaSignature, mldsaSignature));
