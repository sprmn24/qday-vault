// Test helper called by forge through vm.ffi. Computes an operation digest
// with src/eip712.mjs and signs it with a fixture ML-DSA-44 key.
//
// Arguments: keyLabel chainId vault to value data nonce deadline keyEpoch
// Output:    0x || digest (32 bytes) || ML-DSA-44 signature (2,420 bytes)
//
// The keys come from fixed public seeds and exist only for tests.
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, executeDigest } from '../src/eip712.mjs';

const [label, chainId, vault, to, value, data, nonce, deadline, keyEpoch] = process.argv.slice(2);
if (keyEpoch === undefined) {
  console.error('usage: ffi-sign.mjs keyLabel chainId vault to value data nonce deadline keyEpoch');
  process.exit(1);
}

const seed = keccak_256(new TextEncoder().encode(`qday-vault/test-fixture/${label}`));
const { secretKey } = ml_dsa44.keygen(seed);
const digest = executeDigest({ chainId, vault, to, value, data, nonce, deadline, keyEpoch });
const signature = ml_dsa44.sign(digest, secretKey, { extraEntropy: false });

const out = new Uint8Array(32 + signature.length);
out.set(digest, 0);
out.set(signature, 32);
process.stdout.write(bytesToHex(out));
