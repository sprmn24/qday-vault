// Generates the ML-DSA-44 test fixtures used by the Foundry tests.
//
// The keys here come from fixed, public seeds. They exist only to prove that
// signatures produced by @noble/post-quantum are accepted by the on-chain
// verifier. Never use them for anything else.
//
// Usage (from the repository root):
//   npm --prefix cli run fixtures
import { execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const outDir = join(root, 'test', 'fixtures');
const prepare = join(root, 'lib', 'evm-ml-dsa-verifier', 'prepare', 'prepare.py');

const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => '0x' + Buffer.from(b).toString('hex');
const seed = (label) => keccak_256(utf8(`qday-vault/test-fixture/${label}`));

const keyA = ml_dsa44.keygen(seed('key-a'));
const keyB = ml_dsa44.keygen(seed('key-b'));

// The vault will sign 32-byte operation digests, so the fixtures do too.
const message = keccak_256(utf8('qday-vault fixture message'));
const otherMessage = keccak_256(utf8('qday-vault other message'));

const det = { extraEntropy: false };
const sigA = ml_dsa44.sign(message, keyA.secretKey, det);
const sigB = ml_dsa44.sign(message, keyB.secretKey, det);
const sigACtx = ml_dsa44.sign(message, keyA.secretKey, { ...det, context: utf8('qday') });

// Sanity checks against noble itself before anything is written.
if (!ml_dsa44.verify(sigA, message, keyA.publicKey)) throw new Error('sigA does not verify');
if (ml_dsa44.verify(sigA, otherMessage, keyA.publicKey)) throw new Error('sigA verifies a different message');
if (ml_dsa44.verify(sigB, message, keyA.publicKey)) throw new Error('sigB verifies under key A');

const prepareBlob = (publicKey) =>
  execFileSync('python3', [prepare], { input: Buffer.from(publicKey).toString('hex') }).toString().trim();
const blobA = prepareBlob(keyA.publicKey);
const blobB = prepareBlob(keyB.publicKey);

mkdirSync(outDir, { recursive: true });
writeFileSync(
  join(outDir, 'mldsa44.json'),
  JSON.stringify(
    {
      publicKeyA: hex(keyA.publicKey),
      publicKeyB: hex(keyB.publicKey),
      message: hex(message),
      otherMessage: hex(otherMessage),
      signatureA: hex(sigA),
      signatureB: hex(sigB),
      signatureAWithContext: hex(sigACtx),
    },
    null,
    2,
  ) + '\n',
);
writeFileSync(join(outDir, 'key-a.blob.hex'), blobA + '\n');
writeFileSync(join(outDir, 'key-b.blob.hex'), blobB + '\n');
console.log(`wrote fixtures to ${outDir} (blob ${blobA.replace(/^0x/, '').length / 2} bytes)`);
