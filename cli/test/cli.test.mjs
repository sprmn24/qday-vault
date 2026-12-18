import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes } from '../src/eip712.mjs';
import * as mldsa from '../src/mldsa.mjs';
import * as ecdsa from '../src/ecdsa.mjs';
import { blobAddress, encodeExecute, selector } from '../src/chain.mjs';

const fixtures = JSON.parse(readFileSync(new URL('../../test/fixtures/mldsa44.json', import.meta.url)));
const fixtureBlobA = hexToBytes('0x' + readFileSync(new URL('../../test/fixtures/key-a.blob.hex', import.meta.url), 'utf8').trim());
const seedA = keccak_256(new TextEncoder().encode('qday-vault/test-fixture/key-a'));
const publicKeyA = hexToBytes(fixtures.publicKeyA);

// Vectors computed independently with `cast calldata` and `cast wallet sign --no-hash`.
const EXECUTE_VECTOR = '0x865cc00400000000000000000000000000000000000000000000000000000000deadbeef000000000000000000000000000000000000000000000000000000000000303900000000000000000000000000000000000000000000000000000000000000c0000000000000000000000000000000000000000000000000000000006b49d200000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000001800000000000000000000000000000000000000000000000000000000000000005a9059cbb000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041ababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000046cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd0000000000000000000000000000000000000000000000000000';
const ECDSA_VECTOR = '0x5d1622e1c1b7a7002eb02c9cef96258e25d50a94f9c58278228b49f0ab0688b30b0e63368131647c71d49bc343f836397e72e32f3eccb19ebc63e9f691a1a9ea1b';

test('the public key re-derives from its seed, and not from another', () => {
  assert.ok(mldsa.publicKeyMatchesSeed(seedA, publicKeyA));
  assert.ok(!mldsa.publicKeyMatchesSeed(seedA, hexToBytes(fixtures.publicKeyB)));
});

test('t1 encoding round-trips', () => {
  const t1 = mldsa.decodeT1(publicKeyA);
  assert.equal(t1.length, 1024);
  assert.ok(t1.every((v) => v >= 0 && v < 1024));
  assert.deepEqual(mldsa.encodeT1(publicKeyA.subarray(0, 32), t1), publicKeyA);
});

test('the centred-lift floor accepts KeyGen keys', () => {
  for (const pk of [fixtures.publicKeyA, fixtures.publicKeyB]) {
    const r = mldsa.centredLiftFloor(hexToBytes(pk));
    assert.ok(r.ok, `${r.large}/${r.total}`);
    assert.ok(r.large > 900);
  }
});

test('the centred-lift floor refuses the degenerate keys from SAFETY.md', () => {
  const rho = publicKeyA.subarray(0, 32);
  for (const fill of [0, 1, 3, 1020, 1022, 1023]) {
    const pk = mldsa.encodeT1(rho, new Array(1024).fill(fill));
    assert.ok(!mldsa.centredLiftFloor(pk).ok, `t1 = ${fill}`);
  }
  // The maximal degenerate key is every pkEncode byte 0xff after rho.
  const maximal = new Uint8Array(1312).fill(0xff);
  maximal.set(rho, 0);
  assert.ok(!mldsa.centredLiftFloor(maximal).ok);
});

test('prepare(pk) reproduces the fixture blob', () => {
  assert.deepEqual(mldsa.prepareBlob(publicKeyA), fixtureBlobA);
});

test('ML-DSA-44 signatures verify and are hedged by default', () => {
  const { secretKey, publicKey } = mldsa.keygenFromSeed(seedA);
  const digest = keccak_256(new TextEncoder().encode('digest'));
  const a = mldsa.signDigest(digest, secretKey);
  const b = mldsa.signDigest(digest, secretKey);
  assert.equal(a.length, mldsa.SIGNATURE_SIZE);
  assert.notDeepEqual(a, b);
  assert.deepEqual(mldsa.signDigest(digest, secretKey, { deterministic: true }), mldsa.signDigest(digest, secretKey, { deterministic: true }));
});

test('ECDSA signatures match cast byte for byte', () => {
  const key = new Uint8Array(32);
  key[31] = 7;
  const digest = keccak_256(new TextEncoder().encode('qday'));
  const sig = ecdsa.signDigest(digest, key);
  assert.equal(bytesToHex(sig), ECDSA_VECTOR);
  assert.equal(ecdsa.addressFromPrivateKey(key), '0xd41c057fd1c78805AAC12B0A94a405c0461A6FBb');
  assert.equal(ecdsa.recoverAddress(digest, sig), ecdsa.addressFromPrivateKey(key));
  assert.ok(sig[64] === 27 || sig[64] === 28);
});

test('execute() calldata matches cast byte for byte', () => {
  const calldata = encodeExecute(
    { to: '0x00000000000000000000000000000000DeaDBeef', value: 12345n, data: '0xa9059cbb00', deadline: 1800000000n },
    new Uint8Array(65).fill(0xab),
    new Uint8Array(70).fill(0xcd),
  );
  assert.equal(calldata, EXECUTE_VECTOR);
  assert.equal(selector('execute(address,uint256,bytes,uint256,bytes,bytes)'), EXECUTE_VECTOR.slice(0, 10));
});

test('blob addresses follow the factory CREATE2 rule', () => {
  const a = blobAddress('0xb21681700121d9Eb2c0eeC36430AC9620D149Bab', publicKeyA, fixtureBlobA);
  const b = blobAddress('0xb21681700121d9Eb2c0eeC36430AC9620D149Bab', hexToBytes(fixtures.publicKeyB), fixtureBlobA);
  assert.match(a, /^0x[0-9a-fA-F]{40}$/);
  assert.notEqual(a, b);
});

// ----------------------------------------------------------- command line

import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync as writeFile, statSync, readdirSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const QDAY = new URL('../bin/qday.mjs', import.meta.url).pathname;
function qday(args) {
  try {
    return { code: 0, out: execFileSync('node', [QDAY, ...args], { encoding: 'utf8', stdio: 'pipe' }) };
  } catch (err) {
    return { code: err.status, out: (err.stdout ?? '') + (err.stderr ?? '') };
  }
}

test('keygen writes a private directory with secret files only readable by the owner', () => {
  const dir = join(mkdtempSync(join(tmpdir(), 'qday-')), 'keys');
  assert.equal(qday(['keygen', '--out', dir]).code, 0);
  assert.equal(statSync(dir).mode & 0o777, 0o700);
  assert.equal(statSync(join(dir, 'mldsa.seed')).mode & 0o777, 0o600);
  assert.equal(statSync(join(dir, 'ecdsa.key')).mode & 0o777, 0o600);
  assert.deepEqual(readdirSync(dir).sort(), ['blob.hex', 'ecdsa.key', 'mldsa.pub', 'mldsa.seed', 'public.json']);
  // No temporary directory is left behind.
  assert.deepEqual(readdirSync(join(dir, '..')), ['keys']);
});

test('keygen refuses any existing path, even an empty directory', () => {
  const parent = mkdtempSync(join(tmpdir(), 'qday-'));
  const r = qday(['keygen', '--out', parent]);
  assert.notEqual(r.code, 0);
  assert.match(r.out, /already exists/);
  assert.equal(readdirSync(parent).length, 0);
});

test('a malformed secret file is reported without its contents', () => {
  const dir = join(mkdtempSync(join(tmpdir(), 'qday-')), 'keys');
  assert.equal(qday(['keygen', '--out', dir]).code, 0);
  const broken = mkdtempSync(join(tmpdir(), 'qday-'));
  cpSync(dir, broken, { recursive: true });
  const secret = 'deadbeef'.repeat(8) + 'Z';
  writeFile(join(broken, 'mldsa.seed'), secret + '\n');
  const r = qday(['check-key', '--dir', broken]);
  assert.notEqual(r.code, 0);
  assert.match(r.out, /mldsa\.seed .* is not 32 bytes of hex/);
  assert.ok(!r.out.includes('deadbeef'), 'secret contents leaked into the error');
});

test('owner checks fail closed when key material is missing', () => {
  const dir = join(mkdtempSync(join(tmpdir(), 'qday-')), 'keys');
  assert.equal(qday(['keygen', '--out', dir]).code, 0);
  const partial = mkdtempSync(join(tmpdir(), 'qday-'));
  for (const f of ['mldsa.pub', 'blob.hex', 'public.json']) cpSync(join(dir, f), join(partial, f));
  const r = qday(['check-key', '--dir', partial]);
  assert.notEqual(r.code, 0);
  assert.match(r.out, /mldsa\.seed not found/);
});

test('ECDSA signatures with high s, a bad v or the wrong length are refused', () => {
  const key = new Uint8Array(32);
  key[31] = 7;
  const digest = keccak_256(new TextEncoder().encode('qday'));
  const sig = ecdsa.signDigest(digest, key);
  const n = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const high = Uint8Array.from(sig);
  const s = BigInt('0x' + Buffer.from(sig.subarray(32, 64)).toString('hex'));
  high.set(hexToBytes('0x' + (n - s).toString(16).padStart(64, '0')), 32);
  high[64] = sig[64] === 27 ? 28 : 27;
  assert.equal(ecdsa.recoverAddress(digest, high), ecdsa.addressFromPrivateKey(key));
  assert.throws(() => ecdsa.verifiedSigner(digest, high), /lower half/);
  const badV = Uint8Array.from(sig);
  badV[64] = 1;
  assert.throws(() => ecdsa.verifiedSigner(digest, badV), /v must be 27 or 28/);
  assert.throws(() => ecdsa.verifiedSigner(digest, sig.subarray(0, 64)), /65 bytes/);
  assert.equal(ecdsa.verifiedSigner(digest, sig), ecdsa.addressFromPrivateKey(key));
});

test('sign refuses to overwrite an existing --out file before contacting the node', () => {
  const dir = join(mkdtempSync(join(tmpdir(), 'qday-')), 'keys');
  assert.equal(qday(['keygen', '--out', dir]).code, 0);
  const out = join(dir, 'mldsa.seed');
  const r = qday([
    'sign', '--vault', '0x' + '11'.repeat(20), '--rpc', 'http://127.0.0.1:9', '--dir', dir,
    '--to', '0x' + '22'.repeat(20), '--out', out,
  ]);
  assert.notEqual(r.code, 0);
  assert.match(r.out, /already exists/);
  assert.equal(readFileSync(out, 'utf8').trim().length, 66);
});

test('sign rejects the removed --allow-key-mismatch option', () => {
  const r = qday(['sign', '--allow-key-mismatch']);
  assert.notEqual(r.code, 0);
  assert.match(r.out, /Unknown option/);
});
