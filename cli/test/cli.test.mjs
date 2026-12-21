import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { keccak_256 } from '@noble/hashes/sha3.js';
import { bytesToHex, hexToBytes, toAddress } from '../src/eip712.mjs';
import * as mldsa from '../src/mldsa.mjs';
import * as ecdsa from '../src/ecdsa.mjs';
import { Rpc, blobAddress, encodeExecute, selector } from '../src/chain.mjs';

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

test('the centred-lift floor refuses mixed keys from the small window and holds its 512 boundary', () => {
  const rho = publicKeyA.subarray(0, 32);
  const small = [...Array(12).keys(), ...Array.from({ length: 12 }, (_, i) => 1012 + i)];
  const large = 512;
  for (const v of small) {
    assert.ok(!mldsa.centredLiftFloor(mldsa.encodeT1(rho, new Array(1024).fill(v))).ok, `t1 = ${v}`);
  }
  // Every coefficient drawn from the small window, in a repeating mix.
  const mixed = Array.from({ length: 1024 }, (_, i) => small[(i * 7) % small.length]);
  assert.equal(mldsa.centredLiftFloor(mldsa.encodeT1(rho, mixed)).large, 0);
  // Exactly at the floor: 512 large coefficients pass, 511 do not.
  const withLarge = (n) => Array.from({ length: 1024 }, (_, i) => (i < n ? large : small[i % small.length]));
  assert.deepEqual(mldsa.centredLiftFloor(mldsa.encodeT1(rho, withLarge(512))), { large: 512, total: 1024, ok: true });
  assert.deepEqual(mldsa.centredLiftFloor(mldsa.encodeT1(rho, withLarge(511))), { large: 511, total: 1024, ok: false });
});

test('addresses: mixed case must be a valid EIP-55 checksum', () => {
  const good = '0x6276BC8DfCBF346771A86241d3A83B6c5C104D44';
  assert.equal(toAddress(good), BigInt(good));
  assert.equal(toAddress(good.toLowerCase()), BigInt(good));
  assert.equal(toAddress('0x' + good.slice(2).toUpperCase()), BigInt(good));
  assert.throws(() => toAddress('0x6276BC8DfCBF346771A86241d3A83B6c5C104D45'), /EIP-55/);
  assert.throws(() => toAddress('0x6276bC8DfCBF346771A86241d3A83B6c5C104D44'), /EIP-55/);
});

test('plain http is refused for a remote node', () => {
  for (const url of ['http://127.0.0.1:8545', 'http://localhost:8545', 'http://[::1]:8545', 'https://rpc.testnet.qms.finance']) {
    assert.doesNotThrow(() => new Rpc(url), url);
  }
  for (const url of ['http://rpc.testnet.qms.finance', 'http://10.0.0.5:8545', 'ws://127.0.0.1:8545', 'file:///etc/passwd', '']) {
    assert.throws(() => new Rpc(url), undefined, url);
  }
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
import { createServer } from 'node:http';
import { mkdtempSync, rmSync, writeFileSync as writeFile, statSync, readdirSync, cpSync } from 'node:fs';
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

/** A fresh key directory, with public.json passed through `edit` and the named files removed. */
function keyDir({ edit, without = [] } = {}) {
  const dir = join(mkdtempSync(join(tmpdir(), 'qday-')), 'keys');
  assert.equal(qday(['keygen', '--out', dir]).code, 0);
  if (edit) {
    const file = join(dir, 'public.json');
    writeFile(file, JSON.stringify(edit(JSON.parse(readFileSync(file, 'utf8')))));
  }
  for (const f of without) rmSync(join(dir, f));
  return dir;
}

test('check-key compares every value in public.json with the key files', () => {
  assert.equal(qday(['check-key', '--dir', keyDir()]).code, 0);
  const other = '0x6276BC8DfCBF346771A86241d3A83B6c5C104D44';
  const stale = {
    ecdsaAddress: other, blobAddress: other, factory: other,
    publicKeyHash: '0x' + '11'.repeat(32), blobCodehash: '0x' + '11'.repeat(32),
  };
  for (const [name, value] of Object.entries(stale)) {
    const r = qday(['check-key', '--dir', keyDir({ edit: (p) => ({ ...p, [name]: value }) })]);
    assert.equal(r.code, 1, name);
    assert.match(r.out, new RegExp(`FAIL  public\\.json ${name}`), name);
  }
  // A missing value is a failure too.
  assert.equal(qday(['check-key', '--dir', keyDir({ edit: ({ blobCodehash, ...p }) => p })]).code, 1);
});

test('a key directory without ecdsa.key must name a valid signer', () => {
  const without = ['ecdsa.key'];
  const ok = qday(['check-key', '--dir', keyDir({ without })]);
  assert.equal(ok.code, 0);
  assert.match(ok.out, /SKIP  control of the ECDSA address/);
  const bad = [
    [() => null, /not a JSON object/],
    [() => [], /not a JSON object/],
    [({ ecdsaAddress, ...p }) => p, /ecdsaAddress/],
    [(p) => ({ ...p, ecdsaAddress: '0x' + '00'.repeat(20) }), /zero address/],
  ];
  for (const [edit, pattern] of bad) {
    const r = qday(['check-key', '--dir', keyDir({ edit, without })]);
    assert.notEqual(r.code, 0);
    assert.match(r.out, pattern);
  }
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

test('a command refuses options it does not use', () => {
  const vault = ['--vault', '0x6276BC8DfCBF346771A86241d3A83B6c5C104D44', '--rpc', 'http://127.0.0.1:9'];
  for (const args of [
    ['sign', ...vault, '--salt', '0x' + '11'.repeat(32)],
    ['check-vault', ...vault, '--key-epoch', '0'],
    ['check-vault', ...vault, '--nonce', '0'],
    ['check-deployment', ...vault],
    ['check-key', '--dir', 'x', '--ecdsa-address', '0x6276BC8DfCBF346771A86241d3A83B6c5C104D44'],
    ['keygen', '--dir', 'x'],
  ]) {
    const r = qday(args);
    assert.notEqual(r.code, 0, args.join(' '));
    assert.match(r.out, /Unknown option/, args.join(' '));
  }
});

/** Runs `use(url)` against a local HTTP server. */
async function withServer(handler, use) {
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (d) => (body += d));
    req.on('end', () => handler(res, body && JSON.parse(body)));
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  try {
    await use(`http://127.0.0.1:${server.address().port}`);
  } finally {
    server.closeAllConnections();
    server.close();
  }
}
const reply = (res, id, result) => res.end(JSON.stringify({ jsonrpc: '2.0', id, result }));

test('a node that redirects is refused', async () => {
  let reached = false;
  await withServer(
    (res, req) => ((reached = true), reply(res, req.id, '0x1')),
    (target) =>
      withServer(
        (res) => res.writeHead(307, { location: target }).end(),
        async (url) => await assert.rejects(new Rpc(url).chainId()),
      ),
  );
  assert.equal(reached, false);
});

test('reads at a pinned block name it by hash and never fall back to another block', async () => {
  const hash = '0x' + 'ab'.repeat(32);
  const seen = [];
  await withServer(
    (res, { id, method, params }) => {
      if (method === 'eth_getBlockByNumber') return reply(res, id, { number: '0x10', hash });
      seen.push(params.at(-1));
      if (seen.length === 1) return reply(res, id, '0x00');
      res.end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message: 'header not found' } }));
    },
    async (url) => {
      const rpc = new Rpc(url);
      const block = await rpc.pinBlock();
      assert.equal(block.number, 16n);
      await rpc.code('0x' + '11'.repeat(20), block);
      await assert.rejects(rpc.code('0x' + '11'.repeat(20), block), /header not found .*EIP-1898/);
    },
  );
  assert.deepEqual(seen, Array(2).fill({ blockHash: hash, requireCanonical: true }));
});

test('check-vault and sign validate new options before contacting the node', () => {
  // Port 9 (discard) has no node: every case below must fail on its arguments first.
  const base = ['--vault', '0x6276BC8DfCBF346771A86241d3A83B6c5C104D44', '--rpc', 'http://127.0.0.1:9'];
  const cases = [
    [['check-vault', ...base, '--ecdsa-address', '0x6276BC8DfCBF346771A86241d3A83B6c5C104D44'], /needs --public-key/],
    [['check-vault', ...base, '--public-key', 'x', '--ecdsa-address', '0x6276bC8DfCBF346771A86241d3A83B6c5C104D44'], /EIP-55/],
    [['check-vault', ...base, '--salt', '0x1234'], /--salt/],
    [['check-vault', '--vault', '0x6276BC8DfCBF346771A86241d3A83B6c5C104D44', '--rpc', 'http://rpc.testnet.qms.finance'], /plain http/],
  ];
  for (const [args, pattern] of cases) {
    const r = qday(args);
    assert.notEqual(r.code, 0, args.join(' '));
    assert.match(r.out, pattern, args.join(' '));
    assert.doesNotMatch(r.out, /ECONNREFUSED|fetch failed/, args.join(' '));
  }
});
