#!/usr/bin/env node
// Q-Day Vault command-line tool: key generation, key and vault checks, and
// signing of vault operations. Transactions are sent with your own wallet
// tooling (for example `cast send`); this tool never asks for a funded key.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import * as mldsa from '../src/mldsa.mjs';
import * as ecdsa from '../src/ecdsa.mjs';
import { bytesToHex, executeDigest, hexToBytes, toAddress, toUint256 } from '../src/eip712.mjs';
import { Rpc, blobAddress, constants, encodeExecute, readVault } from '../src/chain.mjs';

const USAGE = `Usage: qday <command> [options]

Commands
  keygen       --out DIR [--factory ADDR]
               Create a new key pair in DIR: an ML-DSA-44 key from a private
               random seed and a fresh ECDSA key. Runs every key check and
               prepares the on-chain key blob.

  check-key    --dir DIR [--rpc URL]
  check-key    --public-key FILE --blob-address ADDR --rpc URL
               Check a key: seed binding (when the seed is available), the
               centred-lift floor, and that the blob equals prepare(pk). With
               --rpc, compare the deployed blob byte for byte.

  check-vault  --vault ADDR --rpc URL [--dir DIR | --public-key FILE]
               Check that ADDR is a genuine Q-Day Vault using the pinned
               verifier, and that its key blob is intact. With a key, check
               that the vault uses exactly that key.

  sign         --vault ADDR --rpc URL --dir DIR --to ADDR
               [--value WEI | --value-ether AMOUNT] [--data HEX]
               [--valid-for SECONDS] [--out FILE] [--ecdsa-signature HEX]
               Sign an operation with both keys and print the execute()
               calldata. Refuses if DIR's keys are not the vault's keys.
`;

const fail = (msg) => {
  console.error(`error: ${msg}`);
  process.exit(1);
};
const readHexFile = (path) => hexToBytes('0x' + readFileSync(path, 'utf8').trim().replace(/^0x/, ''));
const writeSecret = (path, hex) => writeFileSync(path, hex + '\n', { mode: 0o600, flag: 'wx' });
const writePublic = (path, text) => writeFileSync(path, text, { flag: 'wx' });

function report(checks) {
  let ok = true;
  for (const [name, passed, detail] of checks) {
    console.log(`${passed ? 'PASS' : 'FAIL'}  ${name}${detail ? `  (${detail})` : ''}`);
    ok &&= passed;
  }
  return ok;
}

function loadKeyDir(dir) {
  const path = (f) => join(dir, f);
  if (!existsSync(path('mldsa.pub'))) fail(`${dir} has no mldsa.pub; create keys with: qday keygen --out ${dir}`);
  return {
    publicKey: readHexFile(path('mldsa.pub')),
    seed: existsSync(path('mldsa.seed')) ? readHexFile(path('mldsa.seed')) : undefined,
    ecdsaKey: existsSync(path('ecdsa.key')) ? readHexFile(path('ecdsa.key')) : undefined,
    blob: existsSync(path('blob.hex')) ? readHexFile(path('blob.hex')) : undefined,
  };
}

function keyChecks(publicKey, seed, blob) {
  const floor = mldsa.centredLiftFloor(publicKey);
  const prepared = mldsa.prepareBlob(publicKey);
  const checks = [
    ['public key is 1,312 bytes', publicKey.length === mldsa.PUBLIC_KEY_SIZE],
    ['centred-lift floor', floor.ok, `${floor.large}/${floor.total} coefficients large`],
  ];
  if (seed) checks.push(['public key re-derives from the KeyGen seed', mldsa.publicKeyMatchesSeed(seed, publicKey)]);
  else checks.push(['seed binding not checked (no seed available; only the floor applies)', true]);
  if (blob) checks.push(['blob file equals prepare(pk)', Buffer.compare(Buffer.from(blob), Buffer.from(prepared)) === 0]);
  return { checks, prepared };
}

async function keygen(opts) {
  const dir = opts.out ?? fail('--out DIR is required');
  if (existsSync(dir) && readdirSync(dir).length > 0) fail(`${dir} is not empty; refusing to overwrite keys`);
  const factory = opts.factory ?? constants.factory;
  toAddress(factory, 'factory');

  const seed = crypto.getRandomValues(new Uint8Array(mldsa.SEED_SIZE));
  const { publicKey } = mldsa.keygenFromSeed(seed);
  const ecdsaKey = ecdsa.randomPrivateKey();
  const { checks, prepared } = keyChecks(publicKey, seed);
  if (!report(checks)) fail('generated key failed a check; nothing was written');

  const summary = {
    ecdsaAddress: ecdsa.addressFromPrivateKey(ecdsaKey),
    publicKeyHash: bytesToHex(mldsa.keccak(publicKey)),
    blobCodehash: bytesToHex(mldsa.keccak(prepared)),
    factory,
    blobAddress: blobAddress(factory, publicKey, prepared),
  };
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  writeSecret(join(dir, 'mldsa.seed'), bytesToHex(seed));
  writeSecret(join(dir, 'ecdsa.key'), bytesToHex(ecdsaKey));
  writePublic(join(dir, 'mldsa.pub'), bytesToHex(publicKey) + '\n');
  writePublic(join(dir, 'blob.hex'), bytesToHex(prepared) + '\n');
  writePublic(join(dir, 'public.json'), JSON.stringify(summary, null, 2) + '\n');

  console.log(`\nWrote keys to ${dir}. mldsa.seed and ecdsa.key are secret; back them up and never share them.`);
  console.log(JSON.stringify(summary, null, 2));
  console.log(`\nNext, with your own funded account:
  cast send ${factory} "registerKey(bytes,bytes)" $(cat ${join(dir, 'mldsa.pub')}) $(cat ${join(dir, 'blob.hex')}) --rpc-url <url> --account <name>
  cast send ${factory} "createVault(address,address,bytes32,bytes32)" ${summary.ecdsaAddress} ${summary.blobAddress} ${summary.blobCodehash} <salt> --rpc-url <url> --account <name>`);
}

async function checkKey(opts) {
  let publicKey, seed, blob, address;
  if (opts.dir) {
    ({ publicKey, seed, blob } = loadKeyDir(opts.dir));
    address = JSON.parse(readFileSync(join(opts.dir, 'public.json'), 'utf8')).blobAddress;
  } else {
    publicKey = readHexFile(opts['public-key'] ?? fail('--dir or --public-key is required'));
    address = opts['blob-address'] ?? fail('--blob-address is required with --public-key');
    if (!opts.rpc) fail('--rpc is required with --public-key');
  }
  const { checks, prepared } = keyChecks(publicKey, seed, blob);
  if (opts.rpc) {
    const onChain = await new Rpc(opts.rpc).code(address);
    checks.push([
      `blob at ${address} equals prepare(pk) byte for byte`,
      Buffer.compare(Buffer.from(onChain), Buffer.from(prepared)) === 0,
      onChain.length === 0 ? 'no code deployed' : undefined,
    ]);
  }
  if (!report(checks)) process.exit(1);
}

async function checkVault(opts) {
  const rpc = new Rpc(opts.rpc ?? fail('--rpc is required'));
  const vault = opts.vault ?? fail('--vault is required');
  const state = await readVault(rpc, vault);
  const [verifierHash, blobHash] = await Promise.all([rpc.codehash(constants.verifier), rpc.codehash(state.pkBlob)]);

  const checks = [
    ['vault code is the genuine Q-Day Vault', state.codehash === constants.vaultCodehash],
    [`verifier at ${constants.verifier} has the pinned code`, verifierHash === constants.verifierCodehash],
    ['key blob code matches the hash the vault committed to', blobHash === state.pkBlobCodehash],
  ];

  if (opts.dir || opts['public-key']) {
    const key = opts.dir ? loadKeyDir(opts.dir) : { publicKey: readHexFile(opts['public-key']) };
    const { checks: kc, prepared } = keyChecks(key.publicKey, key.seed, key.blob);
    checks.push(...kc);
    checks.push(['vault uses exactly this ML-DSA-44 key', bytesToHex(mldsa.keccak(prepared)) === state.pkBlobCodehash]);
    if (key.ecdsaKey) {
      checks.push(['vault uses this ECDSA key', ecdsa.addressFromPrivateKey(key.ecdsaKey) === state.ecdsaSigner]);
    }
  }

  console.log(`vault       ${state.vault}`);
  console.log(`chain id    ${state.chainId}`);
  console.log(`balance     ${state.balance} wei`);
  console.log(`ecdsaSigner ${state.ecdsaSigner}`);
  console.log(`pkBlob      ${state.pkBlob}`);
  console.log(`nonce       ${state.nonce}`);
  console.log(`keyEpoch    ${state.keyEpoch}\n`);
  const ok = report(checks);
  console.log('\nNot checkable on-chain: token allowances granted by earlier operations survive key changes.');
  if (!ok) process.exit(1);
}

function parseEther(amount) {
  const m = /^(\d+)(?:\.(\d{1,18}))?$/.exec(amount ?? '');
  if (!m) throw new TypeError(`--value-ether: expected a decimal amount, got ${JSON.stringify(amount)}`);
  return BigInt(m[1]) * 10n ** 18n + BigInt((m[2] ?? '').padEnd(18, '0') || '0');
}

async function sign(opts) {
  const rpc = new Rpc(opts.rpc ?? fail('--rpc is required'));
  const vault = opts.vault ?? fail('--vault is required');
  const key = loadKeyDir(opts.dir ?? fail('--dir is required'));
  if (!key.seed) fail(`${opts.dir} has no mldsa.seed; cannot sign`);
  if (opts.value !== undefined && opts['value-ether'] !== undefined) fail('use --value or --value-ether, not both');

  const op = {
    to: opts.to ?? fail('--to is required'),
    value: opts['value-ether'] !== undefined ? parseEther(opts['value-ether']) : toUint256(opts.value ?? '0', 'value'),
    data: opts.data ?? '0x',
  };
  toAddress(op.to, 'to');
  hexToBytes(op.data);

  const state = await readVault(rpc, vault);
  const [verifierHash, blobHash] = await Promise.all([rpc.codehash(constants.verifier), rpc.codehash(state.pkBlob)]);
  if (state.codehash !== constants.vaultCodehash) fail('target is not a genuine Q-Day Vault');
  if (verifierHash !== constants.verifierCodehash) fail('pinned verifier is missing or has unexpected code');
  if (blobHash !== state.pkBlobCodehash) fail('vault key blob does not match its committed hash');

  const { secretKey, publicKey } = mldsa.keygenFromSeed(key.seed);
  const keyMatches = bytesToHex(mldsa.keccak(mldsa.prepareBlob(publicKey))) === state.pkBlobCodehash;
  if (!keyMatches && !opts['allow-key-mismatch']) fail('this ML-DSA-44 key is not the vault key');

  const deadline = BigInt(Math.floor(Date.now() / 1000) + Number(opts['valid-for'] ?? 3600));
  const digest = executeDigest({
    chainId: state.chainId,
    vault,
    ...op,
    nonce: state.nonce,
    deadline,
    keyEpoch: state.keyEpoch,
  });

  const mldsaSignature = mldsa.signDigest(digest, secretKey);
  if (!ml_dsa44.verify(mldsaSignature, digest, publicKey)) fail('ML-DSA-44 self-check failed');

  let ecdsaSignature;
  if (opts['ecdsa-signature']) {
    ecdsaSignature = hexToBytes(opts['ecdsa-signature']);
  } else if (key.ecdsaKey) {
    ecdsaSignature = ecdsa.signDigest(digest, key.ecdsaKey);
  } else {
    fail(`${opts.dir} has no ecdsa.key; pass --ecdsa-signature for digest ${bytesToHex(digest)}`);
  }
  const signer = ecdsa.recoverAddress(digest, ecdsaSignature);
  if (signer !== state.ecdsaSigner && !opts['allow-key-mismatch']) {
    fail(`ECDSA signature is from ${signer}, but the vault requires ${state.ecdsaSigner}`);
  }

  const calldata = encodeExecute({ ...op, deadline }, ecdsaSignature, mldsaSignature);
  const result = {
    vault: state.vault,
    chainId: state.chainId.toString(),
    nonce: state.nonce.toString(),
    keyEpoch: state.keyEpoch.toString(),
    to: op.to,
    value: op.value.toString(),
    data: op.data,
    deadline: deadline.toString(),
    digest: bytesToHex(digest),
    ecdsaSignature: bytesToHex(ecdsaSignature),
    mldsaSignature: bytesToHex(mldsaSignature),
    calldata,
  };
  if (opts.out) writeFileSync(opts.out, calldata + '\n');
  console.log(JSON.stringify(result, null, 2));
  console.error(`\nSend it with your own funded account:
  cast send ${state.vault} ${opts.out ? `$(cat ${opts.out})` : '<calldata>'} --rpc-url <url> --account <name>`);
}

const commands = { keygen, 'check-key': checkKey, 'check-vault': checkVault, sign };

const [command, ...rest] = process.argv.slice(2);
if (!commands[command]) {
  console.log(USAGE);
  process.exit(command && command !== '--help' && command !== 'help' ? 1 : 0);
}
let opts;
try {
  ({ values: opts } = parseArgs({
    args: rest,
    options: {
      out: { type: 'string' },
      dir: { type: 'string' },
      factory: { type: 'string' },
      rpc: { type: 'string' },
      vault: { type: 'string' },
      to: { type: 'string' },
      value: { type: 'string' },
      'value-ether': { type: 'string' },
      data: { type: 'string' },
      'valid-for': { type: 'string' },
      'public-key': { type: 'string' },
      'blob-address': { type: 'string' },
      'ecdsa-signature': { type: 'string' },
      'allow-key-mismatch': { type: 'boolean' },
    },
  }));
} catch (err) {
  fail(err.message);
}
try {
  await commands[command](opts);
} catch (err) {
  fail(err.message);
}
