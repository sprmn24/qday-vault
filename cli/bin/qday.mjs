#!/usr/bin/env node
// Q-Day Vault command-line tool: key generation, key and vault checks, and
// signing of vault operations. Transactions are sent with your own wallet
// tooling (for example `cast send`); this tool never asks for a funded key.
import { existsSync, lstatSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import * as mldsa from '../src/mldsa.mjs';
import * as ecdsa from '../src/ecdsa.mjs';
import { bytesToHex, executeDigest, hexToBytes, toAddress, toUint256 } from '../src/eip712.mjs';
import { Rpc, blobAddress, constants, encodeExecute, readVault } from '../src/chain.mjs';

const USAGE = `Usage: qday <command> [options]

Every command that talks to a node takes --rpc URL and checks that the node
reports the expected chain (QMS Testnet, ${constants.chainId}, unless --chain-id
says otherwise). The node is trusted for what it reports: use one you trust
and verify a vault independently before funding it.

Commands
  keygen       --out DIR
               Create a new key directory: an ML-DSA-44 key from a private
               random seed and a fresh ECDSA key. DIR must not exist.

  check-key    --dir DIR [--rpc URL]
               Owner check of a key directory: seed binding, centred-lift
               floor, blob equals prepare(pk); with --rpc also the deployed
               blob, byte for byte.
  check-key    --public-key FILE --blob-address ADDR --rpc URL
               Public check without the seed (seed binding is skipped).

  check-vault  --vault ADDR --rpc URL [--dir DIR | --public-key FILE]
               Check that ADDR runs the genuine vault code with the pinned
               verifier and an intact key blob. With --dir (owner) or
               --public-key, also check the key itself and that the vault
               uses exactly it.

  sign         --vault ADDR --rpc URL --dir DIR --to ADDR
               [--value WEI | --value-ether AMOUNT] [--data HEX]
               [--deadline UNIX_TIME | --valid-for SECONDS] [--out FILE]
               [--typed-data | --ecdsa-signature HEX]
               Sign an operation with both keys and print execute() calldata.
               Without ecdsa.key in DIR: run once with --typed-data and a
               fixed --deadline, sign the printed EIP-712 data in your wallet,
               then run again with the same arguments and --ecdsa-signature.

Files in a key directory
  mldsa.seed   SECRET. Never publish or commit it.
  ecdsa.key    secret (published only for the Q-Day Challenge vault)
  mldsa.pub, blob.hex, public.json   public
`;

class UsageError extends Error {}
const usage = (msg) => {
  throw new UsageError(msg);
};

// ------------------------------------------------------------------- files

/** Reads a secret hex file. Errors name the file, never its contents. */
function readSecretHex(path, size, label) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    usage(`${label} not found at ${path}`);
  }
  const hex = text.trim().replace(/^0x/, '');
  if (!new RegExp(`^[0-9a-fA-F]{${size * 2}}$`).test(hex)) usage(`${label} at ${path} is not ${size} bytes of hex`);
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

function readPublicHex(path, label) {
  let text;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    usage(`${label} not found at ${path}`);
  }
  const hex = text.trim().replace(/^0x/, '');
  if (!/^([0-9a-fA-F]{2})+$/.test(hex)) usage(`${label} at ${path} is not hex`);
  return Uint8Array.from(Buffer.from(hex, 'hex'));
}

/** All files of an owner key directory. Missing material is an error. */
function loadOwnerDir(dir, { requireEcdsaKey = true } = {}) {
  const f = (name) => join(dir, name);
  const key = {
    seed: readSecretHex(f('mldsa.seed'), mldsa.SEED_SIZE, 'mldsa.seed'),
    publicKey: readPublicHex(f('mldsa.pub'), 'mldsa.pub'),
    blob: readPublicHex(f('blob.hex'), 'blob.hex'),
    ecdsaKey: undefined,
    public: undefined,
  };
  if (requireEcdsaKey || existsSync(f('ecdsa.key'))) key.ecdsaKey = readSecretHex(f('ecdsa.key'), 32, 'ecdsa.key');
  try {
    key.public = JSON.parse(readFileSync(f('public.json'), 'utf8'));
  } catch {
    usage(`public.json missing or invalid in ${dir}`);
  }
  return key;
}

/** POSIX shell quoting for paths printed in suggested commands. */
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

const bytesEqual = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

// ------------------------------------------------------------------ report

const PASS = 'PASS';
const FAIL = 'FAIL';
const SKIP = 'SKIP';

function report(checks) {
  for (const [status, name, detail] of checks) console.log(`${status}  ${name}${detail ? `  (${detail})` : ''}`);
  const failed = checks.filter(([s]) => s === FAIL).length;
  const skipped = checks.filter(([s]) => s === SKIP).length;
  console.log(`\n${failed ? 'FAILED' : 'OK'}: ${checks.length - failed - skipped} passed, ${failed} failed, ${skipped} skipped`);
  return failed === 0;
}

const check = (ok, name, detail) => [ok ? PASS : FAIL, name, detail];

/** Checks of the key itself. `seed` is undefined in public mode. */
function keyChecks(publicKey, seed, blob) {
  const checks = [check(publicKey.length === mldsa.PUBLIC_KEY_SIZE, 'public key is 1,312 bytes')];
  if (publicKey.length !== mldsa.PUBLIC_KEY_SIZE) return { checks };
  const floor = mldsa.centredLiftFloor(publicKey);
  checks.push(check(floor.ok, 'centred-lift floor', `${floor.large}/${floor.total} coefficients large`));
  checks.push(
    seed
      ? check(mldsa.publicKeyMatchesSeed(seed, publicKey), 'public key re-derives from its KeyGen seed')
      : [SKIP, 'seed binding (needs the seed; only the floor applies)'],
  );
  const prepared = mldsa.prepareBlob(publicKey);
  if (blob) checks.push(check(bytesEqual(blob, prepared), 'blob.hex equals prepare(pk)'));
  return { checks, prepared };
}

// ----------------------------------------------------------------- options

function chainOptions(opts) {
  const rpc = new Rpc(opts.rpc ?? usage('--rpc is required'));
  const chainId = opts['chain-id'] !== undefined ? toUint256(opts['chain-id'], '--chain-id') : BigInt(constants.chainId);
  return { rpc, chainId };
}

function parseEther(amount) {
  const m = /^(\d+)(?:\.(\d{1,18}))?$/.exec(amount ?? '');
  if (!m) usage(`--value-ether: expected a decimal amount, got ${JSON.stringify(amount)}`);
  return BigInt(m[1]) * 10n ** 18n + BigInt((m[2] ?? '').padEnd(18, '0') || '0');
}

const MAX_VALIDITY = 30 * 24 * 3600;

function parseDeadline(opts) {
  if (opts.deadline !== undefined && opts['valid-for'] !== undefined) usage('use --deadline or --valid-for, not both');
  const now = BigInt(Math.floor(Date.now() / 1000));
  if (opts.deadline !== undefined) {
    if (!/^[1-9][0-9]{0,11}$/.test(opts.deadline)) usage('--deadline: expected a unix time in seconds');
    const deadline = BigInt(opts.deadline);
    if (deadline <= now) usage('--deadline is in the past');
    if (deadline > now + BigInt(MAX_VALIDITY)) usage('--deadline is more than 30 days away');
    return deadline;
  }
  const v = opts['valid-for'] ?? '3600';
  if (!/^[1-9][0-9]*$/.test(v) || Number(v) < 60 || Number(v) > MAX_VALIDITY) {
    usage('--valid-for: expected whole seconds between 60 and 2592000');
  }
  return now + BigInt(v);
}

// ---------------------------------------------------------------- commands

async function keygen(opts) {
  const out = resolve(opts.out ?? usage('--out DIR is required'));
  try {
    lstatSync(out);
    usage(`${out} already exists; refusing to touch it`);
  } catch (err) {
    if (err instanceof UsageError) throw err;
  }
  if (!existsSync(dirname(out))) usage(`parent directory ${dirname(out)} does not exist`);

  const seed = crypto.getRandomValues(new Uint8Array(mldsa.SEED_SIZE));
  const { publicKey } = mldsa.keygenFromSeed(seed);
  const ecdsaKey = ecdsa.randomPrivateKey();
  const { checks, prepared } = keyChecks(publicKey, seed);
  if (!report(checks)) usage('generated key failed a check; nothing was written');

  const summary = {
    ecdsaAddress: ecdsa.addressFromPrivateKey(ecdsaKey),
    publicKeyHash: bytesToHex(mldsa.keccak(publicKey)),
    blobCodehash: bytesToHex(mldsa.keccak(prepared)),
    factory: constants.factory,
    blobAddress: blobAddress(constants.factory, publicKey, prepared),
  };

  // Write everything into a private temporary directory next to the target,
  // then move it into place in one step, so a failure leaves nothing behind.
  const tmp = mkdtempSync(join(dirname(out), `.${basename(out)}.tmp-`));
  try {
    const write = (name, text, mode) => writeFileSync(join(tmp, name), text, { mode, flag: 'wx' });
    write('mldsa.seed', bytesToHex(seed) + '\n', 0o600);
    write('ecdsa.key', bytesToHex(ecdsaKey) + '\n', 0o600);
    write('mldsa.pub', bytesToHex(publicKey) + '\n', 0o644);
    write('blob.hex', bytesToHex(prepared) + '\n', 0o644);
    write('public.json', JSON.stringify(summary, null, 2) + '\n', 0o644);
    if (existsSync(out)) usage(`${out} appeared while keys were being written; refusing to replace it`);
    renameSync(tmp, out);
  } catch (err) {
    rmSync(tmp, { recursive: true, force: true });
    throw err;
  }

  console.log(`\nWrote ${out}. mldsa.seed is secret: back it up offline and never publish or commit it.`);
  console.log(JSON.stringify(summary, null, 2));
  console.log(`\nNext, with your own funded account:
  cast send ${summary.factory} 'registerKey(bytes,bytes)' "$(cat ${shq(join(out, 'mldsa.pub'))})" "$(cat ${shq(join(out, 'blob.hex'))})" --rpc-url <url> --account <name>
  cast send ${summary.factory} 'createVault(address,address,bytes32,bytes32)' ${summary.ecdsaAddress} ${summary.blobAddress} ${summary.blobCodehash} <salt> --rpc-url <url> --account <name>`);
}

async function checkKey(opts) {
  let publicKey, seed, blob, address;
  if (opts.dir) {
    if (opts['public-key'] || opts['blob-address']) usage('use --dir, or --public-key with --blob-address, not both');
    ({ publicKey, seed, blob } = loadOwnerDir(opts.dir, { requireEcdsaKey: false }));
    address = JSON.parse(readFileSync(join(opts.dir, 'public.json'), 'utf8')).blobAddress;
  } else {
    publicKey = readPublicHex(opts['public-key'] ?? usage('--dir or --public-key is required'), 'public key');
    address = opts['blob-address'] ?? usage('--blob-address is required with --public-key');
    if (!opts.rpc) usage('--rpc is required with --public-key');
  }
  const { checks, prepared } = keyChecks(publicKey, seed, blob);
  if (opts.rpc && prepared) {
    const { rpc, chainId } = chainOptions(opts);
    await rpc.requireChainId(chainId);
    toAddress(address, 'blob address');
    const onChain = await rpc.code(address);
    checks.push(
      check(bytesEqual(onChain, prepared), `deployed blob at ${address} equals prepare(pk)`, onChain.length ? undefined : 'no code'),
    );
  }
  if (!report(checks)) process.exitCode = 1;
}

async function checkVault(opts) {
  const { rpc, chainId } = chainOptions(opts);
  const vault = opts.vault ?? usage('--vault is required');
  toAddress(vault, '--vault');
  if (opts.dir && opts['public-key']) usage('use --dir or --public-key, not both');
  await rpc.requireChainId(chainId);
  const state = await readVault(rpc, vault, await rpc.pinBlock());

  const checks = [
    check(state.codehash === constants.vaultCodehash, 'vault runs the genuine Q-Day Vault code'),
    check(state.verifierCodehash === constants.verifierCodehash, `pinned verifier ${constants.verifier} is in place`),
    check(bytesToHex(mldsa.keccak(state.blobCode)) === state.pkBlobCodehash, 'key blob matches the hash the vault committed to'),
  ];

  if (opts.dir || opts['public-key']) {
    const key = opts.dir ? loadOwnerDir(opts.dir) : { publicKey: readPublicHex(opts['public-key'], 'public key') };
    const { checks: kc, prepared } = keyChecks(key.publicKey, key.seed, key.blob);
    checks.push(...kc);
    if (prepared) checks.push(check(bytesEqual(state.blobCode, prepared), "vault's key blob equals prepare(pk) byte for byte"));
    if (key.ecdsaKey) {
      checks.push(check(ecdsa.addressFromPrivateKey(key.ecdsaKey) === state.ecdsaSigner, 'vault uses this ECDSA key'));
    }
  } else {
    checks.push([SKIP, 'key checks (pass --public-key FILE, or --dir DIR as the owner)']);
  }

  console.log(`vault       ${state.vault}`);
  console.log(`chain id    ${chainId}`);
  console.log(`block       ${BigInt(state.block)}`);
  console.log(`balance     ${state.balance} wei`);
  console.log(`ecdsaSigner ${state.ecdsaSigner}`);
  console.log(`pkBlob      ${state.pkBlob}`);
  console.log(`nonce       ${state.nonce}`);
  console.log(`keyEpoch    ${state.keyEpoch}\n`);
  const ok = report(checks);
  console.log('Not checkable on-chain: token allowances granted by earlier operations survive key changes.');
  if (!ok) process.exitCode = 1;
}

async function sign(opts) {
  const { rpc, chainId } = chainOptions(opts);
  const vault = opts.vault ?? usage('--vault is required');
  toAddress(vault, '--vault');
  const key = loadOwnerDir(opts.dir ?? usage('--dir is required'), { requireEcdsaKey: false });
  if (opts.value !== undefined && opts['value-ether'] !== undefined) usage('use --value or --value-ether, not both');
  if (opts['typed-data'] && opts['ecdsa-signature']) usage('use --typed-data or --ecdsa-signature, not both');
  if ((opts['typed-data'] || opts['ecdsa-signature']) && opts.deadline === undefined) {
    usage('--typed-data and --ecdsa-signature need a fixed --deadline, so both runs sign the same digest');
  }
  if (opts.out && existsSync(opts.out)) usage(`${opts.out} already exists; refusing to overwrite it`);

  const op = {
    to: opts.to ?? usage('--to is required'),
    value: opts['value-ether'] !== undefined ? parseEther(opts['value-ether']) : toUint256(opts.value ?? '0', 'value'),
    data: opts.data ?? '0x',
  };
  toAddress(op.to, 'to');
  hexToBytes(op.data);
  const deadline = parseDeadline(opts);

  await rpc.requireChainId(chainId);
  const state = await readVault(rpc, vault, await rpc.pinBlock());
  if (state.codehash !== constants.vaultCodehash) usage('target is not a genuine Q-Day Vault');
  if (state.verifierCodehash !== constants.verifierCodehash) usage('pinned verifier is missing or has unexpected code');
  if (bytesToHex(mldsa.keccak(state.blobCode)) !== state.pkBlobCodehash) usage('vault key blob does not match its committed hash');

  const { secretKey, publicKey } = mldsa.keygenFromSeed(key.seed);
  if (!bytesEqual(publicKey, key.publicKey)) usage('mldsa.pub does not match mldsa.seed');
  if (!bytesEqual(state.blobCode, mldsa.prepareBlob(publicKey))) usage('this ML-DSA-44 key is not the vault key');

  const message = { to: op.to, value: op.value, data: op.data, nonce: state.nonce, deadline, keyEpoch: state.keyEpoch };
  const digest = executeDigest({ chainId, vault, ...message });

  if (opts['typed-data']) {
    console.log(JSON.stringify(typedData(chainId, vault, message), null, 2));
    console.error(`\ndigest ${bytesToHex(digest)}
Sign this EIP-712 data with ${state.ecdsaSigner}, then run the same command again with
--ecdsa-signature <signature> instead of --typed-data.`);
    return;
  }

  // The ECDSA half is checked completely before any ML-DSA-44 signature exists.
  let ecdsaSignature;
  if (opts['ecdsa-signature']) {
    ecdsaSignature = hexToBytes(opts['ecdsa-signature']);
  } else if (key.ecdsaKey) {
    ecdsaSignature = ecdsa.signDigest(digest, key.ecdsaKey);
  } else {
    usage('no ecdsa.key in the key directory; use --typed-data, then --ecdsa-signature');
  }
  const signer = ecdsa.verifiedSigner(digest, ecdsaSignature);
  if (signer !== state.ecdsaSigner) usage(`ECDSA signature is from ${signer}, but the vault requires ${state.ecdsaSigner}`);

  const mldsaSignature = mldsa.signDigest(digest, secretKey);
  if (!ml_dsa44.verify(mldsaSignature, digest, publicKey)) usage('ML-DSA-44 self-check failed');

  const calldata = encodeExecute({ ...op, deadline }, ecdsaSignature, mldsaSignature);
  if (opts.out) writeFileSync(opts.out, calldata + '\n', { mode: 0o600, flag: 'wx' });
  console.log(
    JSON.stringify(
      {
        vault: state.vault,
        chainId: chainId.toString(),
        block: BigInt(state.block).toString(),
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
      },
      null,
      2,
    ),
  );
  console.error(`\nSend it with your own funded account:
  cast send ${state.vault} ${opts.out ? `"$(cat ${shq(opts.out)})"` : '<calldata>'} --rpc-url <url> --account <name>`);
}

/** EIP-712 typed data for wallets (eth_signTypedData_v4). */
function typedData(chainId, vault, m) {
  return {
    types: {
      EIP712Domain: [
        { name: 'name', type: 'string' },
        { name: 'version', type: 'string' },
        { name: 'chainId', type: 'uint256' },
        { name: 'verifyingContract', type: 'address' },
      ],
      Execute: [
        { name: 'to', type: 'address' },
        { name: 'value', type: 'uint256' },
        { name: 'data', type: 'bytes' },
        { name: 'nonce', type: 'uint256' },
        { name: 'deadline', type: 'uint256' },
        { name: 'keyEpoch', type: 'uint256' },
      ],
    },
    primaryType: 'Execute',
    domain: { name: 'QDayVault', version: '1', chainId: chainId.toString(), verifyingContract: vault },
    message: {
      to: m.to,
      value: m.value.toString(),
      data: m.data,
      nonce: m.nonce.toString(),
      deadline: m.deadline.toString(),
      keyEpoch: m.keyEpoch.toString(),
    },
  };
}

// -------------------------------------------------------------------- main

const commands = { keygen, 'check-key': checkKey, 'check-vault': checkVault, sign };

const [command, ...rest] = process.argv.slice(2);
if (!commands[command]) {
  console.log(USAGE);
  process.exit(command && command !== '--help' && command !== 'help' ? 1 : 0);
}
try {
  const { values: opts } = parseArgs({
    args: rest,
    options: {
      out: { type: 'string' },
      dir: { type: 'string' },
      rpc: { type: 'string' },
      'chain-id': { type: 'string' },
      vault: { type: 'string' },
      to: { type: 'string' },
      value: { type: 'string' },
      'value-ether': { type: 'string' },
      data: { type: 'string' },
      deadline: { type: 'string' },
      'valid-for': { type: 'string' },
      'public-key': { type: 'string' },
      'blob-address': { type: 'string' },
      'ecdsa-signature': { type: 'string' },
      'typed-data': { type: 'boolean' },
    },
  });
  await commands[command](opts);
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exit(1);
}
