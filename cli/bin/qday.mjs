#!/usr/bin/env node
// Q-Day Vault command-line tool: key generation, key and vault checks, and
// signing of vault operations. Transactions are sent with your own wallet
// tooling (for example `cast send`); this tool never asks for a funded key.
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import * as mldsa from '../src/mldsa.mjs';
import * as ecdsa from '../src/ecdsa.mjs';
import { acceptKeysDigest, bytesToHex, executeDigest, hexToBytes, toAddress, toUint256 } from '../src/eip712.mjs';
import { Rpc, blobAddress, constants, encodeExecute, predictVault, readVault, selector } from '../src/chain.mjs';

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
               floor, blob equals prepare(pk), public.json matches the keys;
               with --rpc also the deployed blob, byte for byte.
  check-key    --public-key FILE --blob-address ADDR --rpc URL
               Public check without the seed (seed binding is skipped).

  check-vault  --vault ADDR --rpc URL [--dir DIR | --public-key FILE
               [--ecdsa-address ADDR]] [--salt BYTES32]
               Check that ADDR runs the genuine vault code with the pinned
               verifier, a non-zero ECDSA signer and an intact key blob.
               With --dir (owner) or --public-key, also check the key itself
               and that the vault uses exactly it; --ecdsa-address compares
               the ECDSA signer in public mode. With --salt, also check that
               the pinned factory created the vault with these keys. This
               fails after a key rotation: the creation keys are gone.

  check-deployment --rpc URL
               Check the CREATE2 deployer, Keccak helper, verifier and factory
               on the chain against the pinned code hashes.

  sign         --vault ADDR --rpc URL --dir DIR --to ADDR
               [--value WEI | --value-ether AMOUNT] [--data HEX]
               [--deadline UNIX_TIME | --valid-for SECONDS] [--out FILE]
               [--typed-data | --ecdsa-signature HEX]
               [--nonce N] [--key-epoch N]
               [--new-dir DIR [--new-typed-data | --new-ecdsa-signature HEX]]
               Sign an operation with both keys and print execute() calldata.
               Without ecdsa.key in DIR: run once with --typed-data and a
               fixed --deadline, sign the printed EIP-712 data in your wallet,
               then run again with the same arguments and --ecdsa-signature.
               --nonce and --key-epoch refuse to sign unless the node reports
               exactly these values. A key rotation (rotateKeys on the vault
               itself) is only signed with --new-dir: the new key directory
               must pass every owner check and match the calldata exactly.
               If it has no ecdsa.key, the new wallet must first prove that it
               controls the new address: run with --new-typed-data, sign the
               printed data in the new wallet, then pass --new-ecdsa-signature.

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
  if (key.public === null || typeof key.public !== 'object' || Array.isArray(key.public)) {
    usage(`public.json in ${dir} is not a JSON object`);
  }
  key.ecdsaAddress = toChecksum(key.public.ecdsaAddress, 'public.json ecdsaAddress');
  if (key.ecdsaAddress === ZERO_ADDRESS) usage(`public.json in ${dir} names the zero address as ECDSA signer`);
  return key;
}

/** The public values that belong to an ML-DSA-44 key, as keygen writes them. */
function keySummary(ecdsaAddress, publicKey, prepared) {
  return {
    ecdsaAddress,
    publicKeyHash: bytesToHex(mldsa.keccak(publicKey)),
    blobCodehash: bytesToHex(mldsa.keccak(prepared)),
    factory: constants.factory,
    blobAddress: blobAddress(constants.factory, publicKey, prepared),
  };
}

/**
 * public.json is what the deployment commands are built from, so every value
 * in it must be the one the key files give. Without ecdsa.key the address
 * cannot be derived; it is only known to be a valid, non-zero address.
 */
function manifestChecks(key, prepared) {
  const signer = key.ecdsaKey ? ecdsa.addressFromPrivateKey(key.ecdsaKey) : key.ecdsaAddress;
  const same = (a, b) => typeof a === 'string' && a.toLowerCase() === b.toLowerCase();
  const { ecdsaAddress, ...derived } = keySummary(signer, key.publicKey, prepared);
  const checks = Object.entries(derived).map(([name, value]) => check(same(key.public[name], value), `public.json ${name} matches the key`));
  checks.push(
    key.ecdsaKey
      ? check(key.ecdsaAddress === ecdsaAddress, 'public.json ecdsaAddress matches ecdsa.key')
      : [SKIP, 'control of the ECDSA address (no ecdsa.key)', `${key.ecdsaAddress} from public.json`],
  );
  return checks;
}

/** POSIX shell quoting for paths printed in suggested commands. */
const shq = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

const bytesEqual = (a, b) => a.length === b.length && Buffer.compare(Buffer.from(a), Buffer.from(b)) === 0;

// ------------------------------------------------------------------ report

const PASS = 'PASS';
const FAIL = 'FAIL';
const SKIP = 'SKIP';

function report(checks, write = console.log) {
  for (const [status, name, detail] of checks) write(`${status}  ${name}${detail ? `  (${detail})` : ''}`);
  const failed = checks.filter(([s]) => s === FAIL).length;
  const skipped = checks.filter(([s]) => s === SKIP).length;
  write(`\n${failed ? 'FAILED' : 'OK'}: ${checks.length - failed - skipped} passed, ${failed} failed, ${skipped} skipped`);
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

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000';

/** Validated EIP-55 form of an address. */
function toChecksum(value, name) {
  toAddress(value, name);
  return ecdsa.toChecksumAddress(hexToBytes(value));
}

const ROTATE_KEYS = selector('rotateKeys(address,address,bytes32)');

/**
 * A rotation replaces both keys, so it is only signed when the new key
 * directory passes every owner check (seed binding, floor, blob) and the
 * calldata names exactly its ECDSA address, deployed blob and blob hash.
 */
async function guardRotation(rpc, chainId, state, op, opts) {
  const data = op.data.toLowerCase();
  const toVault = op.to.toLowerCase() === state.vault.toLowerCase();
  if (!toVault || !data.startsWith(ROTATE_KEYS)) {
    if (opts['new-dir']) usage('--new-dir is only for a rotateKeys operation on the vault itself');
    return false;
  }
  if (op.value !== 0n) usage('rotateKeys does not accept a value; the operation would always revert');
  if (!opts['new-dir']) usage('this operation rotates the vault keys; pass --new-dir DIR with the new key directory');
  const args = hexToBytes('0x' + data.slice(10));
  if (args.length !== 96) usage('rotateKeys calldata must be exactly three 32-byte arguments');
  const words = [0, 1, 2].map((i) => args.subarray(32 * i, 32 * (i + 1)));
  if (words.slice(0, 2).some((w) => w.subarray(0, 12).some((b) => b !== 0))) usage('rotateKeys calldata has a malformed address');
  const newSigner = ecdsa.toChecksumAddress(words[0].subarray(12));
  const newBlob = ecdsa.toChecksumAddress(words[1].subarray(12));
  const newHash = bytesToHex(words[2]);

  const next = loadOwnerDir(opts['new-dir'], { requireEcdsaKey: false });
  const { checks, prepared } = keyChecks(next.publicKey, next.seed, next.blob);
  if (!prepared) usage('mldsa.pub in --new-dir is not an ML-DSA-44 public key');
  const nextSigner = next.ecdsaKey ? ecdsa.addressFromPrivateKey(next.ecdsaKey) : next.ecdsaAddress;
  const accept = { newSigner, newBlob, newBlobCodehash: newHash, nonce: state.nonce, keyEpoch: state.keyEpoch };
  const acceptDigest = acceptKeysDigest({ chainId, vault: state.vault, ...accept });
  let proof;
  if (next.ecdsaKey) {
    proof = check(true, 'control of the new ECDSA key (ecdsa.key)');
  } else if (opts['new-ecdsa-signature']) {
    const from = ecdsa.verifiedSigner(acceptDigest, hexToBytes(opts['new-ecdsa-signature']));
    proof = check(from === nextSigner, 'control of the new ECDSA key (signature)', from === nextSigner ? undefined : `signed by ${from}`);
  } else {
    proof = opts['new-typed-data']
      ? [SKIP, 'control of the new ECDSA key (sign the printed data)']
      : check(false, 'control of the new ECDSA key', 'no ecdsa.key; run with --new-typed-data, then --new-ecdsa-signature');
  }
  checks.push(
    ...manifestChecks(next, prepared).filter(([s]) => s !== SKIP),
    proof,
    check(newSigner === nextSigner, `new ECDSA signer is ${nextSigner}`),
    check(newHash === bytesToHex(mldsa.keccak(prepared)), 'new blob hash equals keccak(prepare(pk))'),
    check(newBlob === blobAddress(constants.factory, next.publicKey, prepared), 'new blob address is the factory address for this key'),
    check(bytesEqual(await rpc.code(newBlob, state.block), prepared), 'new blob is deployed and equals prepare(pk)'),
  );
  // Printed to stderr: stdout carries only the signed operation.
  console.error('Rotation checks of the new key:');
  if (!report(checks, console.error)) usage('the new key failed a check; refusing to sign the rotation');
  if (!opts['new-typed-data']) return false;
  if (next.ecdsaKey) usage('--new-typed-data is only needed when the new key directory has no ecdsa.key');
  console.log(JSON.stringify(acceptKeysTypedData(chainId, state.vault, accept), null, 2));
  console.error(`\ndigest ${bytesToHex(acceptDigest)}
Sign this EIP-712 data with the new signer ${nextSigner}, then run the same command again with
--new-ecdsa-signature <signature> instead of --new-typed-data. It proves control of the new
address and cannot authorise anything on the vault. It is valid for this nonce only.`);
  return true;
}

// ---------------------------------------------------------------- commands

async function keygen(opts) {
  const out = resolve(opts.out ?? usage('--out DIR is required'));
  if (existsSync(out)) usage(`${out} already exists; refusing to touch it`);
  if (!existsSync(dirname(out))) usage(`parent directory ${dirname(out)} does not exist`);

  const seed = crypto.getRandomValues(new Uint8Array(mldsa.SEED_SIZE));
  const { publicKey } = mldsa.keygenFromSeed(seed);
  const ecdsaKey = ecdsa.randomPrivateKey();
  const { checks, prepared } = keyChecks(publicKey, seed);
  if (!report(checks)) usage('generated key failed a check; nothing was written');

  const summary = keySummary(ecdsa.addressFromPrivateKey(ecdsaKey), publicKey, prepared);

  // mkdir fails if anything exists at the path, including a directory created
  // after the check above, so an existing path is never replaced. Every file is
  // created exclusively, and a failure removes the directory again.
  try {
    mkdirSync(out, { mode: 0o700 });
  } catch (err) {
    if (err.code === 'EEXIST') usage(`${out} already exists; refusing to touch it`);
    throw err;
  }
  try {
    const write = (name, text, mode) => writeFileSync(join(out, name), text, { mode, flag: 'wx' });
    write('mldsa.seed', bytesToHex(seed) + '\n', 0o600);
    write('ecdsa.key', bytesToHex(ecdsaKey) + '\n', 0o600);
    write('mldsa.pub', bytesToHex(publicKey) + '\n', 0o644);
    write('blob.hex', bytesToHex(prepared) + '\n', 0o644);
    write('public.json', JSON.stringify(summary, null, 2) + '\n', 0o644);
  } catch (err) {
    rmSync(out, { recursive: true, force: true });
    throw err;
  }

  console.log(`\nWrote ${out}. mldsa.seed is secret: back it up offline and never publish or commit it.`);
  console.log(JSON.stringify(summary, null, 2));
  console.log(`\nNext, with your own funded account:
  cast send ${summary.factory} 'registerKey(bytes,bytes)' "$(cat ${shq(join(out, 'mldsa.pub'))})" "$(cat ${shq(join(out, 'blob.hex'))})" --rpc-url <url> --account <name>
  cast send ${summary.factory} 'createVault(address,address,bytes32,bytes32)' ${summary.ecdsaAddress} ${summary.blobAddress} ${summary.blobCodehash} <salt> --rpc-url <url> --account <name>`);
}

async function checkKey(opts) {
  let publicKey, seed, blob, address, owner;
  if (opts.dir) {
    if (opts['public-key'] || opts['blob-address']) usage('use --dir, or --public-key with --blob-address, not both');
    owner = loadOwnerDir(opts.dir, { requireEcdsaKey: false });
    ({ publicKey, seed, blob } = owner);
  } else {
    publicKey = readPublicHex(opts['public-key'] ?? usage('--dir or --public-key is required'), 'public key');
    address = opts['blob-address'] ?? usage('--blob-address is required with --public-key');
    if (!opts.rpc) usage('--rpc is required with --public-key');
  }
  const { checks, prepared } = keyChecks(publicKey, seed, blob);
  if (owner && prepared) {
    checks.push(...manifestChecks(owner, prepared));
    address = blobAddress(constants.factory, publicKey, prepared);
  }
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
  if (opts.dir && opts['ecdsa-address']) usage('--ecdsa-address is for public mode; --dir already names the ECDSA key');
  if (opts['ecdsa-address'] && !opts['public-key']) usage('--ecdsa-address needs --public-key');
  if (opts['ecdsa-address']) toAddress(opts['ecdsa-address'], '--ecdsa-address');
  if (opts.salt !== undefined && !/^0x[0-9a-fA-F]{64}$/.test(opts.salt)) usage('--salt: expected 32 bytes of 0x-hex');
  await rpc.requireChainId(chainId);
  const state = await readVault(rpc, vault, await rpc.pinBlock());

  // Storage is checked as well as code: the genuine code alone does not prove
  // the constructor's checks ran, because the same runtime code can be placed
  // at another address with arbitrary storage.
  const checks = [
    check(state.codehash === constants.vaultCodehash, 'vault runs the genuine Q-Day Vault code'),
    check(state.verifierCodehash === constants.verifierCodehash, `pinned verifier ${constants.verifier} is in place`),
    check(state.ecdsaSigner !== ZERO_ADDRESS, 'vault has a non-zero ECDSA signer'),
    check(
      state.blobCode.length === mldsa.BLOB_SIZE && state.blobCode[0] === 0,
      'key blob is 20,545 bytes with the 0x00 prefix',
    ),
    check(bytesToHex(mldsa.keccak(state.blobCode)) === state.pkBlobCodehash, 'key blob matches the hash the vault committed to'),
  ];

  if (opts.dir || opts['public-key']) {
    const key = opts.dir
      ? loadOwnerDir(opts.dir, { requireEcdsaKey: false })
      : { publicKey: readPublicHex(opts['public-key'], 'public key') };
    const { checks: kc, prepared } = keyChecks(key.publicKey, key.seed, key.blob);
    checks.push(...kc);
    // The signer itself is compared with the vault below.
    if (opts.dir && prepared) checks.push(...manifestChecks(key, prepared).filter(([s]) => s !== SKIP));
    if (prepared) checks.push(check(bytesEqual(state.blobCode, prepared), "vault's key blob equals prepare(pk) byte for byte"));
    if (key.ecdsaKey) {
      checks.push(check(ecdsa.addressFromPrivateKey(key.ecdsaKey) === state.ecdsaSigner, 'vault uses this ECDSA key'));
    } else if (opts.dir) {
      // Owner who signs ECDSA in a wallet: public.json names the address.
      checks.push(check(key.ecdsaAddress === state.ecdsaSigner, `vault's ECDSA signer is ${key.ecdsaAddress} (public.json)`));
    } else if (opts['ecdsa-address']) {
      const expected = toChecksum(opts['ecdsa-address'], '--ecdsa-address');
      checks.push(check(expected === state.ecdsaSigner, `vault's ECDSA signer is ${expected}`));
    } else {
      checks.push([SKIP, 'ECDSA signer (pass --ecdsa-address ADDR to compare it)']);
    }
  } else {
    checks.push([SKIP, 'key checks (pass --public-key FILE, or --dir DIR as the owner)']);
  }

  if (opts.salt === undefined) {
    checks.push([SKIP, 'factory provenance (pass --salt BYTES32)']);
  } else if (state.keyEpoch !== 0n) {
    // Asked for and impossible to establish: that is a failure, not a skip.
    checks.push(check(false, 'factory provenance', 'the keys were rotated, so it cannot be established; run without --salt to check the rest'));
  } else {
    checks.push(
      check((await rpc.codehash(constants.factory, state.block)) === constants.factoryCodehash, `factory ${constants.factory} has the pinned code`),
    );
    let predicted;
    try {
      predicted = await predictVault(
        rpc, constants.factory, state.ecdsaSigner, state.pkBlob, state.pkBlobCodehash, opts.salt, state.block,
      );
    } catch {
      predicted = undefined;
    }
    checks.push(
      check(predicted?.toLowerCase() === state.vault.toLowerCase(), `pinned factory ${constants.factory} created this vault with these keys and salt`),
    );
  }

  console.log(`vault       ${state.vault}`);
  console.log(`chain id    ${chainId}`);
  console.log(`block       ${state.block.number}`);
  console.log(`balance     ${state.balance} wei`);
  console.log(`ecdsaSigner ${state.ecdsaSigner}`);
  console.log(`pkBlob      ${state.pkBlob}`);
  console.log(`nonce       ${state.nonce}`);
  console.log(`keyEpoch    ${state.keyEpoch}\n`);
  const ok = report(checks);
  console.log('Not checkable on-chain: token allowances granted by earlier operations survive key changes.');
  if (!ok) process.exitCode = 1;
}

async function checkDeployment(opts) {
  const { rpc, chainId } = chainOptions(opts);
  await rpc.requireChainId(chainId);
  const block = await rpc.pinBlock();
  const [deployer, helper, verifier, factory] = await Promise.all(
    [constants.create2Deployer, constants.keccakHelper, constants.verifier, constants.factory].map((a) => rpc.codehash(a, block)),
  );
  console.log(`chain id    ${chainId}`);
  console.log(`block       ${block.number}\n`);
  const ok = report([
    check(deployer === constants.create2DeployerCodehash, `CREATE2 deployer ${constants.create2Deployer} has the standard code`),
    check(helper === constants.keccakHelperCodehash, `Keccak helper ${constants.keccakHelper} has the pinned code`),
    check(verifier === constants.verifierCodehash, `verifier ${constants.verifier} has the pinned code`),
    check(factory === constants.factoryCodehash, `factory ${constants.factory} has the pinned code`),
  ]);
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
  if (opts.nonce !== undefined) toUint256(opts.nonce, '--nonce');
  if (opts['key-epoch'] !== undefined) toUint256(opts['key-epoch'], '--key-epoch');
  if (opts['new-typed-data'] && opts['new-ecdsa-signature']) usage('use --new-typed-data or --new-ecdsa-signature, not both');
  if ((opts['new-typed-data'] || opts['new-ecdsa-signature']) && !opts['new-dir']) {
    usage('--new-typed-data and --new-ecdsa-signature need --new-dir');
  }

  await rpc.requireChainId(chainId);
  const state = await readVault(rpc, vault, await rpc.pinBlock());
  if (state.codehash !== constants.vaultCodehash) usage('target is not a genuine Q-Day Vault');
  if (state.verifierCodehash !== constants.verifierCodehash) usage('pinned verifier is missing or has unexpected code');
  if (bytesToHex(mldsa.keccak(state.blobCode)) !== state.pkBlobCodehash) usage('vault key blob does not match its committed hash');
  if (state.ecdsaSigner === ZERO_ADDRESS) usage('vault has no ECDSA signer');
  if (opts.nonce !== undefined && toUint256(opts.nonce, '--nonce') !== state.nonce) {
    usage(`node reports nonce ${state.nonce}, but --nonce says ${opts.nonce}; refusing to sign`);
  }
  if (opts['key-epoch'] !== undefined && toUint256(opts['key-epoch'], '--key-epoch') !== state.keyEpoch) {
    usage(`node reports key epoch ${state.keyEpoch}, but --key-epoch says ${opts['key-epoch']}; refusing to sign`);
  }
  if (await guardRotation(rpc, chainId, state, op, opts)) return;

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
        block: state.block.number.toString(),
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

const EIP712_DOMAIN = [
  { name: 'name', type: 'string' },
  { name: 'version', type: 'string' },
  { name: 'chainId', type: 'uint256' },
  { name: 'verifyingContract', type: 'address' },
];
const typedDomain = (chainId, vault) => ({ name: 'QDayVault', version: '1', chainId: chainId.toString(), verifyingContract: vault });

/** EIP-712 typed data the new signer of a rotation signs to prove control. */
function acceptKeysTypedData(chainId, vault, m) {
  return {
    types: {
      EIP712Domain: EIP712_DOMAIN,
      AcceptKeys: [
        { name: 'newSigner', type: 'address' },
        { name: 'newBlob', type: 'address' },
        { name: 'newBlobCodehash', type: 'bytes32' },
        { name: 'nonce', type: 'uint256' },
        { name: 'keyEpoch', type: 'uint256' },
      ],
    },
    primaryType: 'AcceptKeys',
    domain: typedDomain(chainId, vault),
    message: { ...m, nonce: m.nonce.toString(), keyEpoch: m.keyEpoch.toString() },
  };
}

/** EIP-712 typed data for wallets (eth_signTypedData_v4). */
function typedData(chainId, vault, m) {
  return {
    types: {
      EIP712Domain: EIP712_DOMAIN,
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
    domain: typedDomain(chainId, vault),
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

const NODE = ['rpc', 'chain-id'];
// Each command lists the options it uses. Anything else is refused, so an
// option that promises a check is never accepted by a command without it.
const commands = {
  keygen: [keygen, ['out']],
  'check-key': [checkKey, [...NODE, 'dir', 'public-key', 'blob-address']],
  'check-vault': [checkVault, [...NODE, 'vault', 'dir', 'public-key', 'ecdsa-address', 'salt']],
  'check-deployment': [checkDeployment, NODE],
  sign: [
    sign,
    [
      ...NODE, 'vault', 'dir', 'to', 'value', 'value-ether', 'data', 'deadline', 'valid-for', 'out', 'typed-data',
      'ecdsa-signature', 'nonce', 'key-epoch', 'new-dir', 'new-typed-data', 'new-ecdsa-signature',
    ],
  ],
};
const FLAGS = ['typed-data', 'new-typed-data'];

const [command, ...rest] = process.argv.slice(2);
if (!Object.hasOwn(commands, command ?? '')) {
  console.log(USAGE);
  process.exit(command && command !== '--help' && command !== 'help' ? 1 : 0);
}
try {
  const [run, names] = commands[command];
  const options = Object.fromEntries(names.map((n) => [n, { type: FLAGS.includes(n) ? 'boolean' : 'string' }]));
  const { values: opts } = parseArgs({ args: rest, options });
  await run(opts);
} catch (err) {
  console.error(`error: ${err.message}`);
  process.exit(1);
}
