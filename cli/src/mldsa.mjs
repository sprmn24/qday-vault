// ML-DSA-44 key handling and the client-side key checks required by the
// verifier's SAFETY.md, section 3.1:
//   - keys come from a 32-byte KeyGen seed, and the public key must be
//     re-derivable from that seed byte for byte (criterion (ii), the complete
//     one: no seed maps to a degenerate key);
//   - the centred-lift floor (criterion (i)) is applied as well, because it is
//     the only check a third party can run without the seed;
//   - the on-chain blob must equal prepare(pk) byte for byte.
import { execFileSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

export const SEED_SIZE = 32;
export const PUBLIC_KEY_SIZE = 1312;
export const SIGNATURE_SIZE = 2420;
export const BLOB_SIZE = 20545;

const Q = 8380417;
const D = 13;
const GAMMA2 = (Q - 1) / 88;
const T1_COEFFICIENTS = 4 * 256;

const PREPARE = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  'lib',
  'evm-ml-dsa-verifier',
  'prepare',
  'prepare.py',
);

function expectLength(bytes, length, name) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== length) {
    throw new TypeError(`${name}: expected ${length} bytes, got ${bytes?.length ?? typeof bytes}`);
  }
}

/** FIPS 204 ML-DSA.KeyGen_internal from a 32-byte seed. */
export function keygenFromSeed(seed) {
  expectLength(seed, SEED_SIZE, 'seed');
  return ml_dsa44.keygen(seed);
}

/** Criterion (ii): the public key is exactly what the seed produces. */
export function publicKeyMatchesSeed(seed, publicKey) {
  expectLength(publicKey, PUBLIC_KEY_SIZE, 'public key');
  const derived = keygenFromSeed(seed).publicKey;
  return derived.length === publicKey.length && derived.every((b, i) => b === publicKey[i]);
}

/** The 1,024 ten-bit t1 coefficients that follow the 32-byte rho. */
export function decodeT1(publicKey) {
  expectLength(publicKey, PUBLIC_KEY_SIZE, 'public key');
  const packed = publicKey.subarray(32);
  const t1 = new Array(T1_COEFFICIENTS);
  for (let i = 0; i < T1_COEFFICIENTS; i++) {
    let v = 0;
    for (let bit = 0; bit < 10; bit++) {
      const pos = i * 10 + bit;
      v |= ((packed[pos >> 3] >> (pos & 7)) & 1) << bit;
    }
    t1[i] = v;
  }
  return t1;
}

/** Inverse of decodeT1, used by the tests to build degenerate keys. */
export function encodeT1(rho, t1) {
  expectLength(rho, 32, 'rho');
  if (t1.length !== T1_COEFFICIENTS) throw new TypeError('t1: expected 1024 coefficients');
  const out = new Uint8Array(PUBLIC_KEY_SIZE);
  out.set(rho, 0);
  for (let i = 0; i < T1_COEFFICIENTS; i++) {
    for (let bit = 0; bit < 10; bit++) {
      const pos = i * 10 + bit;
      if ((t1[i] >> bit) & 1) out[32 + (pos >> 3)] |= 1 << (pos & 7);
    }
  }
  return out;
}

function centredLift(v) {
  const t = (v * (1 << D)) % Q;
  return t > Math.floor(Q / 2) ? t - Q : t;
}

/**
 * Criterion (i), a hard floor: refuse unless at least half of the t1
 * coefficients have a centred lift larger than gamma2. A KeyGen key passes
 * with almost every coefficient large; passing is not proof of safety.
 */
export function centredLiftFloor(publicKey) {
  const large = decodeT1(publicKey).filter((v) => Math.abs(centredLift(v)) > GAMMA2).length;
  return { large, total: T1_COEFFICIENTS, ok: large >= T1_COEFFICIENTS / 2 };
}

/** The verifier's prepare(pk), computed with its reference tool. */
export function prepareBlob(publicKey) {
  expectLength(publicKey, PUBLIC_KEY_SIZE, 'public key');
  let out;
  try {
    out = execFileSync('python3', [PREPARE], { input: Buffer.from(publicKey).toString('hex') });
  } catch (err) {
    throw new Error(`prepare.py failed (python3 and the verifier submodule are required): ${err.message}`);
  }
  const hex = out.toString().trim().replace(/^0x/, '');
  const blob = Uint8Array.from(Buffer.from(hex, 'hex'));
  expectLength(blob, BLOB_SIZE, 'prepared blob');
  return blob;
}

export const keccak = (bytes) => keccak_256(bytes);

/** Sign a 32-byte digest. Hedged (randomised) unless deterministic is set. */
export function signDigest(digest, secretKey, { deterministic = false } = {}) {
  expectLength(digest, 32, 'digest');
  return ml_dsa44.sign(digest, secretKey, deterministic ? { extraEntropy: false } : {});
}
