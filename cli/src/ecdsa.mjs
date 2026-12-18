// secp256k1 helpers producing Ethereum-style (r, s, v) signatures.
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { keccak_256 } from '@noble/hashes/sha3.js';

/** EIP-55 checksummed address for 20 raw bytes. */
export function toChecksumAddress(raw) {
  const hex = Buffer.from(raw).toString('hex');
  const hash = Buffer.from(keccak_256(new TextEncoder().encode(hex))).toString('hex');
  let out = '0x';
  for (let i = 0; i < 40; i++) out += parseInt(hash[i], 16) >= 8 ? hex[i].toUpperCase() : hex[i];
  return out;
}

export function addressFromPrivateKey(privateKey) {
  const pub = secp256k1.getPublicKey(privateKey, false); // 0x04 || x || y
  return toChecksumAddress(keccak_256(pub.subarray(1)).subarray(12));
}

export function randomPrivateKey() {
  return secp256k1.utils.randomSecretKey();
}

/**
 * Sign a 32-byte digest without further hashing. Returns 65 bytes r || s || v
 * with low s and v in {27, 28}, the format QDayVault accepts.
 */
export function signDigest(digest, privateKey) {
  if (!(digest instanceof Uint8Array) || digest.length !== 32) throw new TypeError('digest: expected 32 bytes');
  // noble's "recovered" format puts the recovery id first: rec || r || s.
  const sig = secp256k1.sign(digest, privateKey, { prehash: false, lowS: true, format: 'recovered' });
  const out = new Uint8Array(65);
  out.set(sig.subarray(1, 65), 0);
  out[64] = 27 + sig[0];
  return out;
}

const SECP256K1_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;

/**
 * Validates a 65-byte r || s || v signature the way QDayVault does (length,
 * low s, v in {27, 28}) and returns the signer's address.
 */
export function verifiedSigner(digest, signature) {
  if (!(signature instanceof Uint8Array) || signature.length !== 65) throw new TypeError('ECDSA signature: expected 65 bytes');
  const s = BigInt('0x' + Buffer.from(signature.subarray(32, 64)).toString('hex'));
  if (s === 0n || s > SECP256K1_HALF_N) throw new TypeError('ECDSA signature: s must be in the lower half of the curve order');
  return recoverAddress(digest, signature);
}

/** Address that signed `digest`, for 65-byte r || s || v signatures. */
export function recoverAddress(digest, signature) {
  if (signature.length !== 65) throw new TypeError('signature: expected 65 bytes');
  const v = signature[64];
  if (v !== 27 && v !== 28) throw new TypeError('signature: v must be 27 or 28');
  const noble = new Uint8Array(65);
  noble[0] = v - 27;
  noble.set(signature.subarray(0, 64), 1);
  const pub = secp256k1.Point.fromBytes(secp256k1.recoverPublicKey(noble, digest, { prehash: false })).toBytes(false);
  return toChecksumAddress(keccak_256(pub.subarray(1)).subarray(12));
}
