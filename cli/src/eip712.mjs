// EIP-712 digest of a Q-Day Vault operation. Must match
// QDayVault.hashExecute() byte for byte; test/Vault.t.sol checks that.
//
// Inputs are validated strictly: a malformed address or an imprecise number
// throws instead of silently producing the digest of something else.
import { keccak_256 } from '@noble/hashes/sha3.js';

const utf8 = (s) => new TextEncoder().encode(s);

export const DOMAIN_TYPEHASH = keccak_256(
  utf8('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
);
export const EXECUTE_TYPEHASH = keccak_256(
  utf8('Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline,uint256 keyEpoch)'),
);
export const ACCEPT_KEYS_TYPEHASH = keccak_256(
  utf8('AcceptKeys(address newSigner,address newBlob,bytes32 newBlobCodehash,uint256 nonce,uint256 keyEpoch)'),
);
const NAME_HASH = keccak_256(utf8('QDayVault'));
const VERSION_HASH = keccak_256(utf8('1'));

const MAX_UINT256 = (1n << 256n) - 1n;

export function hexToBytes(hex) {
  if (typeof hex !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(hex)) {
    throw new TypeError(`expected 0x-prefixed hex with an even number of digits, got ${JSON.stringify(hex)}`);
  }
  return Uint8Array.from(Buffer.from(hex.slice(2), 'hex'));
}

export const bytesToHex = (b) => '0x' + Buffer.from(b).toString('hex');

/** Parses a uint256 from a bigint, a safe integer, or a decimal or 0x-hex string. */
export function toUint256(value, name = 'value') {
  let v;
  if (typeof value === 'bigint') {
    v = value;
  } else if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new TypeError(`${name}: ${value} is not a safe integer; pass a bigint or a string`);
    }
    v = BigInt(value);
  } else if (typeof value === 'string' && /^(0|[1-9][0-9]*|0x[0-9a-fA-F]+)$/.test(value)) {
    v = BigInt(value);
  } else {
    throw new TypeError(`${name}: expected a uint256, got ${JSON.stringify(String(value))}`);
  }
  if (v < 0n || v > MAX_UINT256) throw new RangeError(`${name}: out of uint256 range`);
  return v;
}

/**
 * Parses a 20-byte 0x-hex address. All-lowercase and all-uppercase input is
 * accepted as is; mixed case must be a valid EIP-55 checksum, so a typo in a
 * checksummed address is caught instead of silently used.
 */
export function toAddress(value, name = 'address') {
  if (typeof value !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(value)) {
    throw new TypeError(`${name}: expected a 20-byte 0x-hex address, got ${JSON.stringify(String(value))}`);
  }
  const hex = value.slice(2);
  if (hex !== hex.toLowerCase() && hex !== hex.toUpperCase() && checksum(hex.toLowerCase()) !== hex) {
    throw new TypeError(`${name}: ${value} has an invalid EIP-55 checksum`);
  }
  return BigInt(value);
}

/** EIP-55 mixed-case form of 40 lowercase hex characters (without 0x). */
function checksum(lower) {
  const hash = keccak_256(utf8(lower));
  let out = '';
  for (let i = 0; i < 40; i++) {
    const nibble = (hash[i >> 1] >> (i % 2 ? 0 : 4)) & 0xf;
    out += nibble >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

/** 32-byte big-endian word. */
function word(v) {
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function domainSeparator(chainId, vault) {
  return keccak_256(
    concat(
      DOMAIN_TYPEHASH,
      NAME_HASH,
      VERSION_HASH,
      word(toUint256(chainId, 'chainId')),
      word(toAddress(vault, 'vault')),
    ),
  );
}

/**
 * @param {{chainId, vault: string, to: string, value, data: string, nonce, deadline, keyEpoch}} op
 *        Integers may be bigints, safe integers, or decimal or 0x-hex strings.
 * @returns {Uint8Array} 32-byte digest
 */
export function executeDigest(op) {
  const structHash = keccak_256(
    concat(
      EXECUTE_TYPEHASH,
      word(toAddress(op.to, 'to')),
      word(toUint256(op.value, 'value')),
      keccak_256(hexToBytes(op.data)),
      word(toUint256(op.nonce, 'nonce')),
      word(toUint256(op.deadline, 'deadline')),
      word(toUint256(op.keyEpoch, 'keyEpoch')),
    ),
  );
  return keccak_256(concat(Uint8Array.of(0x19, 0x01), domainSeparator(op.chainId, op.vault), structHash));
}

/**
 * Digest the new ECDSA signer signs to prove it controls its key before a
 * rotation to it is signed. Only the CLI uses it: the vault has no such type,
 * so this signature can never authorise an operation.
 */
export function acceptKeysDigest(m) {
  const structHash = keccak_256(
    concat(
      ACCEPT_KEYS_TYPEHASH,
      word(toAddress(m.newSigner, 'newSigner')),
      word(toAddress(m.newBlob, 'newBlob')),
      word(toUint256(m.newBlobCodehash, 'newBlobCodehash')),
      word(toUint256(m.nonce, 'nonce')),
      word(toUint256(m.keyEpoch, 'keyEpoch')),
    ),
  );
  return keccak_256(concat(Uint8Array.of(0x19, 0x01), domainSeparator(m.chainId, m.vault), structHash));
}
