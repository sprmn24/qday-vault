// EIP-712 digest of a Q-Day Vault operation. Must match
// QDayVault.hashExecute() byte for byte; test/Vault.t.sol checks that.
import { keccak_256 } from '@noble/hashes/sha3.js';

const utf8 = (s) => new TextEncoder().encode(s);

export const DOMAIN_TYPEHASH = keccak_256(
  utf8('EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)'),
);
export const EXECUTE_TYPEHASH = keccak_256(
  utf8('Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline)'),
);
const NAME_HASH = keccak_256(utf8('QDayVault'));
const VERSION_HASH = keccak_256(utf8('1'));

export function hexToBytes(hex) {
  const h = hex.startsWith('0x') ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || /[^0-9a-fA-F]/.test(h)) throw new Error(`invalid hex: ${hex}`);
  return Uint8Array.from(Buffer.from(h, 'hex'));
}

export const bytesToHex = (b) => '0x' + Buffer.from(b).toString('hex');

/** 32-byte big-endian word for a uint256 or an address. */
function word(value) {
  const out = new Uint8Array(32);
  let v = BigInt(value);
  if (v < 0n || v >= 1n << 256n) throw new Error(`value out of range: ${value}`);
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
  return keccak_256(concat(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, word(chainId), word(vault)));
}

/**
 * @param {{chainId: bigint|number|string, vault: string, to: string, value: bigint|number|string,
 *          data: string, nonce: bigint|number|string, deadline: bigint|number|string}} op
 * @returns {Uint8Array} 32-byte digest
 */
export function executeDigest(op) {
  const structHash = keccak_256(
    concat(
      EXECUTE_TYPEHASH,
      word(op.to),
      word(op.value),
      keccak_256(hexToBytes(op.data)),
      word(op.nonce),
      word(op.deadline),
    ),
  );
  return keccak_256(concat(Uint8Array.of(0x19, 0x01), domainSeparator(op.chainId, op.vault), structHash));
}
