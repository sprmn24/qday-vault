// Minimal JSON-RPC client and the vault/factory reads the CLI needs.
import { keccak_256 } from '@noble/hashes/sha3.js';
import { toAddress, toUint256, hexToBytes, bytesToHex } from './eip712.mjs';
import { toChecksumAddress } from './ecdsa.mjs';
import constants from './constants.json' with { type: 'json' };

export { constants };

const utf8 = (s) => new TextEncoder().encode(s);
export const selector = (signature) => bytesToHex(keccak_256(utf8(signature)).subarray(0, 4));
export const EMPTY_CODEHASH = bytesToHex(keccak_256(new Uint8Array(0)));

/**
 * JSON-RPC client. The node is trusted for everything it reports: code,
 * storage, chain ID and balances. Use a node you trust, and verify a vault
 * independently (for example on a block explorer) before funding it.
 */
export class Rpc {
  constructor(url) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new TypeError(`rpc: expected an http(s) URL, got ${JSON.stringify(url)}`);
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new TypeError(`rpc: expected an http(s) URL, got ${JSON.stringify(url)}`);
    }
    // Plain http is only accepted for a node on this machine: anything else
    // could be intercepted and made to report a different state.
    if (parsed.protocol === 'http:' && !['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname)) {
      throw new TypeError(`rpc: plain http is only accepted for a local node; use https for ${parsed.host}`);
    }
    this.url = url;
    this.id = 0;
  }

  async call(method, params) {
    const res = await fetch(this.url, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: ++this.id, method, params }),
      // The URL was checked above; a redirect could leave for one that was not.
      redirect: 'error',
    });
    if (!res.ok) throw new Error(`rpc ${method}: HTTP ${res.status}`);
    const body = await res.json();
    if (body.error) throw new Error(`rpc ${method}: ${body.error.message ?? JSON.stringify(body.error)}`);
    return body.result;
  }

  async chainId() {
    return BigInt(await this.call('eth_chainId', []));
  }

  /** Fails unless the node reports the expected chain. */
  async requireChainId(expected) {
    const actual = await this.chainId();
    if (actual !== BigInt(expected)) {
      throw new Error(`rpc reports chain ID ${actual}, expected ${expected}; pass --chain-id only if that is intended`);
    }
    return actual;
  }

  /**
   * The latest block, identified by its hash (EIP-1898), so related reads see
   * one state. A height alone could name different blocks during a
   * reorganisation, or on different servers behind one URL.
   */
  async pinBlock() {
    const head = await this.call('eth_getBlockByNumber', ['latest', false]);
    if (!/^0x[0-9a-fA-F]{64}$/.test(head?.hash ?? '')) throw new Error('rpc: the latest block has no hash');
    return { number: BigInt(head.number), tag: { blockHash: head.hash, requireCanonical: true } };
  }

  /** A state read, at a pinned block or at the latest one. */
  async read(method, params, block) {
    if (!block) return await this.call(method, [...params, 'latest']);
    try {
      return await this.call(method, [...params, block.tag]);
    } catch (err) {
      throw new Error(`${err.message} (reading at block ${block.number} by hash; run the command again, or use a node that supports EIP-1898)`);
    }
  }

  async code(address, block) {
    return hexToBytes(await this.read('eth_getCode', [address], block));
  }

  /** EXTCODEHASH semantics for an account with or without code. */
  async codehash(address, block) {
    const code = await this.code(address, block);
    return code.length === 0 ? EMPTY_CODEHASH : bytesToHex(keccak_256(code));
  }

  async ethCall(to, data, block) {
    return hexToBytes(await this.read('eth_call', [{ to, data }], block));
  }
}

const word = (v) => toUint256(v).toString(16).padStart(64, '0');
const addressWord = (a) => toAddress(a).toString(16).padStart(64, '0');

function readWord(bytes, index = 0) {
  if (bytes.length < 32 * (index + 1)) throw new Error('rpc: short return data');
  return bytes.subarray(32 * index, 32 * (index + 1));
}
const asUint = (b) => BigInt(bytesToHex(b));
const asAddress = (b) => toChecksumAddress(b.subarray(12));
const asBytes32 = (b) => bytesToHex(b);

/** Live state of a vault, read at one block from pinBlock(). */
export async function readVault(rpc, vault, block) {
  toAddress(vault, 'vault');
  const get = async (sig) => readWord(await rpc.ethCall(vault, selector(sig), block));
  const [code, ecdsaSigner, pkBlob, pkBlobCodehash, nonce, keyEpoch, balance] = await Promise.all([
    rpc.code(vault, block),
    get('ecdsaSigner()').then(asAddress),
    get('pkBlob()').then(asAddress),
    get('pkBlobCodehash()').then(asBytes32),
    get('nonce()').then(asUint),
    get('keyEpoch()').then(asUint),
    rpc.read('eth_getBalance', [vault], block).then(BigInt),
  ]);
  const codehash = code.length === 0 ? EMPTY_CODEHASH : bytesToHex(keccak_256(code));
  const [blobCode, verifierCodehash] = await Promise.all([
    rpc.code(pkBlob, block),
    rpc.codehash(constants.verifier, block),
  ]);
  return { vault, block, codehash, ecdsaSigner, pkBlob, pkBlobCodehash, nonce, keyEpoch, balance, blobCode, verifierCodehash };
}

/** factory.vaultAddress(ecdsaSigner, pkBlob, expectedPkBlobCodehash, salt) */
export async function predictVault(rpc, factory, ecdsaSigner, pkBlob, blobCodehash, salt, block) {
  const data =
    selector('vaultAddress(address,address,bytes32,bytes32)') +
    addressWord(ecdsaSigner) +
    addressWord(pkBlob) +
    word(blobCodehash) +
    word(salt);
  return asAddress(readWord(await rpc.ethCall(factory, data, block)));
}

/** Address factory.registerKey deploys a blob to (CREATE2, salt keccak256(pk)). */
export function blobAddress(factory, publicKey, blob) {
  const n = blob.length;
  const initCode = new Uint8Array(14 + n);
  initCode.set([0x61, n >> 8, n & 0xff, 0x60, 0x0e, 0x60, 0x00, 0x39, 0x61, n >> 8, n & 0xff, 0x60, 0x00, 0xf3]);
  initCode.set(blob, 14);
  const pre = new Uint8Array(85);
  pre[0] = 0xff;
  pre.set(hexToBytes('0x' + toAddress(factory).toString(16).padStart(40, '0')), 1);
  pre.set(keccak_256(publicKey), 21);
  pre.set(keccak_256(initCode), 53);
  return toChecksumAddress(keccak_256(pre).subarray(12));
}

function encodeBytes(bytes) {
  const len = word(bytes.length);
  const padded = Buffer.alloc(Math.ceil(bytes.length / 32) * 32);
  Buffer.from(bytes).copy(padded);
  return len + padded.toString('hex');
}

/** Calldata for QDayVault.execute(to, value, data, deadline, ecdsaSig, mldsaSig). */
export function encodeExecute({ to, value, data, deadline }, ecdsaSignature, mldsaSignature) {
  const dataBytes = hexToBytes(data);
  const tails = [dataBytes, ecdsaSignature, mldsaSignature].map(encodeBytes);
  const head = 6 * 32;
  const off1 = head;
  const off2 = off1 + tails[0].length / 2;
  const off3 = off2 + tails[1].length / 2;
  return (
    selector('execute(address,uint256,bytes,uint256,bytes,bytes)') +
    addressWord(to) +
    word(value) +
    word(off1) +
    word(deadline) +
    word(off2) +
    word(off3) +
    tails.join('')
  );
}
