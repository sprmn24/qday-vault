import { test } from 'node:test';
import assert from 'node:assert/strict';
import { bytesToHex, executeDigest } from '../src/eip712.mjs';

const base = {
  chainId: 19480,
  vault: '0x1111111111111111111111111111111111111111',
  to: '0x00000000000000000000000000000000DeaDBeef',
  value: (1n << 256n) - 1n,
  data: '0xa9059cbb000000000000000000000000000000000000000000000000000000000000beef',
  nonce: 7,
  deadline: '1800000000',
  keyEpoch: 2,
};

// Reference computed independently with `cast abi-encode` and `cast keccak`.
const REFERENCE = '0x159bae3481eee40c2bc017147f5c6d4afa16ed8f561b5f0f66c040a0c92c25e2';

test('matches an independently computed reference digest', () => {
  assert.equal(bytesToHex(executeDigest(base)), REFERENCE);
});

test('accepts equivalent encodings of the same operation', () => {
  const variants = [
    { ...base, to: base.to.toLowerCase(), vault: base.vault.toUpperCase().replace('0X', '0x') },
    { ...base, chainId: '19480', nonce: 7n, deadline: 1_800_000_000, keyEpoch: '0x2' },
    { ...base, value: '0x' + 'f'.repeat(64) },
  ];
  for (const op of variants) assert.equal(bytesToHex(executeDigest(op)), REFERENCE);
});

test('every field changes the digest', () => {
  const changes = {
    chainId: 1,
    vault: '0x2222222222222222222222222222222222222222',
    to: '0x00000000000000000000000000000000DeaDBeeF'.replace('F', '0'),
    value: 1,
    data: '0x',
    nonce: 8,
    deadline: 1_800_000_001,
    keyEpoch: 3,
  };
  for (const [field, v] of Object.entries(changes)) {
    assert.notEqual(bytesToHex(executeDigest({ ...base, [field]: v })), REFERENCE, field);
  }
});

test('rejects imprecise or malformed numbers', () => {
  for (const value of [9007199254740993, 1.5, -1, NaN, Infinity, '', ' 1', '01', '1e3', '-1', '0x', null, undefined]) {
    assert.throws(() => executeDigest({ ...base, value }), undefined, `value ${String(value)}`);
  }
  assert.throws(() => executeDigest({ ...base, value: 1n << 256n }), RangeError);
  assert.throws(() => executeDigest({ ...base, nonce: -1n }), RangeError);
});

test('rejects malformed addresses', () => {
  for (const to of ['', '0x', '0x1234', 'DeaDBeef', '0x' + '1'.repeat(41), '0x' + '1'.repeat(39) + 'g', null]) {
    assert.throws(() => executeDigest({ ...base, to }), TypeError, `to ${String(to)}`);
  }
  assert.throws(() => executeDigest({ ...base, vault: '' }), TypeError);
});

test('rejects malformed calldata', () => {
  for (const data of ['', 'a9059cbb', '0xabc', '0xzz', null]) {
    assert.throws(() => executeDigest({ ...base, data }), TypeError, `data ${String(data)}`);
  }
});
