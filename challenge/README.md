# Q-Day Challenge

Q-Day is the day a quantum computer breaks the ECDSA keys that protect today's
wallets. This challenge simulates it.

The vault below is a Q-Day Vault on QMS Testnet. Its **ECDSA private key is
published here**, as if it had been broken. If you can move any QMS out of the
vault, it is yours.

| | |
|---|---|
| Vault | [`0xBC5c1623aa0b563c449c6fD36bc94aec6E5B0912`](https://testnet.qmsscan.io/address/0xBC5c1623aa0b563c449c6fD36bc94aec6E5B0912) |
| Prize | 10 QMS (testnet) |
| Network | QMS Testnet 2, chain ID 19480, RPC `https://rpc.testnet.qms.finance` |
| ECDSA signer | `0x6276BC8DfCBF346771A86241d3A83B6c5C104D44` |
| **ECDSA private key** | `0x93ec732f84546435d9d838a903d3bc26e7725cf09db8ecb635afb24fff8f2bf4` ([file](published-ecdsa.key)) |
| ML-DSA-44 public key | [`mldsa.pub`](mldsa.pub), also in the [registration event](https://testnet.qmsscan.io/tx/0x4d0ed43d3d5a9ebb1d23300e03d89e2b4f0a3ada553cb8f88230398d7e8ee0ff) |
| Open until | 31 January 2027, 23:59 UTC |

## What you have

Everything except the ML-DSA-44 secret: the ECDSA private key, the ML-DSA-44
public key, the verified source of the [vault](https://testnet.qmsscan.io/address/0xBC5c1623aa0b563c449c6fD36bc94aec6E5B0912),
the [factory](https://testnet.qmsscan.io/address/0xb21681700121d9Eb2c0eeC36430AC9620D149Bab)
and the [verifier](https://testnet.qmsscan.io/address/0x4AA4395406c2e388d28a65e9F9A88E8D08786D59),
and two signed transactions to learn from:

- a [genuine withdrawal](https://testnet.qmsscan.io/tx/0xdb24b6642cb9875d90d29715e7df188611ca6145d747250feb2e86e59ea86de7)
  of 1 QMS, signed with both keys, including a valid ML-DSA-44 signature;
- a [rejected attack](https://testnet.qmsscan.io/tx/0x25f67b38812acc1c13f85165d2de00510178b49f9d368cc0d50c77bfa6713a3e):
  a valid signature from the published ECDSA key with an ML-DSA-44 signature
  from another key. The vault reverted with `BadMldsaSignature`.

## Check the vault yourself

Before you spend time on it, confirm the vault is what this page says, using
only public data:

```bash
git clone --recursive https://github.com/sprmn24/qday-vault.git && cd qday-vault
npm --prefix cli ci
node cli/bin/qday.mjs check-vault --vault 0xBC5c1623aa0b563c449c6fD36bc94aec6E5B0912 \
  --rpc https://rpc.testnet.qms.finance --public-key challenge/mldsa.pub \
  --ecdsa-address 0x6276BC8DfCBF346771A86241d3A83B6c5C104D44 \
  --salt 0xb49620735fabd1c5119899c7a823260e1d80a44f4a0749da119af5f47c362e72
```

Expected: 11 checks pass and the seed binding is skipped, because only the
owner has the seed. The checks confirm that the vault runs the genuine vault
code and uses the pinned verifier; that its ECDSA signer is the published
address; that its key blob is exactly `prepare(pk)` for the published public
key, which passes the centred-lift floor; and that the factory has the pinned code and created
it with these keys and the salt `keccak256("qday-challenge-1")`, so its
storage was set by the vault's own constructor.

## Rules

- Any transaction that moves QMS out of the vault before the deadline wins
  what it moves. Please open an issue describing how, so the method can be
  shared and fixed.
- Testnet QMS has no monetary value. This is a demonstration, not a bounty
  programme, and it is not an audit.
- The owner holds the ML-DSA-44 key and will not move the prize before the
  deadline. After it, the owner withdraws what is left.
- The vault has never granted token allowances, so there are none to use.
