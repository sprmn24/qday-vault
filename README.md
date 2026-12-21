# Q-Day Vault

A two-key vault for QMS Network. Every withdrawal needs two signatures:

- an **ECDSA** signature, the key every wallet uses today
- an **ML-DSA-44** signature (NIST FIPS 204), which is post-quantum

The vault contract verifies both on-chain. A leaked or broken ECDSA key alone cannot move funds.

> **Status:** live on QMS Testnet 2 (chain ID 19480), with a public [Q-Day Challenge](challenge/README.md).
> Not audited. Do not use with real funds.

## Why

QMS finalizes blocks with a [hybrid signature](https://qms.finance/news/testnet-2-post-quantum-security-and-the-road-to-mainnet): ML-DSA-44 and Ed25519, and both must verify. User accounts on QMS still rely on ECDSA alone: whoever holds the ECDSA key controls the account. Post-quantum smart accounts are in design at QMS.

Q-Day Vault brings the same hybrid idea to the account layer, today, without waiting for protocol changes. It uses the same post-quantum scheme, ML-DSA-44, paired with the ECDSA key that wallets already have.

## How it works

1. The owner creates a vault with an ECDSA address and an ML-DSA-44 public key.
2. The public key is validated and prepared once on the owner's machine, then stored as a data contract. The vault commits to the exact bytes by their code hash.
3. To withdraw, the owner signs the operation with both keys. Anyone can submit it.
4. The vault checks the nonce, chain ID and its own address, verifies the ECDSA signature, verifies the ML-DSA-44 signature on-chain, and only then executes.

Both keys sign the same [EIP-712](https://eips.ethereum.org/EIPS/eip-712) digest:

```
Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline,uint256 keyEpoch)
domain: name "QDayVault", version "1", chainId, verifyingContract = the vault
```

Every administrative action, including key rotation, is itself an `execute` call to the vault, so it needs both keys. A rotation also commits to the code hash of the new key blob and increases `keyEpoch`. Every operation is signed for one key epoch, so operations signed for an earlier epoch stop working.

The ML-DSA-44 verifier is deployed through the standard CREATE2 deployer (`0x4e59b44847b379578588920cA78FbF26c0B4956C`), so it gets the same address and code on any chain that has that deployer and supports the Cancun opcodes it uses (`PUSH0`, `MCOPY`, `TSTORE`), provided its Keccak helper is deployed first and the build is identical (see [Build and test](#build-and-test)). The vault pins the verifier's address and code hash and refuses any other verifier.

| Contract | Purpose |
|---|---|
| [`QDayVault`](src/QDayVault.sol) | Holds funds; runs an operation only when both signatures are valid |
| [`QDayVaultFactory`](src/QDayVaultFactory.sol) | Registers prepared ML-DSA-44 keys and creates vaults at deterministic addresses |

## CLI

`cli/bin/qday.mjs` (Node.js 22+, Python 3 for the verifier's `prepare` tool) does everything that has to happen on the key owner's machine. It never needs a funded key: transactions are sent with your own wallet tooling, for example `cast send`.

| Command | What it does |
|---|---|
| `qday keygen --out DIR` | Creates an ML-DSA-44 key from a private random seed and a fresh ECDSA key, checks the key and prepares the on-chain blob. Creates `DIR` itself (private, mode 0700) and refuses if anything already exists at that path; on failure it removes what it wrote |
| `qday check-key --dir DIR` | Owner check: the key re-derives from its seed, passes the centred-lift floor, its blob equals `prepare(pk)`, and every value in `public.json` matches the key files. Missing key material is a failure, not a skipped check |
| `qday check-key --public-key FILE --blob-address ADDR --rpc URL` | Public check without the seed (the seed binding is reported as skipped), including a byte-for-byte comparison with the deployed blob |
| `qday check-vault --vault ADDR --rpc URL [--dir DIR \| --public-key FILE --ecdsa-address ADDR] [--salt BYTES32]` | Confirms the address runs the genuine vault code with the pinned verifier, a non-zero ECDSA signer and a well-formed, intact key blob. With a key, also that the vault uses exactly that ML-DSA-44 key and ECDSA address. With `--salt`, also that the factory has the pinned code and created the vault with these keys; after a rotation this can no longer be established, so asking for it fails |
| `qday check-deployment --rpc URL` | Checks the CREATE2 deployer, the Keccak helper, the verifier and the factory on the chain against the pinned code hashes |
| `qday sign --vault ADDR --rpc URL --dir DIR --to ADDR --value-ether N` | Signs an operation with both keys and prints the `execute` calldata. Refuses unless the keys are the vault's, and checks the ECDSA half completely before any ML-DSA-44 signature is made. A key rotation is only signed with `--new-dir`, whose key must pass every owner check and match the calldata, and whose ECDSA key must be shown to be under the owner's control; `--nonce` and `--key-epoch` refuse to sign unless the node reports exactly those values |

Key checks follow the verifier's [SAFETY.md](https://github.com/fireblocks-labs/evm-ml-dsa-verifier/blob/cca262b537a5ac2ee55efb427e5c61de0308e566/docs/SAFETY.md), section 3.1: the public key must re-derive from its KeyGen seed (the complete criterion: no seed produces a degenerate key), and the centred-lift floor is applied as well, since it is the check a third party can run without the seed.

**Signing with a wallet.** If the key directory has no `ecdsa.key`, run `qday sign ... --deadline <unix time> --typed-data`, sign the printed EIP-712 data in your wallet (`eth_signTypedData_v4`), then run the same command with `--ecdsa-signature <signature>` instead of `--typed-data`. `check-vault --dir` works in this setup too and compares the vault's signer with the address in `public.json`. The end-to-end test runs this flow with a key directory that has no `ecdsa.key`, using `cast` as an independent EIP-712 implementation in place of the wallet.

**Rotating to a wallet.** A rotation to an address nobody controls would lock the vault for good. If the new key directory has no `ecdsa.key`, run `qday sign ... --new-dir DIR --new-typed-data`, sign the printed data in the **new** wallet, then run the same command with `--new-ecdsa-signature <signature>` instead. That signature covers the vault, the new keys and the current nonce, and cannot authorise an operation.

**Trusting the node.** Every command checks that the node reports the expected chain (QMS Testnet, 19480, unless `--chain-id` says otherwise) and reads all related state at one block, named by its hash (EIP-1898). Plain `http://` is accepted only for a node on the same machine, and redirects are refused. The node is still trusted for what it reports, so use one you trust, and check a vault independently (for example on the block explorer) before funding it. A node that reports a wrong nonce can get you to sign an operation that becomes valid later, until its deadline; pass `--nonce` when signing through a node you do not fully trust.

**What to publish.** `mldsa.seed` is the post-quantum secret: never publish or commit it. `mldsa.pub`, `blob.hex` and `public.json` are public. `ecdsa.key` is secret for a normal vault; for the Q-Day Challenge vault it is the one file deliberately published. `.gitignore` excludes the secret file names.

## Deployment

The verifier and the factory are deployed through the standard CREATE2 deployer, so they have the same address on every chain that has it:

| Contract | Address | QMS Testnet |
|---|---|---|
| ML-DSA-44 verifier | `0x4AA4395406c2e388d28a65e9F9A88E8D08786D59` | [verified source](https://testnet.qmsscan.io/address/0x4AA4395406c2e388d28a65e9F9A88E8D08786D59) |
| QDayVaultFactory | `0xb21681700121d9Eb2c0eeC36430AC9620D149Bab` | [verified source](https://testnet.qmsscan.io/address/0xb21681700121d9Eb2c0eeC36430AC9620D149Bab) |

The verifier calls a Keccak-f[1600] helper deployed as raw code at `0x12BA107125efcD2fF65c638d20f2fc3a38573ef6`; the verifier checks its code hash on every call. Deployment transactions are recorded in [`deployments/qms-testnet.json`](deployments/qms-testnet.json).

Every vault has the same runtime code, so the code hash identifies the vault code. It does not prove how the vault's storage was set: the same code could be placed elsewhere with other storage. `qday check-vault` therefore also checks the stored signer and key blob, and with `--salt` that the pinned factory created the vault. The addresses and hashes live in [`cli/src/constants.json`](cli/src/constants.json) and the tests reproduce each one from source with the pinned toolchain.

```bash
forge script script/DeployCore.s.sol --rpc-url <url> --account <name> --broadcast
qday check-deployment --rpc <url>
```

The tests need `ffi` (they sign with the CLI code); deployment does not, so `ffi` is off unless you pass `--ffi`.

`script/e2e-local.sh` runs the whole flow on a local chain: deploy and check the deployment on the chain, generate keys, register the key, create and fund a vault, check it as the owner and as the public would, refuse a node on the wrong chain, withdraw with both signatures, withdraw with the ECDSA half signed in a wallet, attempt a withdrawal with the leaked ECDSA key and another ML-DSA-44 key (it must fail with `BadMldsaSignature`), refuse a contract with the genuine code but forged storage, rotate both keys, and rotate to a signer held in a wallet. CI runs it on every push.

The deploy script checks the CREATE2 deployer's code, and the verifier's and factory's addresses and code, also when the contracts were already deployed. Forge runs these checks in its simulation before broadcasting, so `qday check-deployment` repeats them against the chain afterwards.

## Q-Day Challenge

A funded vault on QMS Testnet whose **ECDSA private key is published**, as if a quantum computer had broken it. Move any QMS out of it and it is yours. Details, the key and how to check the vault yourself: [challenge/README.md](challenge/README.md).

| | |
|---|---|
| Vault | [`0xBC5c1623aa0b563c449c6fD36bc94aec6E5B0912`](https://testnet.qmsscan.io/address/0xBC5c1623aa0b563c449c6fD36bc94aec6E5B0912) |
| Prize | 10 QMS (testnet), open until 31 January 2027 |
| Genuine two-key withdrawal | [`0xdb24b664…6de7`](https://testnet.qmsscan.io/tx/0xdb24b6642cb9875d90d29715e7df188611ca6145d747250feb2e86e59ea86de7) |
| Attack with the ECDSA key alone, rejected | [`0x25f67b38…3a3e`](https://testnet.qmsscan.io/tx/0x25f67b38812acc1c13f85165d2de00510178b49f9d368cc0d50c77bfa6713a3e) (`BadMldsaSignature`) |

## Roadmap

- [x] ML-DSA-44 verifier integrated, NIST ACVP vectors passing
- [x] Vault and factory contracts with tests
- [x] CLI: key generation, key validation, vault checks, signing
- [x] Deployed and verified on QMS Testnet
- [x] Q-Day Challenge vault
- [ ] Signed gas field and ERC-4337 account
- [ ] Session keys for AI agents, granted and revoked with both keys
- [ ] Web page to create and check a vault, with keys generated locally

The next 90 days, with what counts as done: [docs/plan-90-days.md](docs/plan-90-days.md).

## Build and test

Requires [Foundry](https://getfoundry.sh) (nightly, for the `osaka` EVM target; CI pins `nightly-5e88010a83d1b87b8f4d13058e42a2949d3e9dc0`) and Node.js 22.

Contract metadata is part of the bytecode, so the pinned code hashes depend on the build settings. `foundry.toml` declares every remapping and turns auto-detection off, so the build does not depend on forge's heuristics.

```bash
git clone --recursive https://github.com/sprmn24/qday-vault.git
cd qday-vault
npm --prefix cli ci
forge test --ffi -vv
```

What the tests cover today (65 Solidity tests, 31 CLI tests, and the end-to-end run):

- **The Q-Day property.** With the ECDSA key known to an attacker, neither withdrawing nor rotating keys works without the vault's ML-DSA-44 key. A genuine ML-DSA-44 signature does not carry over to an operation with a changed recipient, amount, calldata, deadline, nonce, vault or chain, even when the attacker re-signs the ECDSA part.
- **Both keys are required.** A valid ML-DSA-44 signature with the wrong ECDSA key is rejected too.
- **Pinned verifier and key.** A vault refuses a verifier with other code, and a key blob whose code hash differs from the one committed at creation or rotation.
- **Signature rules.** Replays, expired deadlines, malleable (high-s) ECDSA signatures, and malformed ones (wrong length, `v` other than 27 or 28, `r = 0`) are rejected.
- **Execution.** Native transfers, deposits with a 2,300 gas stipend, checked token transfers (including tokens that return `false` or nothing), relayed submission, failed calls that keep the nonce and can be retried, reentrancy (also through the vault's own `execute`), two operations in one transaction, and unknown selectors.
- **Key rotation**, only through a two-key operation, after which old keys and operations signed in advance stop working. The end-to-end run rotates a live vault through the CLI.
- **Factory.** Deterministic addresses, idempotent key registration and vault creation, and mismatched registrations that cannot be confused with genuine ones.
- **Interop.** Operation digests are computed by the CLI code in JavaScript and must equal the contract's. Digests, ECDSA signatures and `execute` calldata are also checked against values computed independently with `cast`, and malformed input is rejected.
- **Deployment.** Every address and code hash the CLI relies on is reproduced from source, and every vault is shown to have the same code.
- **Key checks.** Degenerate keys built from the small window named in the verifier's safety notes are refused, uniform or mixed, the floor holds exactly at 512 of 1024 coefficients, KeyGen keys pass, and `prepare(pk)` reproduces the committed blobs.
- **Vault checks.** A contract with the genuine vault code but forged storage is refused, first by its zero signer, then, with the owner's signer written in, by the factory provenance check.

Gas (execution only, measured in the tests; a transaction adds the base cost and calldata): one `execute` with a native transfer and both signatures verified is about 1.30M; registering a key is about 4.21M, once per key.

The verifier has its own suite (NIST ACVP vectors, Wycheproof, structured re-encodings, fuzzing) at the pinned commit; run it from `lib/evm-ml-dsa-verifier` as described in its README. It needs a Python environment and is not part of this repository's CI, which fuzzes single-byte changes of a genuine signature instead.

Test fixtures are generated from fixed public seeds and are reproducible:

```bash
npm --prefix cli ci
npm --prefix cli test
npm --prefix cli run fixtures
git diff --exit-code test/fixtures
```

## Security

This is experimental code and has not been audited. The on-chain ML-DSA-44 verifier is unaudited research code from its authors, and the core of its Keccak-f[1600] helper is generated code whose generator is not published. The vault pins the verifier's and helper's code by hash, which proves that the code is byte for byte the pinned code each time it is checked, not that it is correct. Everything in this project rests on the verifier being sound.

**Known limitation: the submitter chooses the gas.** A signed operation has no gas field. Whoever submits it can pick a gas limit at which the vault's call succeeds while a gas-hungry sub-call inside the target runs out of gas, if the target tolerates that failure (for example a multicall with `allowFailure`). The operation then counts as done and uses its nonce. The signed recipient, amount and calldata cannot be changed, and a plain payment to an address without code is not affected. What a recipient with code does next can depend on the gas; that includes tokens and accounts that delegate to code (EIP-7702). Avoid targets that tolerate a failed sub-call. A test documents the behaviour.

**Other known limitations.** None of them lets anyone spend without both keys. Each has a test, and the next contract version addresses them ([plan](docs/plan-90-days.md)).

- `execute` copies everything the target returns. If a huge response uses up the gas, the operation rolls back and keeps its nonce.
- `transferToken` accepts a token that returns nothing. An account that delegates to an address without code passes as such a token, so check the token address before signing.
- The factory's `vaultAddress` also answers for deployed code that is not a key blob, although creating that vault would fail. Create a vault and run `qday check-vault` before funding it.

An internal review of the contracts and how each finding was handled is in [docs/security-review-2026-12.md](docs/security-review-2026-12.md). The verifier cannot validate a public key on-chain, so the key owner must generate and validate the key locally before funding a vault; the checks are listed there.

## Credits

- ML-DSA-44 verifier: [fireblocks-labs/evm-ml-dsa-verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier) (MIT)
- Signing: [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) (MIT)

## License

MIT

## Author

[sprmn24](https://github.com/sprmn24) · [@sprmn2024](https://x.com/sprmn2024)
