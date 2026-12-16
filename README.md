# Q-Day Vault

A two-key vault for QMS Network. Every withdrawal needs two signatures:

- an **ECDSA** signature, the key every wallet uses today
- an **ML-DSA-44** signature (NIST FIPS 204), which is post-quantum

The vault contract verifies both on-chain. A leaked or broken ECDSA key alone cannot move funds.

> **Status:** in development. Target network: QMS Testnet 2 (chain ID 19480).
> Not audited. Do not use with real funds.

## Why

QMS finalizes blocks with a hybrid of a NIST post-quantum signature and a classical one. User accounts on QMS still rely on ECDSA alone: whoever holds the ECDSA key controls the account.

Q-Day Vault brings the same hybrid idea to the account layer, today, without waiting for protocol changes.

## How it works

1. The owner creates a vault with an ECDSA address and an ML-DSA-44 public key.
2. The public key is validated and prepared once, then stored as a data contract.
3. To withdraw, the owner signs the operation with both keys. Anyone can submit it.
4. The vault checks the nonce, chain ID and its own address, verifies the ECDSA signature, verifies the ML-DSA-44 signature on-chain, and only then executes.

Both keys sign the same [EIP-712](https://eips.ethereum.org/EIPS/eip-712) digest:

```
Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline)
domain: name "QDayVault", version "1", chainId, verifyingContract = the vault
```

Every administrative action, including key rotation, is itself an `execute` call to the vault, so it needs both keys.

| Contract | Purpose |
|---|---|
| [`QDayVault`](src/QDayVault.sol) | Holds funds; runs an operation only when both signatures are valid |
| [`QDayVaultFactory`](src/QDayVaultFactory.sol) | Registers prepared ML-DSA-44 keys and creates vaults at deterministic addresses |

## Q-Day Challenge (planned)

A vault on QMS Testnet whose ECDSA private key is published. It simulates the day a quantum computer breaks ECDSA. If you can withdraw the funds with the ECDSA key alone, they are yours.

## Roadmap

- [x] ML-DSA-44 verifier integrated, NIST ACVP vectors passing
- [x] Vault and factory contracts with tests
- [ ] CLI: key generation, key validation, signing, submission
- [ ] Deployed and verified on QMS Testnet
- [ ] Q-Day Challenge vault
- [ ] Session keys for AI agents, granted and revoked with the post-quantum key

## Build and test

Requires [Foundry](https://getfoundry.sh) (nightly, for the `osaka` EVM target) and Node.js 22.

```bash
git clone --recursive https://github.com/sprmn24/qday-vault.git
cd qday-vault
forge test -vv
```

What the tests cover today (34 tests):

- **The Q-Day property.** With the ECDSA key known to an attacker, neither withdrawing nor rotating keys works without the vault's ML-DSA-44 key.
- **Both keys are required.** A valid ML-DSA-44 signature with the wrong ECDSA key is rejected too.
- **Replay protection.** A used operation, the same operation on another vault, and the same operation on another chain are all rejected.
- **Signature rules.** Expired deadlines, changed fields, malleable (high-s) and malformed ECDSA signatures are rejected.
- **Execution.** Native transfers, token transfers, relayed submission, failed calls (nonce not consumed) and reentrancy.
- **Key rotation**, only through a two-key operation, after which the old keys stop working.
- **Factory.** Deterministic addresses, idempotent key registration and vault creation, published public keys.
- **Interop.** Operation digests are computed by the CLI code in JavaScript and must equal the contract's. ML-DSA-44 signatures come from `@noble/post-quantum`.

Gas (execution only, measured in the tests; a transaction adds the base cost and calldata): one `execute` with a native transfer and both signatures verified is about 1.30M; registering a key is about 4.19M, once per key.

The verifier's own suite (320 tests: NIST ACVP vectors, Wycheproof, fuzzing) passes at the pinned commit; run it from `lib/evm-ml-dsa-verifier` as described in its README.

Test fixtures are generated from fixed public seeds and are reproducible:

```bash
npm --prefix cli ci
npm --prefix cli run fixtures
git diff --exit-code test/fixtures
```

## Security

This is experimental code and has not been audited. The on-chain ML-DSA-44 verifier is unaudited research code from its authors. Public keys are checked for degenerate values before use, as the verifier's safety notes require.

## Credits

- ML-DSA-44 verifier: [fireblocks-labs/evm-ml-dsa-verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier) (MIT)
- Signing: [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) (MIT)

## License

MIT

## Author

[sprmn24](https://github.com/sprmn24) · [@sprmn2024](https://x.com/sprmn2024)
