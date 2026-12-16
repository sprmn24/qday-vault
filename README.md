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

## Q-Day Challenge (planned)

A vault on QMS Testnet whose ECDSA private key is published. It simulates the day a quantum computer breaks ECDSA. If you can withdraw the funds with the ECDSA key alone, they are yours.

## Roadmap

- [ ] ML-DSA-44 verifier integrated, NIST ACVP vectors passing
- [ ] Vault and factory contracts with tests
- [ ] CLI: key generation, key validation, signing, submission
- [ ] Deployed and verified on QMS Testnet
- [ ] Q-Day Challenge vault
- [ ] Session keys for AI agents, granted and revoked with the post-quantum key

## Security

This is experimental code and has not been audited. The on-chain ML-DSA-44 verifier is unaudited research code from its authors. Public keys are checked for degenerate values before use, as the verifier's safety notes require.

## Credits

- ML-DSA-44 verifier: [fireblocks-labs/evm-ml-dsa-verifier](https://github.com/fireblocks-labs/evm-ml-dsa-verifier) (MIT)
- Signing: [@noble/post-quantum](https://github.com/paulmillr/noble-post-quantum) (MIT)

## License

MIT

## Author

[sprmn24](https://github.com/sprmn24) · [@sprmn2024](https://x.com/sprmn2024)
