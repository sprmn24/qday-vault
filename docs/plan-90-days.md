# 90-day plan

Starting point: the vault, factory and ML-DSA-44 verifier are live on QMS
Testnet 2, with a CLI and a public [Q-Day Challenge](../challenge/README.md).
Day 1 is the start of the program cohort.

## Days 1-30: from vault to account

- Vault v2 with a signed gas field, which closes the known limitation QV-01,
  and an explicit check that rejects a zero ECDSA signer. It also closes the
  other known limitations in the README: bounded return data, stricter token
  checks and stricter address predictions.
- An ERC-4337 account that uses the same two signatures and the same pinned
  verifier.
- Gas and calldata measurements for both, published in this repository.

**Done when** both are deployed and verified on QMS Testnet, the end-to-end
test covers them in CI, and the review of the new code is published.

## Days 31-60: session keys and a web page

- Session keys for AI agents and apps: a spending limit, allowed targets and
  an expiry. Granting or revoking one needs both owner keys.
- A web page to create and check a vault. Keys are generated in the browser
  and never leave it.

**Done when** an agent makes a payment within its limit on QMS Testnet, a
payment over the limit is rejected on-chain, and someone new to the project
can create a vault without the command line.

## Days 61-90: users and mainnet readiness

- A second challenge, with a session key published as well as the ECDSA key.
- Integration help for other projects building on QMS.
- A mainnet readiness list. The verifier is unaudited, so an external audit
  comes before any real funds.

**Done when** at least 10 vaults have been created by other people, at least
one other project uses the vault or the verifier on QMS Testnet, and the
readiness list is published.

## How progress is measured

Vaults, withdrawals and rejected attacks are public on
[QMSScan](https://testnet.qmsscan.io/address/0xb21681700121d9Eb2c0eeC36430AC9620D149Bab).
Vaults created by the author are not counted as users.
