# Security review, December 2026

Internal review of the vault contracts at commit `45fb328`, with the pinned
verifier at `cca262b`. This file records each finding and how it was handled.

## Result

No path was found that moves funds or changes vault state with the ECDSA key
alone in a correctly set-up vault. Replay (nonce, vault, chain), signature
malleability for both schemes, reentrancy, front-running, CREATE2 address
squatting and gas-limit tricks were reviewed with no finding.

The open risks were about **set-up**: the vault did not itself prove that it
uses the genuine verifier and a genuine, validated key. Those are fixed below
or moved to explicit client-side checks.

## Findings

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| QDV-01 | High | Vault creation and rotation accepted any correctly sized key blob, including one that does not match the claimed public key | **Fixed on-chain and moved to the client.** Creation and rotation now commit to the blob's code hash, so the signers approve the exact bytes. The factory records which public key each blob address was submitted with (`publicKeyHashOf`). Validating the key itself (genuine key generation, degeneracy floor, byte-for-byte `prepare(pk)`) is a client-side check; see "Client-side checks". |
| QDV-02 | High | The verifier was any contract with code | **Fixed.** The verifier is deployed through the standard CREATE2 deployer, so its address and runtime are the same on every chain that has that deployer. The vault pins both as constants and re-checks the code hash before every verification. A test reproduces the address from source. |
| QDV-03 | Medium | The JavaScript digest code accepted imprecise numbers and malformed addresses | **Fixed.** Strict parsing: unsafe JavaScript numbers, empty strings, non-20-byte addresses and odd-length hex now throw. Unit tests cover each case and pin a digest computed independently with `cast`. |
| QDV-04 | Low | A token returning `false` let a signed call consume its nonce without transferring | **Fixed.** New `transferToken`, callable only through `execute`, reverts unless the token reports success; it also supports tokens that return nothing. Raw calls keep EVM semantics, documented and tested. |
| QDV-05 | Low | Factory lookups could mislead a funder | **Fixed and documented.** `vaultAddress` reverts for arguments no vault can be created with. `createVault` documents that a returned vault may have rotated keys; clients must read live keys before funding. |
| QDV-06 | Informational | Restoring an earlier key pair could revive an operation signed in advance | **Fixed.** Every operation now signs a `keyEpoch` that increases on each rotation. |
| QDV-07 | Informational | Token allowances granted earlier survive key publication and rotation | **Documented.** The challenge vault is created fresh and never grants allowances. |

The review also listed properties that were claimed but not tested. All of
them now have tests, most importantly the published-key cases: with the ECDSA
key known, re-signing a changed `to`, `value`, `data`, `deadline`, nonce,
vault or chain does not let a genuine ML-DSA-44 signature carry over.

## Client-side checks

The verifier cannot afford to validate a public key on-chain, so the key owner
does it before funding a vault or signing a rotation (shape (b) in
`lib/evm-ml-dsa-verifier/docs/SAFETY.md`, section 3.1):

1. Generate the ML-DSA-44 key locally from a private random seed.
2. Refuse degenerate keys using the centred-lift criterion from SAFETY.md.
3. Compute `prepare(pk)` locally and compare it byte for byte with the code at
   the blob address; commit to its hash when creating or rotating.
4. Check that the verifier at the pinned address has the pinned code hash.
5. Read the vault's live keys, and use a fresh vault with no token allowances.

`qday keygen`, `qday check-key` and `qday check-vault` perform these checks; see the README. Token allowances (item 5) cannot be read generically on-chain, so `check-vault` prints a reminder.

## Fix verification

A second review of the fixes (commits `45fb328..334e53c`) found QDV-01, -02,
-03, -04 and -06 resolved, QDV-07 resolved for the challenge procedure, and
QDV-05 partly resolved. It reproduced both verifier constants from source and
confirmed that the Solidity and JavaScript digests agree, including a non-zero
key epoch and the largest `uint256` values.

Its verdict: ready to deploy to QMS Testnet for a public challenge with the
vault's ECDSA key published, provided the key owner performs the client-side
checks above.

Follow-up changes after that review:

| Item | Change |
|---|---|
| QDV-05 | `vaultAddress` now also reverts when the blob is already deployed with a different code hash, and documents that it is a prediction: deploy first and read the live keys before funding. |
| Token return data (informational) | `transferToken` copies at most 32 bytes of return data, so an oversized response cannot waste gas. Tested with a 100,000-byte response and with an address that has no code. |
| QDV-06 test gap | The rotation test now also shows that, after restoring an earlier key pair, a freshly made ECDSA signature does not make a stale ML-DSA-44 signature acceptable. |
