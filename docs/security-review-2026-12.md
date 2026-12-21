# Security review, December 2026

Internal review of the vault contracts at commit `45fb328`, with the pinned
verifier at `cca262b`. This file records each finding and how it was handled.

## Result

No path was found that moves funds or changes vault state with the ECDSA key
alone in a correctly set-up vault. Replay (nonce, vault, chain), signature
malleability for both schemes, reentrancy, front-running and CREATE2 address
squatting were reviewed with no finding. A later review found that the
submitter's choice of gas limit can degrade an operation whose target tolerates
a failed sub-call (QV-01 below); it cannot move value without both keys.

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
| QDV-05 | Low | Factory lookups could mislead a funder | **Fixed and documented.** `vaultAddress` reverts for a zero signer, a zero or empty-code hash, and a deployed blob whose code hash differs. It still returns a prediction when the verifier or the blob is not deployed yet, as its NatSpec states. `createVault` documents that a returned vault may have rotated keys; clients must read live keys before funding. |
| QDV-06 | Informational | Restoring an earlier key pair could revive an operation signed in advance | **Fixed.** Every operation now signs a `keyEpoch` that increases on each rotation. |
| QDV-07 | Informational | Token allowances granted earlier survive key publication and rotation | **Documented.** The challenge vault is created fresh and never grants allowances. |

The review also listed properties that were claimed but not tested. Those
now have tests, most importantly the published-key cases: with the ECDSA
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

## CLI review

A separate review of the CLI, deploy script and end-to-end script (commits
`11f2b01..9d1e608`) found eleven issues, none in the contracts. All are fixed:

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| CLI-01 | High | A malformed secret file was echoed in the error message | Secret files have their own parser; errors name the file, never the contents. Tested. |
| CLI-02 | High | Suggested shell commands interpolated unquoted paths | Every path in a suggested command is shell-quoted. |
| CLI-03 | High | One unverified node controlled the checks and the signing domain | The expected chain ID is required (19480 by default) and all state is read at one block. The remaining trust in the node is documented. |
| CLI-04 | Medium | Owner checks could pass with key material missing | Owner mode fails when any key file is missing; public mode reports skipped checks as SKIP; the vault's blob is compared with `prepare(pk)` byte for byte. Tested. |
| CLI-05 | Medium | Key generation could leave a partial directory | Any existing path, even an empty directory, is refused, and a failure removes what was written. Tested. The final review found a narrow race in the first fix (QV-06); `keygen` now creates the directory itself, which fails atomically if anything exists. |
| CLI-06 | Medium | `sign --out` could overwrite key files | Output files are created exclusively with mode 0600. Tested. |
| CLI-07 | Medium | `--allow-key-mismatch` could release a usable ML-DSA-44 signature | The option is removed; the end-to-end attack calldata is built by a separate test harness. Tested. |
| CLI-08 | Medium | External ECDSA signing used a moving deadline and accepted high `s` | A typed-data flow with a fixed `--deadline`; external signatures are fully validated before any ML-DSA-44 signature is made. Tested end to end with `cast` as the wallet. |
| CLI-09 | Medium | Publishing challenge files could include the seed | `.gitignore` excludes key files; the README lists which files may be published. |
| CLI-10 | Medium | The deploy script did not check the factory | The CREATE2 deployer's code and the factory's address and code are checked, also for an existing deployment. The refusal of a non-standard deployer is tested. These checks run in forge's simulation, so `qday check-deployment` repeats them against the chain (QV-05). |
| CLI-11 | Low | The end-to-end script could talk to a node already on its port | It refuses an occupied port, binds to loopback, and fails if the local node does not start. |

## Final review

A final internal review of the whole repository at `1e03185`, including
the live challenge vault, concluded that the Q-Day property holds: with the
published ECDSA key, all public data and the genuine withdrawal's signatures,
no one can make the vault spend, or change its keys, without a valid
ML-DSA-44 signature for that operation. (Anyone can deposit, and anyone can
submit an operation that both keys have already signed.) It rests on the verifier being sound,
the ML-DSA-44 key being generated honestly and kept secret, and that key being
used for this vault only.

The review reproduced the challenge vault's address, blob and signer from the
committed files, ran the attack and a direct `rotateKeys` against a local
replica (both rejected), tried 21 structured re-encodings and 448 hint-byte
mutations of the genuine ML-DSA-44 signature (all rejected), and found no
Critical, High or Medium issue.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| QV-01 | Low | The submitter chooses the gas, so a target that tolerates a failed sub-call can succeed without doing its work, using the nonce | **Documented.** Fixing it needs a signed gas field, which changes the vault code; the deployed vaults keep the current code. A plain payment to an address without code is not affected. A test shows the behaviour and the README describes it as a known limitation. |
| QV-02 | Low | `check-vault` trusted the code hash, but the genuine code can be placed elsewhere with forged storage, for example a zero ECDSA signer | **Fixed in the CLI.** `check-vault` also requires a non-zero signer and a 20,545-byte blob with the 0x00 prefix, compares the signer with `--ecdsa-address` in public mode, and with `--salt` checks that the pinned factory created the vault. The end-to-end run builds such a forged contract and shows it refused. A contract-side check (reject a recovered zero address) is noted for the next version. |
| QV-03 | Low | Owners who sign ECDSA in a wallet could not run `check-vault --dir`, and the public check never compared the ECDSA signer | **Fixed.** Without `ecdsa.key`, the signer is compared with `public.json`; public mode takes `--ecdsa-address`. Tested end to end. |
| QV-04 | Low | The pinned code hashes depended on forge adding a remapping automatically | **Fixed.** All remappings are declared and auto-detection is off; the pins are unchanged. CI pins the Foundry nightly. |
| QV-05 | Info | The deploy script's checks ran only in simulation | **Fixed.** `qday check-deployment` checks the chain; the end-to-end run uses it. |
| QV-06 | Info | `keygen` could replace an empty directory created during the run | **Fixed.** `keygen` creates the directory with `mkdir`, which fails if anything exists. |
| QV-07 | Info | Addresses were accepted in any case without a checksum check | **Fixed.** Mixed-case addresses must be valid EIP-55. Tested. |
| QV-08 | Info | `sign` would sign a key rotation without validating the new key | **Fixed.** A rotation is only signed with `--new-dir`; the new key must pass every owner check and match the calldata's signer, blob address and hash, and the blob must be deployed. Tested end to end, including a live rotation. |
| QV-09 | Info | A lying node could get the owner to sign for a future nonce | **Mitigated.** `--nonce` and `--key-epoch` refuse to sign unless the node reports exactly those values; plain `http://` is refused for remote nodes. The remaining trust is documented. |
| QV-10 | Info | The verifier is unaudited and its Keccak helper core has no published generator | **Documented** in the README's Security section. Pinning by code hash proves that the code is the pinned code when it is checked, not that it is correct. |
| QV-11 | Info | `ffi` was on for deployment; CI used a floating nightly and actions pinned by tag | **Fixed.** Deployment runs with `ffi` off; CI pins the Foundry nightly and every action by commit SHA, with read-only permissions. |

It also listed documentation that overstated what was tested or checked. The
README and the challenge page were corrected, and the gaps it named now have
tests: malformed ECDSA signatures (`v` outside 27 and 28, `r = 0`), a call to
the vault's own `execute`, two operations in one transaction, deposits with a
2,300 gas stipend, unknown selectors, the degenerate-key window and the floor
boundary, the public check of a vault, the wallet signing flow without
`ecdsa.key`, and the on-chain deployment check.

## Follow-up review

A further internal review at `45ff255` covered the contracts, the CLI and the
documentation. It found no way to spend from a genuine vault without both
signatures. It did not try to bypass the ML-DSA-44 verifier itself. It
reproduced the pinned addresses and code hashes from source, and the challenge
vault's address offline. The contracts are unchanged, so the published source
is still the deployed code.

| ID | Severity | Finding | Resolution |
|---|---|---|---|
| R-01 | Medium | `check-vault --salt` reported success for a rotated vault, whose provenance cannot be established, and did not check the factory's code | **Fixed.** Provenance that was asked for and cannot be established is a failure. The factory's code hash is checked at the same block. Tested end to end. |
| R-02 | Medium | `check-key --dir` did not compare `public.json`, which deployment reads, with the keys | **Fixed.** Every value is recomputed from the key files. Tested. |
| R-03 | Low | A malformed `public.json` could turn the signer comparison into a skipped check | **Fixed.** It must be an object with a valid, non-zero `ecdsaAddress`. Tested. |
| R-04 | Medium | A rotation to a wallet address was signed without evidence that the owner controls it, which could lock the vault | **Fixed.** Without `ecdsa.key`, the new wallet must sign an EIP-712 message that covers the vault, the new keys and the nonce. A rotation with a value is refused. Tested end to end. |
| R-05 | Low | The CLI followed redirects from the node | **Fixed.** Redirects are refused. Tested. |
| R-06 | Low | Related reads were tied to a block height, which can name different blocks | **Fixed.** Reads name the block by hash (EIP-1898) and fail if the node cannot serve it. Tested. |
| R-07 | Low | `execute` copies unbounded return data | **Documented and tested**; to be fixed in the next contract version. The operation rolls back and keeps its nonce. |
| R-08 | Low | `vaultAddress` answers for deployed code that is not a key blob | **Documented and tested**; to be fixed in the next contract version. Creation reverts. |
| R-09 | Low | An account that delegates to an address without code passes as a token that returns nothing | **Documented and tested**; to be fixed in the next contract version. |
| R-10 | Low | Commands accepted options they do not use, such as `sign --salt` | **Fixed.** Each command refuses options it does not use. Tested. |
| R-11 | Info | `check-deployment` did not check the Keccak helper | **Fixed.** It is pinned and checked. The end-to-end run replaces each contract in turn and expects a failure. |
| R-12 | Low | The deploy script's documented command ran with `ffi` on | **Fixed.** `ffi` is off by default and only the tests turn it on. |

It also asked for narrower wording in several places and named untested cases.
The README and this file were corrected. New tests cover a wrong expected
signer, a wrong key epoch and a replacement key blob that is not deployed yet.
