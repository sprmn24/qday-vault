// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

// Deterministic deployment of the ML-DSA-44 verifier through the standard
// CREATE2 deployer (0x4e59b44847b379578588920cA78FbF26c0B4956C, zero salt).
// The same values are reproduced from source by test/Vault.t.sol and checked
// by script/DeployCore.s.sol after every deployment.

// Address of the pinned ML-DSA-44 verifier.
address constant PINNED_VERIFIER = 0x4AA4395406c2e388d28a65e9F9A88E8D08786D59;

// Runtime code hash of the pinned ML-DSA-44 verifier.
bytes32 constant PINNED_VERIFIER_CODEHASH = 0xe77847bca21e43821e2d1b0d89917aff52c36a13bfa91f16032a9d472ee3da8b;
