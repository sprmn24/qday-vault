// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";
import {QDayVault} from "../src/QDayVault.sol";
import {QDayVaultFactory} from "../src/QDayVaultFactory.sol";
import {PINNED_VERIFIER, PINNED_VERIFIER_CODEHASH} from "../src/Pins.sol";
import {MLDSADeployer} from "./utils/MLDSADeployer.sol";

/// The CLI checks live deployments against cli/src/constants.json. These
/// tests reproduce every value in that file from source, so the CLI, the
/// contracts and the deploy script cannot drift apart.
contract DeploymentTest is MLDSADeployer {
    string internal json;

    function setUp() public {
        json = vm.readFile("cli/src/constants.json");
    }

    function test_constantsMatchDeterministicDeployment() public {
        (MLDSA44Verifier verifier, QDayVaultFactory factory) = deployVerifierAndFactory();

        assertEq(vm.parseJsonAddress(json, ".create2Deployer"), CREATE2_DEPLOYER, "create2Deployer");
        assertEq(vm.parseJsonAddress(json, ".verifier"), address(verifier), "verifier");
        assertEq(vm.parseJsonAddress(json, ".verifier"), PINNED_VERIFIER, "verifier pin");
        assertEq(vm.parseJsonBytes32(json, ".verifierCodehash"), address(verifier).codehash, "verifierCodehash");
        assertEq(vm.parseJsonBytes32(json, ".verifierCodehash"), PINNED_VERIFIER_CODEHASH, "verifierCodehash pin");
        assertEq(vm.parseJsonAddress(json, ".factory"), address(factory), "factory");
        assertEq(vm.parseJsonBytes32(json, ".vaultCodehash"), keccak256(type(QDayVault).runtimeCode), "vaultCodehash");
    }

    /// Every vault has the same runtime code, whatever its keys, so a client
    /// can recognise a genuine vault by its code hash alone.
    function test_everyVaultHasTheSameCode() public {
        (, QDayVaultFactory factory) = deployVerifierAndFactory();
        bytes memory rawA = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        bytes memory rawB = vm.parseBytes(_readHex("test/fixtures/key-b.blob.hex"));
        string memory fixtures = vm.readFile("test/fixtures/mldsa44.json");
        address blobA = factory.registerKey(vm.parseJsonBytes(fixtures, ".publicKeyA"), rawA);
        address blobB = factory.registerKey(vm.parseJsonBytes(fixtures, ".publicKeyB"), rawB);

        QDayVault one = factory.createVault(makeAddr("a"), blobA, keccak256(rawA), bytes32("1"));
        QDayVault two = factory.createVault(makeAddr("b"), blobB, keccak256(rawB), bytes32("2"));
        assertEq(address(one).codehash, vm.parseJsonBytes32(json, ".vaultCodehash"));
        assertEq(address(two).codehash, address(one).codehash);
    }

    function deployVerifierAndFactory() internal returns (MLDSA44Verifier verifier, QDayVaultFactory factory) {
        deployVerifier();
        return deployCore();
    }
}
