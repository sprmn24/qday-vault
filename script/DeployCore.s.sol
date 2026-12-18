// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";
import {PINNED_VERIFIER, PINNED_VERIFIER_CODEHASH} from "../src/Pins.sol";
import {QDayVaultFactory} from "../src/QDayVaultFactory.sol";
import {CoreDeployer} from "./CoreDeployer.sol";

/// Deploys the ML-DSA-44 verifier and the vault factory at their deterministic
/// addresses, skipping anything already deployed, and checks the result
/// against the constants pinned in src/Pins.sol.
///
///   forge script script/DeployCore.s.sol --rpc-url <url> --account <name> --broadcast
contract DeployCore is Script, CoreDeployer {
    function run() external returns (MLDSA44Verifier verifier, QDayVaultFactory factory) {
        vm.startBroadcast();
        (verifier, factory) = deployCore();
        vm.stopBroadcast();

        require(address(verifier) == PINNED_VERIFIER, "verifier address differs from pin");
        require(address(verifier).codehash == PINNED_VERIFIER_CODEHASH, "verifier code hash differs from pin");

        // The CLI trusts cli/src/constants.json; refuse a deployment it would reject.
        string memory json = vm.readFile("cli/src/constants.json");
        require(
            address(factory) == vm.parseJsonAddress(json, ".factory"), "factory address differs from constants.json"
        );
        require(
            address(factory).codehash == vm.parseJsonBytes32(json, ".factoryCodehash"),
            "factory code hash differs from constants.json"
        );

        console.log("chain id:  ", block.chainid);
        console.log("verifier:  ", address(verifier));
        console.log("factory:   ", address(factory));
    }
}
