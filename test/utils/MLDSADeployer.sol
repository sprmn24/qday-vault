// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";
import {CoreDeployer} from "../../script/CoreDeployer.sol";

/// Test-side wrapper around the deterministic deployment used on live chains.
abstract contract MLDSADeployer is Test, CoreDeployer {
    bytes internal constant CREATE2_DEPLOYER_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";
    uint256 internal constant PK_BLOB_SIZE = 20_545;

    function deployVerifier() internal returns (MLDSA44Verifier verifier) {
        if (CREATE2_DEPLOYER.code.length == 0) vm.etch(CREATE2_DEPLOYER, CREATE2_DEPLOYER_CODE);
        (verifier,) = deployCore();
    }

    function deployBlob(bytes memory blob) internal returns (address at) {
        require(blob.length == PK_BLOB_SIZE, "unexpected blob size");
        // PUSH2 len; PUSH1 0x0e; PUSH1 0x00; CODECOPY; PUSH2 len; PUSH1 0x00; RETURN
        bytes memory initCode =
            abi.encodePacked(hex"61", uint16(blob.length), hex"600e60003961", uint16(blob.length), hex"6000f3", blob);
        assembly ("memory-safe") {
            at := create(0, add(initCode, 32), mload(initCode))
        }
        require(at != address(0) && at.code.length == PK_BLOB_SIZE, "blob deployment failed");
    }
}
