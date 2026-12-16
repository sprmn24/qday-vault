// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";

/// Deploys the ML-DSA-44 verifier stack the same way the upstream repository
/// does: the Keccak-f[1600] helper as raw runtime code, one data contract per
/// public-key blob, then the verifier bound to the helper.
abstract contract MLDSADeployer is Test {
    /// Must match the helper code hash pinned inside MLDSA44Verifier.
    bytes32 internal constant F1600_CODEHASH = 0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;
    uint256 internal constant PK_BLOB_SIZE = 20_545;

    string internal constant HELPER_PATH = "lib/evm-ml-dsa-verifier/helpers/f1600_170.hex";

    function deployVerifier() internal returns (MLDSA44Verifier) {
        bytes memory runtime = vm.parseBytes(_readHex(HELPER_PATH));
        require(keccak256(runtime) == F1600_CODEHASH, "helper code hash mismatch");
        // PUSH2 len; DUP1; PUSH2 0x000b; PUSH0; CODECOPY; PUSH0; RETURN
        address helper = _create(abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime));
        require(helper.codehash == F1600_CODEHASH, "deployed helper code hash mismatch");
        return new MLDSA44Verifier(helper);
    }

    function deployBlob(bytes memory blob) internal returns (address at) {
        require(blob.length == PK_BLOB_SIZE, "unexpected blob size");
        // PUSH2 len; PUSH1 0x0e; PUSH1 0x00; CODECOPY; PUSH2 len; PUSH1 0x00; RETURN
        at = _create(abi.encodePacked(hex"61", uint16(blob.length), hex"600e60003961", uint16(blob.length), hex"6000f3", blob));
        require(at.code.length == PK_BLOB_SIZE, "deployed blob size mismatch");
    }

    function _readHex(string memory path) internal view returns (string memory) {
        string memory raw = vm.trim(vm.readFile(path));
        return vm.indexOf(raw, "0x") == 0 ? raw : string.concat("0x", raw);
    }

    function _create(bytes memory initCode) private returns (address at) {
        assembly ("memory-safe") {
            at := create(0, add(initCode, 32), mload(initCode))
        }
        require(at != address(0), "create failed");
    }
}
