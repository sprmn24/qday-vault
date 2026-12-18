// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";

/// Deploys the ML-DSA-44 verifier stack exactly as on a live chain: the
/// Keccak-f[1600] helper and the verifier both go through the standard
/// CREATE2 deployer with a zero salt, so their addresses and runtime code
/// match the constants pinned in QDayVault.
abstract contract MLDSADeployer is Test {
    /// Standard CREATE2 deployer, present on QMS Testnet and most EVM chains.
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;
    bytes internal constant CREATE2_DEPLOYER_CODE =
        hex"7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3";

    /// Must match the helper code hash pinned inside MLDSA44Verifier.
    bytes32 internal constant F1600_CODEHASH = 0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;
    uint256 internal constant PK_BLOB_SIZE = 20_545;

    string internal constant HELPER_PATH = "lib/evm-ml-dsa-verifier/helpers/f1600_170.hex";

    function helperInitCode() internal view returns (bytes memory) {
        bytes memory runtime = vm.parseBytes(_readHex(HELPER_PATH));
        require(keccak256(runtime) == F1600_CODEHASH, "helper code hash mismatch");
        // PUSH2 len; DUP1; PUSH2 0x000b; PUSH0; CODECOPY; PUSH0; RETURN
        return abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime);
    }

    function verifierInitCode(address helper) internal pure returns (bytes memory) {
        return abi.encodePacked(type(MLDSA44Verifier).creationCode, abi.encode(helper));
    }

    function create2Address(bytes memory initCode) internal pure returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(hex"ff", CREATE2_DEPLOYER, bytes32(0), keccak256(initCode)))))
        );
    }

    function deployVerifier() internal returns (MLDSA44Verifier) {
        if (CREATE2_DEPLOYER.code.length == 0) vm.etch(CREATE2_DEPLOYER, CREATE2_DEPLOYER_CODE);
        address helper = _deployViaCreate2Deployer(helperInitCode());
        require(helper.codehash == F1600_CODEHASH, "deployed helper code hash mismatch");
        return MLDSA44Verifier(_deployViaCreate2Deployer(verifierInitCode(helper)));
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

    function _deployViaCreate2Deployer(bytes memory initCode) private returns (address at) {
        at = create2Address(initCode);
        if (at.code.length != 0) return at;
        (bool ok, bytes memory ret) = CREATE2_DEPLOYER.call(abi.encodePacked(bytes32(0), initCode));
        require(ok && ret.length == 20 && address(bytes20(ret)) == at, "CREATE2 deployment failed");
    }

    function _readHex(string memory path) internal view returns (string memory) {
        string memory raw = vm.trim(vm.readFile(path));
        return vm.indexOf(raw, "0x") == 0 ? raw : string.concat("0x", raw);
    }
}
