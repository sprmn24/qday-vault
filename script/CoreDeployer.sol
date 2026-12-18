// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {CommonBase} from "forge-std/Base.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";
import {QDayVaultFactory} from "../src/QDayVaultFactory.sol";

/// Deterministic deployment of the shared contracts. The Keccak-f[1600]
/// helper, the ML-DSA-44 verifier and the factory all go through the standard
/// CREATE2 deployer with a zero salt, so they land at the same addresses with
/// the same code on every chain that has that deployer. Used by the deploy
/// script and by the tests, so both deploy exactly the same bytes.
abstract contract CoreDeployer is CommonBase {
    /// Standard CREATE2 deployer, present on QMS Testnet, anvil and most EVM chains.
    address internal constant CREATE2_DEPLOYER = 0x4e59b44847b379578588920cA78FbF26c0B4956C;

    /// Runtime code hash of the standard CREATE2 deployer. Deploying through a
    /// different contract at that address could return addresses without code.
    bytes32 internal constant CREATE2_DEPLOYER_CODEHASH =
        0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989;

    /// Must match the helper code hash pinned inside MLDSA44Verifier.
    bytes32 internal constant F1600_CODEHASH = 0x4afb4435879cdf8e50474c7aab2bc3a679caed432550ad6dba64f509309a817b;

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

    function factoryInitCode() internal pure returns (bytes memory) {
        return type(QDayVaultFactory).creationCode;
    }

    function create2Address(bytes memory initCode) internal pure returns (address) {
        return address(
            uint160(uint256(keccak256(abi.encodePacked(hex"ff", CREATE2_DEPLOYER, bytes32(0), keccak256(initCode)))))
        );
    }

    /// Deploys whatever is missing and returns the addresses. Idempotent.
    function deployCore() internal returns (MLDSA44Verifier verifier, QDayVaultFactory factory) {
        require(CREATE2_DEPLOYER.codehash == CREATE2_DEPLOYER_CODEHASH, "standard CREATE2 deployer missing");
        address helper = _deployViaCreate2Deployer(helperInitCode());
        require(helper.codehash == F1600_CODEHASH, "deployed helper code hash mismatch");
        verifier = MLDSA44Verifier(_deployViaCreate2Deployer(verifierInitCode(helper)));
        factory = QDayVaultFactory(_deployViaCreate2Deployer(factoryInitCode()));
        // Holds for a fresh deployment and for one found already in place.
        require(
            address(factory).codehash == keccak256(type(QDayVaultFactory).runtimeCode), "factory code hash mismatch"
        );
    }

    function _deployViaCreate2Deployer(bytes memory initCode) internal returns (address at) {
        at = create2Address(initCode);
        if (at.code.length != 0) return at;
        (bool ok, bytes memory ret) = CREATE2_DEPLOYER.call(abi.encodePacked(bytes32(0), initCode));
        // The deployer returns exactly the 20-byte address, checked first.
        // forge-lint: disable-next-line(unsafe-typecast)
        require(ok && ret.length == 20 && address(bytes20(ret)) == at, "CREATE2 deployment failed");
    }

    function _readHex(string memory path) internal view returns (string memory) {
        string memory raw = vm.trim(vm.readFile(path));
        return vm.indexOf(raw, "0x") == 0 ? raw : string.concat("0x", raw);
    }
}
