// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IMLDSAVerifier} from "mldsa/IMLDSAVerifier.sol";
import {QDayVault} from "./QDayVault.sol";

/// @title QDayVaultFactory
/// @notice Registers prepared ML-DSA-44 public keys and creates vaults at
///         deterministic addresses.
/// @dev    The verifier cannot check on-chain that a blob is the correct
///         preparation of a genuine public key; that check is too expensive.
///         `registerKey` therefore publishes the raw 1,312-byte public key in
///         an event, so anyone can recompute the blob off-chain and compare it
///         with the deployed code before trusting a vault.
contract QDayVaultFactory {
    uint256 public constant PUBLIC_KEY_SIZE = 1_312;
    uint256 public constant PK_BLOB_SIZE = 20_545;

    IMLDSAVerifier public immutable verifier;

    event KeyRegistered(address indexed pkBlob, bytes32 indexed publicKeyHash, bytes publicKey);
    event VaultCreated(address indexed vault, address indexed ecdsaSigner, address indexed pkBlob, bytes32 salt);

    error InvalidPublicKey();
    error InvalidKeyBlob();
    error DeploymentFailed();

    constructor(IMLDSAVerifier verifier_) {
        verifier = verifier_;
    }

    /// @notice Deploy `blob` as a data contract, or return the existing one.
    /// @param publicKey Standard 1,312-byte ML-DSA-44 public key.
    /// @param blob      Output of the verifier's prepare step for `publicKey`.
    function registerKey(bytes calldata publicKey, bytes calldata blob) external returns (address pkBlob) {
        if (publicKey.length != PUBLIC_KEY_SIZE) revert InvalidPublicKey();
        if (blob.length != PK_BLOB_SIZE || blob[0] != 0x00) revert InvalidKeyBlob();

        bytes memory initCode = _dataContractInitCode(blob);
        bytes32 salt = keccak256(publicKey);
        pkBlob = _predict(salt, keccak256(initCode));
        if (pkBlob.code.length != 0) return pkBlob;

        address deployed;
        assembly ("memory-safe") {
            deployed := create2(0, add(initCode, 32), mload(initCode), salt)
        }
        if (deployed == address(0) || deployed != pkBlob) revert DeploymentFailed();

        emit KeyRegistered(pkBlob, salt, publicKey);
    }

    /// @notice Create a vault for the given keys, or return it if it already
    ///         exists. The address depends on all three arguments, so a call
    ///         that lands first with the same arguments creates the same vault.
    function createVault(address ecdsaSigner, address pkBlob, bytes32 salt) external returns (QDayVault vault) {
        address predicted = vaultAddress(ecdsaSigner, pkBlob, salt);
        if (predicted.code.length != 0) return QDayVault(payable(predicted));

        vault = new QDayVault{salt: salt}(verifier, ecdsaSigner, pkBlob);
        emit VaultCreated(address(vault), ecdsaSigner, pkBlob, salt);
    }

    /// @notice Address `registerKey` deploys `blob` to.
    function keyAddress(bytes calldata publicKey, bytes calldata blob) external view returns (address) {
        return _predict(keccak256(publicKey), keccak256(_dataContractInitCode(blob)));
    }

    /// @notice Address `createVault` deploys to for the same arguments.
    function vaultAddress(address ecdsaSigner, address pkBlob, bytes32 salt) public view returns (address) {
        bytes memory initCode =
            abi.encodePacked(type(QDayVault).creationCode, abi.encode(verifier, ecdsaSigner, pkBlob));
        return _predict(salt, keccak256(initCode));
    }

    /// Init code that returns `data` verbatim as the deployed code:
    /// PUSH2 len; PUSH1 0x0e; PUSH1 0x00; CODECOPY; PUSH2 len; PUSH1 0x00; RETURN
    function _dataContractInitCode(bytes calldata data) private pure returns (bytes memory) {
        return abi.encodePacked(hex"61", uint16(data.length), hex"600e60003961", uint16(data.length), hex"6000f3", data);
    }

    function _predict(bytes32 salt, bytes32 initCodeHash) private view returns (address) {
        return address(uint160(uint256(keccak256(abi.encodePacked(hex"ff", address(this), salt, initCodeHash)))));
    }
}
