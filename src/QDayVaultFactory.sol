// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {QDayVault} from "./QDayVault.sol";

/// @title QDayVaultFactory
/// @notice Deploys prepared ML-DSA-44 public-key blobs and creates vaults at
///         deterministic addresses.
/// @dev    Nothing here proves that a blob is the correct preparation of a
///         genuine, non-degenerate public key; that check is too expensive
///         on-chain. The trust model is client-side derivation (shape (b) in
///         the verifier's SAFETY.md, section 3.1): the key owner generates the
///         key locally, validates it, computes the blob, and commits to the
///         blob's code hash when creating the vault or rotating to it.
///
///         For third parties, every blob address is bound to exactly one
///         (publicKey, blob) pair, because both are inputs to its CREATE2
///         address. `publicKeyHashOf(blob)` returns the hash of the public key
///         that was submitted with that blob. Look keys up by blob address,
///         never by public-key hash alone, and recompute the blob from the
///         public key before trusting it.
contract QDayVaultFactory {
    uint256 public constant PUBLIC_KEY_SIZE = 1_312;
    uint256 public constant PK_BLOB_SIZE = 20_545;

    /// @notice keccak256 of the raw public key submitted with each blob.
    mapping(address pkBlob => bytes32 publicKeyHash) public publicKeyHashOf;

    event KeyRegistered(address indexed pkBlob, bytes32 indexed publicKeyHash, bytes publicKey);
    event VaultCreated(address indexed vault, address indexed ecdsaSigner, address indexed pkBlob, bytes32 salt);

    error InvalidPublicKey();
    error InvalidKeyBlob();
    error InvalidSigner();
    error DeploymentFailed();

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

        publicKeyHashOf[pkBlob] = salt;
        emit KeyRegistered(pkBlob, salt, publicKey);
    }

    /// @notice Create a vault for the given keys, or return it if it already
    ///         exists. The address depends on all arguments, so a call that
    ///         lands first with the same arguments creates the same vault.
    /// @dev    A returned vault may have rotated its keys since creation.
    ///         Read its live `ecdsaSigner`, `pkBlob` and `pkBlobCodehash`
    ///         before funding it.
    function createVault(address ecdsaSigner, address pkBlob, bytes32 expectedPkBlobCodehash, bytes32 salt)
        external
        returns (QDayVault vault)
    {
        address predicted = vaultAddress(ecdsaSigner, pkBlob, expectedPkBlobCodehash, salt);
        if (predicted.code.length != 0) return QDayVault(payable(predicted));

        vault = new QDayVault{salt: salt}(ecdsaSigner, pkBlob, expectedPkBlobCodehash);
        emit VaultCreated(address(vault), ecdsaSigner, pkBlob, salt);
    }

    /// @notice Address `registerKey` deploys `blob` to.
    function keyAddress(bytes calldata publicKey, bytes calldata blob) external view returns (address) {
        return _predict(keccak256(publicKey), keccak256(_dataContractInitCode(blob)));
    }

    /// @notice Address `createVault` deploys to for the same arguments.
    ///         Reverts for arguments a vault can never be created with, as far
    ///         as can be told now: a zero signer, an empty or zero hash, or a
    ///         blob that is already deployed with a different code hash.
    /// @dev    This is a prediction, not a promise. If the blob is not yet
    ///         deployed, creation can still fail later. Deploy first and read
    ///         the vault's live keys before sending funds to it.
    function vaultAddress(address ecdsaSigner, address pkBlob, bytes32 expectedPkBlobCodehash, bytes32 salt)
        public
        view
        returns (address)
    {
        if (ecdsaSigner == address(0)) revert InvalidSigner();
        if (expectedPkBlobCodehash == bytes32(0) || expectedPkBlobCodehash == keccak256("")) revert InvalidKeyBlob();
        if (pkBlob.code.length != 0 && pkBlob.codehash != expectedPkBlobCodehash) revert InvalidKeyBlob();
        bytes memory initCode = abi.encodePacked(
            type(QDayVault).creationCode, abi.encode(ecdsaSigner, pkBlob, expectedPkBlobCodehash)
        );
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
