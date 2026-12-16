// SPDX-License-Identifier: MIT
pragma solidity 0.8.30;

import {IMLDSAVerifier} from "mldsa/IMLDSAVerifier.sol";

/// @title QDayVault
/// @notice A vault that moves funds only when two signatures over the same
///         EIP-712 digest are valid: an ECDSA (secp256k1) signature and an
///         ML-DSA-44 (FIPS 204) signature. Both are verified on-chain, so a
///         leaked or broken ECDSA key alone cannot move anything.
/// @dev    Every state change, including key rotation, goes through `execute`.
///         Anyone may submit a signed operation; the signatures, not the
///         sender, authorise it.
contract QDayVault {
    // ------------------------------------------------------------------ EIP-712

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("QDayVault");
    bytes32 private constant VERSION_HASH = keccak256("1");

    /// @notice Type of the operation both keys sign.
    bytes32 public constant EXECUTE_TYPEHASH =
        keccak256("Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline)");

    // ---------------------------------------------------------------- constants

    /// secp256k1 n / 2. Signatures with a larger s are rejected (EIP-2).
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// Size of a prepared ML-DSA-44 public-key blob, including its 0x00 prefix.
    uint256 internal constant PK_BLOB_SIZE = 20_545;

    /// Transient-storage slot of the reentrancy lock.
    bytes32 private constant LOCK_SLOT = keccak256("qday-vault.lock");

    // -------------------------------------------------------------------- state

    /// @notice On-chain ML-DSA-44 verifier.
    IMLDSAVerifier public immutable verifier;

    /// @notice Address whose ECDSA signature is required.
    address public ecdsaSigner;

    /// @notice Data contract holding the prepared ML-DSA-44 public key.
    address public pkBlob;

    /// @notice Code hash of `pkBlob` at the time it was set.
    bytes32 public pkBlobCodehash;

    /// @notice Number of operations executed so far; the next operation must
    ///         be signed with this value.
    uint256 public nonce;

    // ------------------------------------------------------------------- events

    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bytes32 dataHash);
    event KeysSet(address indexed ecdsaSigner, address indexed pkBlob, bytes32 pkBlobCodehash);
    event Received(address indexed from, uint256 amount);

    // ------------------------------------------------------------------- errors

    error Expired();
    error BadEcdsaSignature();
    error BadMldsaSignature();
    error OnlySelf();
    error Reentrancy();
    error InvalidSigner();
    error InvalidKeyBlob();
    error InvalidVerifier();
    error CallFailed(bytes returnData);

    // --------------------------------------------------------------- modifiers

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    modifier nonReentrant() {
        bytes32 slot = LOCK_SLOT;
        uint256 locked;
        assembly ("memory-safe") {
            locked := tload(slot)
        }
        if (locked != 0) revert Reentrancy();
        assembly ("memory-safe") {
            tstore(slot, 1)
        }
        _;
        assembly ("memory-safe") {
            tstore(slot, 0)
        }
    }

    // ------------------------------------------------------------- constructor

    constructor(IMLDSAVerifier verifier_, address ecdsaSigner_, address pkBlob_) {
        if (address(verifier_).code.length == 0) revert InvalidVerifier();
        verifier = verifier_;
        _setKeys(ecdsaSigner_, pkBlob_);
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // --------------------------------------------------------------- execution

    /// @notice Perform `to.call{value: value}(data)` if both signatures over
    ///         the operation's EIP-712 digest are valid.
    /// @param deadline       Last timestamp at which the operation is valid.
    /// @param ecdsaSignature 65-byte (r, s, v) signature by `ecdsaSigner`.
    /// @param mldsaSignature 2,420-byte ML-DSA-44 signature over the 32-byte
    ///                       digest, empty context string.
    function execute(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 deadline,
        bytes calldata ecdsaSignature,
        bytes calldata mldsaSignature
    ) external nonReentrant returns (bytes memory result) {
        // A validator can shift the timestamp by seconds; deadlines are meant
        // to be minutes to hours, so that does not matter here.
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > deadline) revert Expired();

        uint256 currentNonce = nonce;
        bytes32 digest = hashExecute(to, value, data, currentNonce, deadline);

        // The cheap check runs first so a bad ECDSA signature costs little.
        if (_recover(digest, ecdsaSignature) != ecdsaSigner) revert BadEcdsaSignature();
        if (!_mldsaAccepts(digest, mldsaSignature)) revert BadMldsaSignature();

        nonce = currentNonce + 1;

        bool ok;
        (ok, result) = to.call{value: value}(data);
        if (!ok) revert CallFailed(result);

        emit Executed(currentNonce, to, value, keccak256(data));
    }

    /// @notice Replace both keys. Callable only through `execute`, so the
    ///         current ECDSA and ML-DSA-44 keys must both sign the rotation.
    function rotateKeys(address newEcdsaSigner, address newPkBlob) external onlySelf {
        _setKeys(newEcdsaSigner, newPkBlob);
    }

    // ------------------------------------------------------------------- views

    /// @notice EIP-712 domain separator for the current chain.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /// @notice Digest both keys must sign for an operation.
    function hashExecute(address to, uint256 value, bytes calldata data, uint256 nonce_, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash = keccak256(abi.encode(EXECUTE_TYPEHASH, to, value, keccak256(data), nonce_, deadline));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    // ---------------------------------------------------------------- internal

    function _setKeys(address newEcdsaSigner, address newPkBlob) private {
        if (newEcdsaSigner == address(0)) revert InvalidSigner();
        // A prepared blob has a fixed size and starts with 0x00 (EIP-3541).
        if (newPkBlob.code.length != PK_BLOB_SIZE) revert InvalidKeyBlob();
        bytes1 prefix;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            extcodecopy(newPkBlob, ptr, 0, 1)
            prefix := mload(ptr)
        }
        if (prefix != 0x00) revert InvalidKeyBlob();

        ecdsaSigner = newEcdsaSigner;
        pkBlob = newPkBlob;
        pkBlobCodehash = newPkBlob.codehash;
        emit KeysSet(newEcdsaSigner, newPkBlob, newPkBlob.codehash);
    }

    function _mldsaAccepts(bytes32 digest, bytes calldata signature) private view returns (bool) {
        address blob = pkBlob;
        if (blob.codehash != pkBlobCodehash) return false;
        try verifier.verify(blob, abi.encodePacked(digest), signature) returns (bool accepted) {
            return accepted;
        } catch {
            return false;
        }
    }

    /// Strict ECDSA recovery: 65-byte signature, low s, v in {27, 28}.
    function _recover(bytes32 digest, bytes calldata signature) private pure returns (address) {
        if (signature.length != 65) return address(0);
        bytes32 r = bytes32(signature[0:32]);
        bytes32 s = bytes32(signature[32:64]);
        uint8 v = uint8(signature[64]);
        if (uint256(s) > SECP256K1_HALF_N) return address(0);
        if (v != 27 && v != 28) return address(0);
        return ecrecover(digest, v, r, s);
    }
}
