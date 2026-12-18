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
///
///         The ML-DSA-44 verifier is pinned by address and runtime code hash.
///         It is deployed through the standard CREATE2 deployer
///         (0x4e59b44847b379578588920ca78fbf26c0b4956c), so the same bytes
///         land at the same address on every chain that has that deployer,
///         and anyone can reproduce the deployment and the hash from source.
///         `test/Deployment.t.sol` checks both constants against a real
///         deployment.
contract QDayVault {
    // ---------------------------------------------------------------- verifier

    /// @notice Address of the pinned ML-DSA-44 verifier.
    IMLDSAVerifier public constant VERIFIER = IMLDSAVerifier(0x4AA4395406c2e388d28a65e9F9A88E8D08786D59);

    /// @notice Runtime code hash of the pinned verifier.
    bytes32 public constant VERIFIER_CODEHASH = 0xe77847bca21e43821e2d1b0d89917aff52c36a13bfa91f16032a9d472ee3da8b;

    // ------------------------------------------------------------------ EIP-712

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant NAME_HASH = keccak256("QDayVault");
    bytes32 private constant VERSION_HASH = keccak256("1");

    /// @notice Type of the operation both keys sign.
    bytes32 public constant EXECUTE_TYPEHASH = keccak256(
        "Execute(address to,uint256 value,bytes data,uint256 nonce,uint256 deadline,uint256 keyEpoch)"
    );

    // ---------------------------------------------------------------- constants

    /// secp256k1 n / 2. Signatures with a larger s are rejected (EIP-2).
    uint256 private constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// Size of a prepared ML-DSA-44 public-key blob, including its 0x00 prefix.
    uint256 internal constant PK_BLOB_SIZE = 20_545;

    /// Transient-storage slot of the reentrancy lock.
    bytes32 private constant LOCK_SLOT = keccak256("qday-vault.lock");

    // -------------------------------------------------------------------- state

    /// @notice Address whose ECDSA signature is required.
    address public ecdsaSigner;

    /// @notice Data contract holding the prepared ML-DSA-44 public key.
    address public pkBlob;

    /// @notice Code hash of `pkBlob`, committed to by whoever set the keys.
    bytes32 public pkBlobCodehash;

    /// @notice Number of operations executed so far; the next operation must
    ///         be signed with this value.
    uint256 public nonce;

    /// @notice Number of key rotations so far. Signed into every operation,
    ///         so a rotation invalidates every signature made before it, even
    ///         if an earlier key pair is restored later.
    uint256 public keyEpoch;

    // ------------------------------------------------------------------- events

    event Executed(uint256 indexed nonce, address indexed to, uint256 value, bytes32 dataHash);
    event KeysSet(uint256 indexed keyEpoch, address indexed ecdsaSigner, address indexed pkBlob, bytes32 pkBlobCodehash);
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
    error TokenTransferFailed();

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

    /// @param expectedPkBlobCodehash Code hash the creator expects `pkBlob` to
    ///        have, computed off-chain from the validated public key.
    constructor(address ecdsaSigner_, address pkBlob_, bytes32 expectedPkBlobCodehash) {
        if (address(VERIFIER).codehash != VERIFIER_CODEHASH) revert InvalidVerifier();
        _setKeys(ecdsaSigner_, pkBlob_, expectedPkBlobCodehash);
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // --------------------------------------------------------------- execution

    /// @notice Perform `to.call{value: value}(data)` if both signatures over
    ///         the operation's EIP-712 digest are valid.
    /// @dev    Success means the outer call did not revert. A token that
    ///         returns `false` instead of reverting does not revert here; use
    ///         `transferToken` through `execute` for checked token transfers.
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
    ///         current ECDSA and ML-DSA-44 keys must both sign the rotation,
    ///         including the code hash of the new key blob.
    function rotateKeys(address newEcdsaSigner, address newPkBlob, bytes32 expectedPkBlobCodehash)
        external
        onlySelf
    {
        unchecked {
            ++keyEpoch;
        }
        _setKeys(newEcdsaSigner, newPkBlob, expectedPkBlobCodehash);
    }

    /// @notice ERC-20 transfer that reverts unless the token reports success.
    ///         Callable only through `execute`. Accepts tokens that return
    ///         nothing (pre-standard) as well as tokens that return `true`.
    function transferToken(address token, address to, uint256 amount) external onlySelf {
        bytes memory callData = abi.encodeWithSelector(0xa9059cbb, to, amount);
        bool ok;
        uint256 size;
        uint256 word;
        // Copy at most one word of return data, so an oversized response
        // cannot make the vault spend gas copying it.
        assembly ("memory-safe") {
            ok := call(gas(), token, 0, add(callData, 32), mload(callData), 0, 32)
            size := returndatasize()
            word := mload(0)
        }
        if (!ok || token.code.length == 0 || (size != 0 && (size != 32 || word != 1))) {
            revert TokenTransferFailed();
        }
    }

    // ------------------------------------------------------------------- views

    /// @notice EIP-712 domain separator for the current chain.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TYPEHASH, NAME_HASH, VERSION_HASH, block.chainid, address(this)));
    }

    /// @notice Digest both keys must sign for an operation, under the current
    ///         key epoch.
    function hashExecute(address to, uint256 value, bytes calldata data, uint256 nonce_, uint256 deadline)
        public
        view
        returns (bytes32)
    {
        bytes32 structHash =
            keccak256(abi.encode(EXECUTE_TYPEHASH, to, value, keccak256(data), nonce_, deadline, keyEpoch));
        return keccak256(abi.encodePacked(hex"1901", domainSeparator(), structHash));
    }

    // ---------------------------------------------------------------- internal

    function _setKeys(address newEcdsaSigner, address newPkBlob, bytes32 expectedPkBlobCodehash) private {
        if (newEcdsaSigner == address(0)) revert InvalidSigner();
        // The blob must be exactly the bytes the signer validated off-chain.
        if (newPkBlob.codehash != expectedPkBlobCodehash) revert InvalidKeyBlob();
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
        pkBlobCodehash = expectedPkBlobCodehash;
        emit KeysSet(keyEpoch, newEcdsaSigner, newPkBlob, expectedPkBlobCodehash);
    }

    function _mldsaAccepts(bytes32 digest, bytes calldata signature) private view returns (bool) {
        address blob = pkBlob;
        if (blob.codehash != pkBlobCodehash) return false;
        if (address(VERIFIER).codehash != VERIFIER_CODEHASH) return false;
        try VERIFIER.verify(blob, abi.encodePacked(digest), signature) returns (bool accepted) {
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
