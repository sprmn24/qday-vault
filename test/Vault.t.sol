// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {console} from "forge-std/Test.sol";
import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";
import {QDayVault} from "../src/QDayVault.sol";
import {QDayVaultFactory} from "../src/QDayVaultFactory.sol";
import {MLDSADeployer} from "./utils/MLDSADeployer.sol";

contract MockToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract Reverter {
    fallback() external payable {
        revert("nope");
    }
}

/// Tries to re-enter the vault while it is executing an operation.
contract Reenterer {
    fallback() external payable {
        QDayVault(payable(msg.sender)).execute(address(this), 0, "", type(uint256).max, "", "");
    }
}

/// End-to-end tests with real ML-DSA-44 signatures. Operation digests are
/// computed in JavaScript by cli/src/eip712.mjs (through vm.ffi) and every
/// signing call asserts they equal QDayVault.hashExecute().
contract VaultTest is MLDSADeployer {
    struct Op {
        address to;
        uint256 value;
        bytes data;
        uint256 deadline;
    }

    uint256 internal constant OWNER_KEY = 0xA11CE;
    uint256 internal constant STRANGER_KEY = 0xB0B;
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    MLDSA44Verifier internal verifier;
    QDayVaultFactory internal factory;
    QDayVault internal vault;
    address internal blobA;
    address internal blobB;
    bytes internal publicKeyA;
    bytes internal publicKeyB;
    address internal owner;
    address internal recipient;

    function setUp() public {
        verifier = deployVerifier();
        factory = new QDayVaultFactory(verifier);

        string memory json = vm.readFile("test/fixtures/mldsa44.json");
        publicKeyA = vm.parseJsonBytes(json, ".publicKeyA");
        publicKeyB = vm.parseJsonBytes(json, ".publicKeyB");
        blobA = factory.registerKey(publicKeyA, vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex")));
        blobB = factory.registerKey(publicKeyB, vm.parseBytes(_readHex("test/fixtures/key-b.blob.hex")));

        owner = vm.addr(OWNER_KEY);
        recipient = makeAddr("recipient");
        vault = factory.createVault(owner, blobA, bytes32("vault-1"));
        vm.deal(address(vault), 10 ether);
        vm.warp(1_800_000_000);
    }

    // ------------------------------------------------------------ happy paths

    function test_executeSendsValue() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);

        uint256 before = gasleft();
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        console.log("execute() gas, native transfer:", before - gasleft());

        assertEq(recipient.balance, 1 ether);
        assertEq(address(vault).balance, 9 ether);
        assertEq(vault.nonce(), 1);
    }

    function test_executeEmitsEvent() public {
        Op memory op = _op(recipient, 1, hex"c0ffee");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectEmit(address(vault));
        emit QDayVault.Executed(0, recipient, 1, keccak256(hex"c0ffee"));
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    function test_executeTransfersToken() public {
        MockToken token = new MockToken();
        token.mint(address(vault), 100);
        Op memory op = _op(address(token), 0, abi.encodeCall(MockToken.transfer, (recipient, 40)));
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(token.balanceOf(recipient), 40);
        assertEq(token.balanceOf(address(vault)), 60);
    }

    function test_anyoneCanSubmit() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.prank(makeAddr("relayer"));
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(recipient.balance, 1 ether);
    }

    function test_acceptsDeposits() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertTrue(ok);
        assertEq(address(vault).balance, 11 ether);
    }

    // ------------------------------------------------- the Q-Day property

    /// The ECDSA key is known to the attacker (as on Q-Day). Signing with it
    /// plus any ML-DSA-44 key other than the vault's gets nothing out.
    function test_qday_ecdsaKeyAloneCannotWithdraw() public {
        Op memory op = _op(makeAddr("attacker"), 10 ether, "");
        (bytes memory e, bytes memory wrongPq) = _sign("key-b", OWNER_KEY, vault, op, 0);

        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, wrongPq);

        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, "");

        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, new bytes(2420));

        assertEq(address(vault).balance, 10 ether);
    }

    /// Rotating to attacker-controlled keys also needs the ML-DSA-44 key.
    function test_qday_ecdsaKeyAloneCannotRotateKeys() public {
        Op memory op = _op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (makeAddr("attacker"), blobB)));
        (bytes memory e, bytes memory wrongPq) = _sign("key-b", OWNER_KEY, vault, op, 0);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, wrongPq);
        assertEq(vault.pkBlob(), blobA);
    }

    function test_mldsaKeyAloneCannotWithdraw() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory wrongEcdsa, bytes memory m) = _sign("key-a", STRANGER_KEY, vault, op, 0);
        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, wrongEcdsa, m);
    }

    // ---------------------------------------------------------------- replay

    function test_replayRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);

        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(recipient.balance, 1 ether);
    }

    function test_crossVaultReplayRejected() public {
        QDayVault other = factory.createVault(owner, blobA, bytes32("vault-2"));
        vm.deal(address(other), 10 ether);
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);

        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        other.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    function test_crossChainReplayRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.chainId(19480);
        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    function test_changedFieldRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, 2 ether, op.data, op.deadline, e, m);
    }

    // ------------------------------------------------------- signature rules

    function test_expiredRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.warp(op.deadline + 1);
        vm.expectRevert(QDayVault.Expired.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    function test_highSEcdsaRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        bytes32 digest = vault.hashExecute(op.to, op.value, op.data, 0, op.deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(OWNER_KEY, digest);
        // Same signature, malleated: (r, n - s, v flipped).
        bytes memory malleated = abi.encodePacked(r, bytes32(SECP256K1_N - uint256(s)), v == 27 ? uint8(28) : uint8(27));
        assertEq(ecrecover(digest, uint8(malleated[64]), r, bytes32(SECP256K1_N - uint256(s))), owner);

        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, malleated, m);
    }

    function test_badEcdsaLengthRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, abi.encodePacked(e, uint8(0)), m);
    }

    // ------------------------------------------------------------ execution

    function test_failedCallRevertsAndKeepsNonce() public {
        Reverter target = new Reverter();
        Op memory op = _op(address(target), 0, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(abi.encodeWithSelector(QDayVault.CallFailed.selector, abi.encodeWithSignature("Error(string)", "nope")));
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.nonce(), 0);
    }

    function test_reentrancyBlocked() public {
        Reenterer target = new Reenterer();
        Op memory op = _op(address(target), 0, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(
            abi.encodeWithSelector(QDayVault.CallFailed.selector, abi.encodeWithSelector(QDayVault.Reentrancy.selector))
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    // ---------------------------------------------------------- key rotation

    function test_rotateKeysOnlyThroughExecute() public {
        vm.expectRevert(QDayVault.OnlySelf.selector);
        vault.rotateKeys(makeAddr("attacker"), blobB);
    }

    function test_rotateKeys() public {
        uint256 newOwnerKey = 0xC0DE;
        address newOwner = vm.addr(newOwnerKey);

        Op memory rotate = _op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (newOwner, blobB)));
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, rotate, 0);
        vault.execute(rotate.to, rotate.value, rotate.data, rotate.deadline, e, m);
        assertEq(vault.ecdsaSigner(), newOwner);
        assertEq(vault.pkBlob(), blobB);

        // Old keys no longer work.
        Op memory op = _op(recipient, 1 ether, "");
        (e, m) = _sign("key-a", OWNER_KEY, vault, op, 1);
        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);

        // New ECDSA key with the old ML-DSA key does not work either.
        (e, m) = _sign("key-a", newOwnerKey, vault, op, 1);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);

        // Both new keys do.
        (e, m) = _sign("key-b", newOwnerKey, vault, op, 1);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(recipient.balance, 1 ether);
    }

    function test_rejectsInvalidKeys() public {
        vm.expectRevert(QDayVault.InvalidSigner.selector);
        factory.createVault(address(0), blobA, bytes32("x"));

        vm.expectRevert(QDayVault.InvalidKeyBlob.selector);
        factory.createVault(owner, makeAddr("not-a-blob"), bytes32("x"));

        vm.expectRevert(QDayVault.InvalidKeyBlob.selector);
        factory.createVault(owner, address(verifier), bytes32("x"));
    }

    // --------------------------------------------------------------- factory

    function test_factoryPredictsAddresses() public {
        bytes memory blob = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        assertEq(factory.keyAddress(publicKeyA, blob), blobA);
        assertEq(keccak256(blobA.code), keccak256(blob));

        address predicted = factory.vaultAddress(owner, blobA, bytes32("vault-3"));
        assertEq(address(factory.createVault(owner, blobA, bytes32("vault-3"))), predicted);
    }

    function test_createVaultIsIdempotent() public {
        // A front-runner using the same arguments gets the same vault, and the
        // original call still succeeds instead of reverting.
        vm.prank(makeAddr("front-runner"));
        QDayVault first = factory.createVault(owner, blobA, bytes32("vault-4"));
        QDayVault second = factory.createVault(owner, blobA, bytes32("vault-4"));
        assertEq(address(first), address(second));
        assertEq(first.ecdsaSigner(), owner);
        assertEq(first.pkBlob(), blobA);
    }

    function test_registerKeyIsIdempotent() public {
        bytes memory blob = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        assertEq(factory.registerKey(publicKeyA, blob), blobA);
    }

    function test_registerKeyPublishesPublicKey() public {
        QDayVaultFactory fresh = new QDayVaultFactory(verifier);
        bytes memory blob = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        vm.expectEmit(address(fresh));
        emit QDayVaultFactory.KeyRegistered(fresh.keyAddress(publicKeyA, blob), keccak256(publicKeyA), publicKeyA);
        uint256 before = gasleft();
        fresh.registerKey(publicKeyA, blob);
        console.log("registerKey() gas:", before - gasleft());
    }

    function test_registerKeyRejectsBadInput() public {
        bytes memory blob = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        vm.expectRevert(QDayVaultFactory.InvalidPublicKey.selector);
        factory.registerKey(new bytes(1311), blob);

        vm.expectRevert(QDayVaultFactory.InvalidKeyBlob.selector);
        factory.registerKey(publicKeyA, new bytes(20_544));

        blob[0] = 0xEF;
        vm.expectRevert(QDayVaultFactory.InvalidKeyBlob.selector);
        factory.registerKey(publicKeyA, blob);
    }

    // ------------------------------------------------------------------ fuzz

    /// forge-config: default.fuzz.runs = 24
    function testFuzz_jsDigestMatchesContract(address to, uint256 value, bytes calldata data, uint256 nonce_, uint256 deadline)
        public
    {
        vm.assume(data.length < 512);
        _jsDigest(vault, Op(to, value, data, deadline), nonce_); // asserts equality
    }

    // --------------------------------------------------------------- helpers

    function _op(address to, uint256 value, bytes memory data) internal view returns (Op memory) {
        return Op(to, value, data, block.timestamp + 1 hours);
    }

    /// Returns the ECDSA and ML-DSA-44 signatures for an operation. The
    /// ML-DSA-44 signature is made in JavaScript over a digest JavaScript
    /// computed itself, and that digest must equal the contract's.
    function _sign(string memory pqKey, uint256 ecdsaKey, QDayVault v, Op memory op, uint256 nonce_)
        internal
        returns (bytes memory ecdsaSig, bytes memory mldsaSig)
    {
        bytes memory out = _ffiSign(pqKey, v, op, nonce_);
        bytes32 digest = v.hashExecute(op.to, op.value, op.data, nonce_, op.deadline);
        assertEq(bytes32(_slice(out, 0, 32)), digest, "JS digest differs from contract digest");
        mldsaSig = _slice(out, 32, out.length);
        (uint8 sv, bytes32 r, bytes32 s) = vm.sign(ecdsaKey, digest);
        ecdsaSig = abi.encodePacked(r, s, sv);
    }

    function _jsDigest(QDayVault v, Op memory op, uint256 nonce_) internal {
        bytes memory out = _ffiSign("key-a", v, op, nonce_);
        assertEq(bytes32(_slice(out, 0, 32)), v.hashExecute(op.to, op.value, op.data, nonce_, op.deadline));
    }

    function _ffiSign(string memory pqKey, QDayVault v, Op memory op, uint256 nonce_) internal returns (bytes memory) {
        string[] memory cmd = new string[](10);
        cmd[0] = "node";
        cmd[1] = "cli/scripts/ffi-sign.mjs";
        cmd[2] = pqKey;
        cmd[3] = vm.toString(block.chainid);
        cmd[4] = vm.toString(address(v));
        cmd[5] = vm.toString(op.to);
        cmd[6] = vm.toString(op.value);
        cmd[7] = vm.toString(op.data);
        cmd[8] = vm.toString(nonce_);
        cmd[9] = vm.toString(op.deadline);
        return vm.ffi(cmd);
    }

    function _slice(bytes memory b, uint256 start, uint256 end) internal pure returns (bytes memory out) {
        out = new bytes(end - start);
        for (uint256 i = start; i < end; i++) {
            out[i - start] = b[i];
        }
    }
}
