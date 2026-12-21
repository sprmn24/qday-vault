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

/// Reports failure with `false` instead of reverting.
contract FalseToken {
    function transfer(address, uint256) external pure returns (bool) {
        return false;
    }
}

/// Returns far more data than a bool.
contract OversizedReturnToken {
    fallback() external {
        assembly {
            return(0, 100000)
        }
    }
}

/// Does its work, then returns a megabyte.
contract HugeReturn {
    fallback() external {
        assembly {
            return(0, 1000000)
        }
    }
}

/// Pre-standard token that returns nothing.
contract NoReturnToken {
    mapping(address => uint256) public balanceOf;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function transfer(address to, uint256 amount) external {
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
}

contract Reverter {
    fallback() external {
        revert("nope");
    }
}

contract Toggle {
    bool public open;

    function setOpen(bool v) external {
        open = v;
    }

    fallback() external {
        require(open, "closed");
    }
}

/// Tries to re-enter the vault while it is executing an operation.
contract Reenterer {
    fallback() external {
        QDayVault(payable(msg.sender)).execute(address(this), 0, "", type(uint256).max, "", "");
    }
}

/// Submits two signed operations in one transaction.
contract Batcher {
    function both(QDayVault vault, address to, uint256 deadline, bytes[4] calldata sigs) external {
        vault.execute(to, 1 ether, "", deadline, sigs[0], sigs[1]);
        vault.execute(to, 1 ether, "", deadline, sigs[2], sigs[3]);
    }
}

/// Needs a lot of gas for its work, as some real targets do.
contract Heavy {
    bool public done;

    function work() external {
        require(gasleft() >= 1_900_000, "starved");
        done = true;
    }
}

/// Swallows the failure of a sub-call, like a multicall with allowFailure.
contract Tolerant {
    Heavy public immutable heavy;

    constructor(Heavy h) {
        heavy = h;
    }

    fallback() external {
        (bool ok,) = address(heavy).call(abi.encodeCall(Heavy.work, ()));
        ok; // deliberately ignored
    }
}

/// A verifier that accepts everything. Used to show the vault refuses it.
contract AcceptAllVerifier {
    function verify(address, bytes calldata, bytes calldata) external pure returns (bool) {
        return true;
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
    bytes32 internal hashA;
    bytes32 internal hashB;
    bytes internal publicKeyA;
    bytes internal publicKeyB;
    address internal owner;
    address internal recipient;

    function setUp() public {
        deployVerifier();
        (verifier, factory) = deployCore();

        string memory json = vm.readFile("test/fixtures/mldsa44.json");
        publicKeyA = vm.parseJsonBytes(json, ".publicKeyA");
        publicKeyB = vm.parseJsonBytes(json, ".publicKeyB");
        bytes memory rawA = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        bytes memory rawB = vm.parseBytes(_readHex("test/fixtures/key-b.blob.hex"));
        // In real use these hashes are computed off-chain from the validated key.
        hashA = keccak256(rawA);
        hashB = keccak256(rawB);
        blobA = factory.registerKey(publicKeyA, rawA);
        blobB = factory.registerKey(publicKeyB, rawB);

        owner = vm.addr(OWNER_KEY);
        recipient = makeAddr("recipient");
        vault = factory.createVault(owner, blobA, hashA, bytes32("vault-1"));
        vm.deal(address(vault), 10 ether);
        vm.warp(1_800_000_000);
    }

    // ------------------------------------------------------- verifier pinning

    function test_verifierIsPinnedDeterministicDeployment() public view {
        assertEq(address(verifier), address(vault.VERIFIER()), "verifier address");
        assertEq(address(verifier).codehash, vault.VERIFIER_CODEHASH(), "verifier code hash");
        // Anyone can reproduce the address from the published init code.
        assertEq(create2Address(verifierInitCode(create2Address(helperInitCode()))), address(verifier));
    }

    function test_rejectsVaultWithoutGenuineVerifier() public {
        vm.etch(address(verifier), address(new AcceptAllVerifier()).code);
        vm.expectRevert(QDayVault.InvalidVerifier.selector);
        factory.createVault(owner, blobA, hashA, bytes32("vault-x"));
    }

    /// Even if the code at the verifier address changed after creation, an
    /// accept-all verifier would not be trusted.
    function test_verifierCodeSwapRejected() public {
        vm.etch(address(verifier), address(new AcceptAllVerifier()).code);
        Op memory op = _op(makeAddr("attacker"), 10 ether, "");
        bytes32 digest = vault.hashExecute(op.to, op.value, op.data, 0, op.deadline);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, _ecdsa(OWNER_KEY, digest), new bytes(2420));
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

    /// Contracts that pay with transfer() forward only a 2,300 gas stipend.
    function test_acceptsDepositsWithTransferStipend() public {
        vm.deal(address(this), 1 ether);
        payable(address(vault)).transfer(1 ether);
        assertEq(address(vault).balance, 11 ether);
    }

    // ---------------------------------------------------------------- tokens

    function test_transferTokenChecked() public {
        MockToken token = new MockToken();
        token.mint(address(vault), 100);
        _run(_op(address(vault), 0, abi.encodeCall(QDayVault.transferToken, (address(token), recipient, 40))));
        assertEq(token.balanceOf(recipient), 40);
        assertEq(token.balanceOf(address(vault)), 60);
    }

    function test_transferTokenAcceptsNoReturnToken() public {
        NoReturnToken token = new NoReturnToken();
        token.mint(address(vault), 100);
        _run(_op(address(vault), 0, abi.encodeCall(QDayVault.transferToken, (address(token), recipient, 40))));
        assertEq(token.balanceOf(recipient), 40);
    }

    /// A token returning false makes transferToken revert, so the nonce is kept.
    function test_transferTokenRevertsOnFalse() public {
        FalseToken token = new FalseToken();
        Op memory op = _op(address(vault), 0, abi.encodeCall(QDayVault.transferToken, (address(token), recipient, 1)));
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                QDayVault.CallFailed.selector, abi.encodeWithSelector(QDayVault.TokenTransferFailed.selector)
            )
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.nonce(), 0);
    }

    function test_transferTokenRejectsOversizedReturn() public {
        OversizedReturnToken token = new OversizedReturnToken();
        Op memory op = _op(address(vault), 0, abi.encodeCall(QDayVault.transferToken, (address(token), recipient, 1)));
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                QDayVault.CallFailed.selector, abi.encodeWithSelector(QDayVault.TokenTransferFailed.selector)
            )
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    function test_transferTokenRejectsAddressWithoutCode() public {
        Op memory op =
            _op(address(vault), 0, abi.encodeCall(QDayVault.transferToken, (makeAddr("no-code"), recipient, 1)));
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                QDayVault.CallFailed.selector, abi.encodeWithSelector(QDayVault.TokenTransferFailed.selector)
            )
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    /// Documented behaviour: a raw call to such a token succeeds at the EVM
    /// level, so it consumes the nonce. This is why transferToken exists.
    function test_rawCallToFalseTokenConsumesNonce() public {
        FalseToken token = new FalseToken();
        _run(_op(address(token), 0, abi.encodeCall(FalseToken.transfer, (recipient, 1))));
        assertEq(vault.nonce(), 1);
    }

    function test_transferTokenOnlyThroughExecute() public {
        vm.expectRevert(QDayVault.OnlySelf.selector);
        vault.transferToken(address(0), recipient, 1);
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
        Op memory op =
            _op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (makeAddr("attacker"), blobB, hashB)));
        (bytes memory e, bytes memory wrongPq) = _sign("key-b", OWNER_KEY, vault, op, 0);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, wrongPq);
        assertEq(vault.pkBlob(), blobA);
    }

    /// The attacker holds the ECDSA key and a genuine ML-DSA-44 signature for
    /// one operation. Changing any signed field and re-signing only the ECDSA
    /// part must not get the altered operation through.
    function test_qday_mldsaSignatureNotTransferableToAlteredOperation() public {
        Op memory signed = _op(recipient, 1 ether, hex"01");
        (, bytes memory m) = _sign("key-a", OWNER_KEY, vault, signed, 0);

        Op[4] memory altered = [
            Op(makeAddr("attacker"), signed.value, signed.data, signed.deadline),
            Op(signed.to, 10 ether, signed.data, signed.deadline),
            Op(signed.to, signed.value, hex"02", signed.deadline),
            Op(signed.to, signed.value, signed.data, signed.deadline + 1)
        ];
        for (uint256 i; i < altered.length; ++i) {
            Op memory op = altered[i];
            bytes32 digest = vault.hashExecute(op.to, op.value, op.data, 0, op.deadline);
            vm.expectRevert(QDayVault.BadMldsaSignature.selector);
            vault.execute(op.to, op.value, op.data, op.deadline, _ecdsa(OWNER_KEY, digest), m);
        }
        assertEq(vault.nonce(), 0);
    }

    function test_qday_mldsaSignatureNotReplayableAtNextNonce() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);

        bytes32 next = vault.hashExecute(op.to, op.value, op.data, 1, op.deadline);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, _ecdsa(OWNER_KEY, next), m);
        assertEq(recipient.balance, 1 ether);
    }

    function test_qday_mldsaSignatureNotReplayableOnOtherVault() public {
        QDayVault other = factory.createVault(owner, blobA, hashA, bytes32("vault-2"));
        vm.deal(address(other), 10 ether);
        Op memory op = _op(recipient, 1 ether, "");
        (, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);

        bytes32 digest = other.hashExecute(op.to, op.value, op.data, 0, op.deadline);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        other.execute(op.to, op.value, op.data, op.deadline, _ecdsa(OWNER_KEY, digest), m);
    }

    function test_qday_mldsaSignatureNotReplayableOnOtherChain() public {
        Op memory op = _op(recipient, 1 ether, "");
        (, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.chainId(19480);
        bytes32 digest = vault.hashExecute(op.to, op.value, op.data, 0, op.deadline);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, _ecdsa(OWNER_KEY, digest), m);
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
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));
        uint8 flipped = v == 27 ? 28 : 27;
        assertEq(ecrecover(digest, flipped, r, highS), owner);

        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, abi.encodePacked(r, highS, flipped), m);
    }

    function test_badEcdsaLengthRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, abi.encodePacked(e, uint8(0)), m);
    }

    function test_badEcdsaVRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        uint8[4] memory bad = [uint8(0), 1, 26, 29];
        for (uint256 i; i < bad.length; i++) {
            e[64] = bytes1(bad[i]);
            vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
            vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        }
    }

    function test_zeroREcdsaRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        for (uint256 i; i < 32; i++) {
            e[i] = 0;
        }
        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    // ------------------------------------------------------------ execution

    function test_failedCallRevertsAndKeepsNonce() public {
        Reverter target = new Reverter();
        Op memory op = _op(address(target), 0, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(
            abi.encodeWithSelector(QDayVault.CallFailed.selector, abi.encodeWithSignature("Error(string)", "nope"))
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.nonce(), 0);
    }

    function test_retryAfterTargetFailureSucceeds() public {
        Toggle target = new Toggle();
        Op memory op = _op(address(target), 0, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);

        vm.expectRevert(
            abi.encodeWithSelector(QDayVault.CallFailed.selector, abi.encodeWithSignature("Error(string)", "closed"))
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);

        target.setOpen(true);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.nonce(), 1);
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

    function test_selfCallToExecuteBlocked() public {
        // An operation whose target is the vault's own execute() hits the lock.
        bytes memory inner = abi.encodeCall(QDayVault.execute, (recipient, 1 ether, "", type(uint256).max, "", ""));
        Op memory op = _op(address(vault), 0, inner);
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(
            abi.encodeWithSelector(QDayVault.CallFailed.selector, abi.encodeWithSelector(QDayVault.Reentrancy.selector))
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    /// The transient lock is released after each operation, so two signed
    /// operations can be submitted in one transaction.
    function test_twoOperationsInOneTransaction() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e0, bytes memory m0) = _sign("key-a", OWNER_KEY, vault, op, 0);
        (bytes memory e1, bytes memory m1) = _sign("key-a", OWNER_KEY, vault, op, 1);
        new Batcher().both(vault, recipient, op.deadline, [e0, m0, e1, m1]);
        assertEq(recipient.balance, 2 ether);
        assertEq(vault.nonce(), 2);
    }

    function test_unknownSelectorReverts() public {
        vm.deal(address(this), 1 ether);
        (bool ok,) = address(vault).call(hex"deadbeef");
        assertFalse(ok, "unknown selector");
        (ok,) = address(vault).call{value: 1 ether}(hex"deadbeef");
        assertFalse(ok, "unknown selector with value");
        assertEq(address(vault).balance, 10 ether);
    }

    /// Documents a known limitation: the signed operation has no gas field,
    /// so whoever submits it chooses the gas. A target that tolerates a failed
    /// sub-call can then succeed without doing its work, and the nonce is used.
    /// A plain payment to an address without code is not affected; see the README.
    function test_knownLimitation_submitterChoosesGas() public {
        Heavy heavy = new Heavy();
        Tolerant target = new Tolerant(heavy);
        Op memory op = _op(address(target), 0, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vault.execute{gas: 3_000_000}(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.nonce(), 1);
        assertFalse(heavy.done(), "sub-call ran out of gas");

        // The same operation does its work when submitted with enough gas.
        (e, m) = _sign("key-a", OWNER_KEY, vault, op, 1);
        vault.execute{gas: 6_000_000}(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.nonce(), 2);
        assertTrue(heavy.done(), "enough gas");
    }

    /// Documents a known limitation: `execute` copies everything the target
    /// returns. A huge response costs gas; if that runs out, the operation
    /// rolls back, keeps its nonce and can be submitted again with more.
    function test_knownLimitation_executeCopiesAllReturnData() public {
        Op memory op = _op(address(new HugeReturn()), 0, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        (bool ok,) = address(vault).call{gas: 5_000_000}(
            abi.encodeCall(QDayVault.execute, (op.to, op.value, op.data, op.deadline, e, m))
        );
        assertFalse(ok, "ran out of gas copying");
        assertEq(vault.nonce(), 0);
        vault.execute{gas: 30_000_000}(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.nonce(), 1);
    }

    /// Documents a known limitation: an account that delegates to an address
    /// without code (EIP-7702) has a code length, so it passes for a token that
    /// returns nothing. No transfer happens and the nonce is used.
    function test_knownLimitation_delegatedAccountPassesAsToken() public {
        address token = makeAddr("delegated-account");
        vm.etch(token, abi.encodePacked(hex"ef0100", makeAddr("no-code")));
        _run(_op(address(vault), 0, abi.encodeCall(QDayVault.transferToken, (token, recipient, 1))));
        assertEq(vault.nonce(), 1);
    }

    // ------------------------------------------------------------ key blobs

    function test_rejectsBlobWithUnexpectedCodehash() public {
        vm.expectRevert(QDayVault.InvalidKeyBlob.selector);
        factory.createVault(owner, blobA, hashB, bytes32("vault-x"));
    }

    function test_rotationRejectsBlobWithUnexpectedCodehash() public {
        Op memory op = _op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (owner, blobB, hashA)));
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                QDayVault.CallFailed.selector, abi.encodeWithSelector(QDayVault.InvalidKeyBlob.selector)
            )
        );
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
        assertEq(vault.pkBlob(), blobA);
    }

    /// If the bytes at the stored blob address ever differed from the
    /// committed hash, no signature would verify, not even the owner's.
    function test_blobCodeSwapRejected() public {
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 0);
        vm.etch(blobA, blobB.code);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);

        (e, m) = _sign("key-b", OWNER_KEY, vault, op, 0);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    function test_rejectsInvalidKeys() public {
        vm.expectRevert(QDayVault.InvalidSigner.selector);
        new QDayVault(address(0), blobA, hashA);

        address eoa = makeAddr("not-a-blob");
        vm.expectRevert(QDayVault.InvalidKeyBlob.selector);
        new QDayVault(owner, eoa, eoa.codehash);

        vm.expectRevert(QDayVault.InvalidKeyBlob.selector);
        new QDayVault(owner, address(verifier), address(verifier).codehash);
    }

    // ---------------------------------------------------------- key rotation

    function test_rotateKeysOnlyThroughExecute() public {
        vm.expectRevert(QDayVault.OnlySelf.selector);
        vault.rotateKeys(makeAddr("attacker"), blobB, hashB);
    }

    function test_rotateKeys() public {
        uint256 newOwnerKey = 0xC0DE;
        address newOwner = vm.addr(newOwnerKey);

        _run(_op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (newOwner, blobB, hashB))));
        assertEq(vault.ecdsaSigner(), newOwner);
        assertEq(vault.pkBlob(), blobB);
        assertEq(vault.keyEpoch(), 1);

        // Old keys no longer work.
        Op memory op = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _sign("key-a", OWNER_KEY, vault, op, 1);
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

    /// An operation signed in advance under keys A must not come back to life
    /// when the vault rotates A -> B -> A.
    function test_rotationInvalidatesPresignedOperations() public {
        Op memory later = _op(recipient, 1 ether, "");
        (bytes memory e, bytes memory m) = _signAt("key-a", OWNER_KEY, vault, later, 2, 0);

        _run(_op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (owner, blobB, hashB))));
        (bytes memory e2, bytes memory m2) = _sign(
            "key-b",
            OWNER_KEY,
            vault,
            _op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (owner, blobA, hashA))),
            1
        );
        vault.execute(
            address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (owner, blobA, hashA)), later.deadline, e2, m2
        );
        assertEq(vault.pkBlob(), blobA);
        assertEq(vault.nonce(), 2);
        assertEq(vault.keyEpoch(), 2);

        vm.expectRevert(QDayVault.BadEcdsaSignature.selector);
        vault.execute(later.to, later.value, later.data, later.deadline, e, m);

        // With the ECDSA key known, a fresh ECDSA signature for the current
        // epoch does not make the stale ML-DSA-44 signature acceptable.
        bytes32 current = vault.hashExecute(later.to, later.value, later.data, 2, later.deadline);
        vm.expectRevert(QDayVault.BadMldsaSignature.selector);
        vault.execute(later.to, later.value, later.data, later.deadline, _ecdsa(OWNER_KEY, current), m);
    }

    // --------------------------------------------------------------- factory

    function test_factoryPredictsAddresses() public {
        bytes memory blob = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        assertEq(factory.keyAddress(publicKeyA, blob), blobA);
        assertEq(keccak256(blobA.code), keccak256(blob));
        assertEq(factory.publicKeyHashOf(blobA), keccak256(publicKeyA));

        address predicted = factory.vaultAddress(owner, blobA, hashA, bytes32("vault-3"));
        assertEq(address(factory.createVault(owner, blobA, hashA, bytes32("vault-3"))), predicted);
    }

    function test_vaultAddressRejectsImpossibleVaults() public {
        vm.expectRevert(QDayVaultFactory.InvalidSigner.selector);
        factory.vaultAddress(address(0), blobA, hashA, bytes32("x"));
        vm.expectRevert(QDayVaultFactory.InvalidKeyBlob.selector);
        factory.vaultAddress(owner, blobA, bytes32(0), bytes32("x"));
        // A deployed blob with a different code hash can never be used.
        vm.expectRevert(QDayVaultFactory.InvalidKeyBlob.selector);
        factory.vaultAddress(owner, blobA, hashB, bytes32("x"));
        // An undeployed blob still gets a prediction.
        factory.vaultAddress(owner, makeAddr("future-blob"), hashA, bytes32("x"));
    }

    /// Documents a known limitation: for deployed code that is not a key blob,
    /// `vaultAddress` answers although creation would revert.
    function test_knownLimitation_predictsForDeployedNonBlob() public {
        bytes32 hash = address(verifier).codehash;
        assertTrue(factory.vaultAddress(owner, address(verifier), hash, bytes32("x")) != address(0));
        vm.expectRevert(QDayVault.InvalidKeyBlob.selector);
        factory.createVault(owner, address(verifier), hash, bytes32("x"));
    }

    function test_createVaultIsIdempotent() public {
        // A front-runner using the same arguments gets the same vault, and the
        // original call still succeeds instead of reverting.
        vm.prank(makeAddr("front-runner"));
        QDayVault first = factory.createVault(owner, blobA, hashA, bytes32("vault-4"));
        QDayVault second = factory.createVault(owner, blobA, hashA, bytes32("vault-4"));
        assertEq(address(first), address(second));
    }

    /// Documented behaviour: after a rotation, createVault with the original
    /// arguments returns the same vault, now under the new keys. Clients must
    /// read the live keys before funding.
    function test_createVaultAfterRotationReturnsLiveVault() public {
        _run(_op(address(vault), 0, abi.encodeCall(QDayVault.rotateKeys, (owner, blobB, hashB))));
        QDayVault again = factory.createVault(owner, blobA, hashA, bytes32("vault-1"));
        assertEq(address(again), address(vault));
        assertEq(again.pkBlob(), blobB);
    }

    function test_registerKeyIsIdempotent() public {
        bytes memory blob = vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex"));
        assertEq(factory.registerKey(publicKeyA, blob), blobA);
    }

    /// A blob submitted with the wrong public key lands at its own address,
    /// and that address reports the public key it was submitted with. It can
    /// never be confused with the genuine registration.
    function test_mismatchedRegistrationIsDistinguishable() public {
        bytes memory rawB = vm.parseBytes(_readHex("test/fixtures/key-b.blob.hex"));
        address poisoned = factory.registerKey(publicKeyA, rawB);
        assertTrue(poisoned != blobA && poisoned != blobB);
        assertEq(factory.publicKeyHashOf(poisoned), keccak256(publicKeyA));
        assertEq(factory.publicKeyHashOf(blobA), keccak256(publicKeyA));
        assertTrue(keccak256(poisoned.code) != keccak256(blobA.code));
    }

    function test_registerKeyPublishesPublicKey() public {
        QDayVaultFactory fresh = new QDayVaultFactory();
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
    function testFuzz_jsDigestMatchesContract(
        address to,
        uint256 value,
        bytes calldata data,
        uint256 nonce_,
        uint256 deadline
    ) public {
        vm.assume(data.length < 512);
        Op memory op = Op(to, value, data, deadline);
        bytes memory out = _ffiSign("key-a", vault, op, nonce_, vault.keyEpoch());
        assertEq(bytes32(_slice(out, 0, 32)), vault.hashExecute(op.to, op.value, op.data, nonce_, op.deadline));
    }

    // --------------------------------------------------------------- helpers

    function _op(address to, uint256 value, bytes memory data) internal view returns (Op memory) {
        return Op(to, value, data, block.timestamp + 1 hours);
    }

    /// Signs and executes an operation with the vault's current keys
    /// (OWNER_KEY and the ML-DSA key in use).
    function _run(Op memory op) internal {
        string memory pq = vault.pkBlob() == blobA ? "key-a" : "key-b";
        (bytes memory e, bytes memory m) = _sign(pq, OWNER_KEY, vault, op, vault.nonce());
        vault.execute(op.to, op.value, op.data, op.deadline, e, m);
    }

    /// Both signatures for an operation under the vault's current key epoch.
    /// The ML-DSA-44 signature is made in JavaScript over a digest JavaScript
    /// computed itself, and that digest must equal the contract's.
    function _sign(string memory pqKey, uint256 ecdsaKey, QDayVault v, Op memory op, uint256 nonce_)
        internal
        returns (bytes memory ecdsaSig, bytes memory mldsaSig)
    {
        bytes32 digest;
        (ecdsaSig, mldsaSig, digest) = _signAtWithDigest(pqKey, ecdsaKey, v, op, nonce_, v.keyEpoch());
        assertEq(digest, v.hashExecute(op.to, op.value, op.data, nonce_, op.deadline), "JS digest differs");
    }

    /// Both signatures for an operation under an explicit key epoch, as a
    /// client would produce them in advance.
    function _signAt(string memory pqKey, uint256 ecdsaKey, QDayVault v, Op memory op, uint256 nonce_, uint256 epoch)
        internal
        returns (bytes memory ecdsaSig, bytes memory mldsaSig)
    {
        (ecdsaSig, mldsaSig,) = _signAtWithDigest(pqKey, ecdsaKey, v, op, nonce_, epoch);
    }

    function _signAtWithDigest(
        string memory pqKey,
        uint256 ecdsaKey,
        QDayVault v,
        Op memory op,
        uint256 nonce_,
        uint256 epoch
    ) private returns (bytes memory ecdsaSig, bytes memory mldsaSig, bytes32 digest) {
        bytes memory out = _ffiSign(pqKey, v, op, nonce_, epoch);
        digest = bytes32(_slice(out, 0, 32));
        mldsaSig = _slice(out, 32, out.length);
        ecdsaSig = _ecdsa(ecdsaKey, digest);
    }

    function _ecdsa(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _ffiSign(string memory pqKey, QDayVault v, Op memory op, uint256 nonce_, uint256 epoch)
        internal
        returns (bytes memory)
    {
        string[] memory cmd = new string[](11);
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
        cmd[10] = vm.toString(epoch);
        return vm.ffi(cmd);
    }

    function _slice(bytes memory b, uint256 start, uint256 end) internal pure returns (bytes memory out) {
        out = new bytes(end - start);
        for (uint256 i = start; i < end; i++) {
            out[i - start] = b[i];
        }
    }
}
