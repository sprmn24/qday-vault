// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {MLDSA44Verifier} from "mldsa/MLDSA44Verifier.sol";
import {MLDSADeployer} from "./utils/MLDSADeployer.sol";
import {console} from "forge-std/Test.sol";

/// Signatures produced by the noble post-quantum library (what the CLI signs with)
/// must be accepted by the on-chain verifier, and every tampered variant must
/// be rejected. Fixtures come from cli/scripts/gen-fixtures.mjs.
contract NobleInteropTest is MLDSADeployer {
    MLDSA44Verifier internal verifier;
    address internal blobA;

    bytes internal message;
    bytes internal otherMessage;
    bytes internal signatureA;
    bytes internal signatureB;
    bytes internal signatureAWithContext;

    function setUp() public {
        string memory json = vm.readFile("test/fixtures/mldsa44.json");
        message = vm.parseJsonBytes(json, ".message");
        otherMessage = vm.parseJsonBytes(json, ".otherMessage");
        signatureA = vm.parseJsonBytes(json, ".signatureA");
        signatureB = vm.parseJsonBytes(json, ".signatureB");
        signatureAWithContext = vm.parseJsonBytes(json, ".signatureAWithContext");

        verifier = deployVerifier();
        blobA = deployBlob(vm.parseBytes(_readHex("test/fixtures/key-a.blob.hex")));
    }

    function test_fixtureShapes() public view {
        assertEq(message.length, 32);
        assertEq(signatureA.length, 2420);
        assertEq(signatureB.length, 2420);
    }

    function test_acceptsNobleSignature() public view {
        uint256 before = gasleft();
        bool ok = verifier.verify(blobA, message, signatureA);
        uint256 used = before - gasleft();
        assertTrue(ok, "valid noble signature rejected");
        console.log("verify() gas, 32-byte message:", used);
    }

    function test_rejectsOtherMessage() public view {
        assertFalse(_accepts(blobA, otherMessage, signatureA));
    }

    function test_rejectsSignatureFromOtherKey() public view {
        assertFalse(_accepts(blobA, message, signatureB));
    }

    function test_rejectsNonEmptyContext() public view {
        // The verifier implements the empty-context interface only; a signature
        // made with a context string must not verify.
        assertFalse(_accepts(blobA, message, signatureAWithContext));
    }

    function test_rejectsTruncatedSignature() public view {
        bytes memory sig = signatureA;
        assembly ("memory-safe") {
            mstore(sig, 2419)
        }
        assertFalse(_accepts(blobA, message, sig));
    }

    function test_rejectsUnknownBlob() public view {
        assertFalse(_accepts(address(0xBEEF), message, signatureA));
    }

    function testFuzz_rejectsAnySingleByteFlip(uint256 index, uint8 mask) public view {
        vm.assume(mask != 0);
        bytes memory sig = signatureA;
        sig[index % sig.length] ^= bytes1(mask);
        assertFalse(_accepts(blobA, message, sig));
    }

    /// A revert counts as "not accepted", same as returning false.
    function _accepts(address blob, bytes memory m, bytes memory sig) internal view returns (bool) {
        try verifier.verify(blob, m, sig) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }
}
