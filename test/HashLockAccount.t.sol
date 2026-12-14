// SPDX-License-Identifier: MIT
pragma solidity ^0.8.30;

import {Test} from "forge-std/Test.sol";
import {HashLockAccount} from "../src/HashLockAccount.sol";

contract Sink {
    uint256 public calls;

    function ping() external payable {
        calls++;
    }

    function boom() external pure {
        revert("boom");
    }
}

contract HashLockAccountTest is Test {
    bytes32 constant PASSWORD = keccak256("a random 32-byte master password, generated off-chain");

    HashLockAccount acct;
    Sink sink;
    address alice = makeAddr("alice");
    address attacker = makeAddr("attacker");

    function secretAt(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encodePacked(PASSWORD, i));
    }

    function commitmentAt(uint256 i) internal pure returns (bytes32) {
        return keccak256(abi.encode(secretAt(i)));
    }

    function setUp() public {
        acct = new HashLockAccount{value: 10 ether}(commitmentAt(0), 1);
        sink = new Sink();
    }

    function _seal(uint256 i, address target, uint256 value, bytes memory data) internal view returns (bytes32) {
        return acct.sealIntent(i, secretAt(i), target, value, data, commitmentAt(i + 1));
    }

    function test_sendEth_twoPhase() public {
        acct.commit(_seal(0, alice, 1 ether, ""));
        vm.roll(block.number + 1);
        acct.execute(secretAt(0), alice, 1 ether, "", commitmentAt(1));

        assertEq(alice.balance, 1 ether);
        assertEq(acct.nonce(), 1);
        assertEq(acct.commitment(), commitmentAt(1));
    }

    function test_contractCall_andSecondAction() public {
        bytes memory data = abi.encodeCall(Sink.ping, ());
        acct.commit(_seal(0, address(sink), 0, data));
        vm.roll(block.number + 1);
        acct.execute(secretAt(0), address(sink), 0, data, commitmentAt(1));

        // The second action uses the next derived secret.
        acct.commit(_seal(1, address(sink), 2 ether, data));
        vm.roll(block.number + 1);
        acct.execute(secretAt(1), address(sink), 2 ether, data, commitmentAt(2));

        assertEq(sink.calls(), 2);
        assertEq(address(sink).balance, 2 ether);
        assertEq(acct.nonce(), 2);
    }

    function test_revert_wrongPassword() public {
        bytes32 wrong = keccak256("guess");
        vm.expectRevert(HashLockAccount.WrongPassword.selector);
        acct.execute(wrong, alice, 1 ether, "", commitmentAt(1));
    }

    function test_revert_notCommitted() public {
        vm.expectRevert(HashLockAccount.NotCommitted.selector);
        acct.execute(secretAt(0), alice, 1 ether, "", commitmentAt(1));
    }

    function test_revert_sameBlockReveal() public {
        acct.commit(_seal(0, alice, 1 ether, ""));
        vm.expectRevert(abi.encodeWithSelector(HashLockAccount.TooEarly.selector, block.number + 1));
        acct.execute(secretAt(0), alice, 1 ether, "", commitmentAt(1));
    }

    /// The attacker reads the secret from the honest reveal in the mempool and tries to
    /// redirect the funds in the same block, then with the stale secret later.
    function test_frontRunner_cannotRedirect() public {
        acct.commit(_seal(0, alice, 1 ether, ""));
        vm.roll(block.number + 1);

        // Honest reveal is pending; the attacker now knows secretAt(0).
        bytes32 leaked = secretAt(0);
        bytes32 attackerNext = keccak256(abi.encode(bytes32("attacker")));
        bytes32 evil = acct.sealIntent(0, leaked, attacker, 10 ether, "", attackerNext);

        vm.startPrank(attacker);
        acct.commit(evil);
        vm.expectRevert(abi.encodeWithSelector(HashLockAccount.TooEarly.selector, block.number + 1));
        acct.execute(leaked, attacker, 10 ether, "", attackerNext);
        vm.stopPrank();

        // Honest reveal lands in this block.
        acct.execute(leaked, alice, 1 ether, "", commitmentAt(1));

        // Next block: the attacker's sealed intent is old enough, but the secret is spent.
        vm.roll(block.number + 1);
        vm.prank(attacker);
        vm.expectRevert(HashLockAccount.WrongPassword.selector);
        acct.execute(leaked, attacker, 10 ether, "", attackerNext);

        assertEq(attacker.balance, 0);
        assertEq(address(acct).balance, 9 ether);
    }

    /// Changing any field of a sealed intent at reveal time is rejected.
    function test_revert_tamperedCall() public {
        acct.commit(_seal(0, alice, 1 ether, ""));
        vm.roll(block.number + 1);
        vm.expectRevert(HashLockAccount.NotCommitted.selector);
        acct.execute(secretAt(0), attacker, 1 ether, "", commitmentAt(1));
        vm.expectRevert(HashLockAccount.NotCommitted.selector);
        acct.execute(secretAt(0), alice, 2 ether, "", commitmentAt(1));
    }

    function test_revert_replay() public {
        acct.commit(_seal(0, alice, 1 ether, ""));
        vm.roll(block.number + 1);
        acct.execute(secretAt(0), alice, 1 ether, "", commitmentAt(1));
        vm.expectRevert(HashLockAccount.WrongPassword.selector);
        acct.execute(secretAt(0), alice, 1 ether, "", commitmentAt(1));
    }

    function test_failedCall_rollsBack() public {
        bytes memory data = abi.encodeCall(Sink.boom, ());
        acct.commit(_seal(0, address(sink), 0, data));
        vm.roll(block.number + 1);
        vm.expectRevert();
        acct.execute(secretAt(0), address(sink), 0, data, commitmentAt(1));
        // Nothing was spent: the same intent can be retried.
        assertEq(acct.nonce(), 0);
        assertEq(acct.commitment(), commitmentAt(0));
    }

    function test_revert_doubleCommit() public {
        bytes32 s = _seal(0, alice, 1 ether, "");
        acct.commit(s);
        vm.expectRevert(HashLockAccount.AlreadyCommitted.selector);
        acct.commit(s);
    }

    function testFuzz_wrongSecret(bytes32 guess) public {
        vm.assume(guess != secretAt(0));
        vm.expectRevert(HashLockAccount.WrongPassword.selector);
        acct.execute(guess, attacker, 1 ether, "", commitmentAt(1));
    }

    /// Fixed vector shared with the web UI (site/js/hashlock.js), so both derive the same values.
    function test_derivationVector() public pure {
        bytes32 p = 0x0101010101010101010101010101010101010101010101010101010101010101;
        bytes32 s0 = keccak256(abi.encodePacked(p, uint256(0)));
        assertEq(s0, 0xc9c2b9c48fb9c3ca9e71817fb01e907be3e0eda4d950bbdcb6dcc4c1a73a6537);
    }
}
