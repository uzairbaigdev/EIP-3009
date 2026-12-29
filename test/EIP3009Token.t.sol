// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import { EIP3009Token } from "../src/EIP3009Token.sol";

/// @dev Minimal subset of Foundry's cheatcode interface, declared locally so
///      this project has zero external dependencies.
interface Vm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function expectRevert(bytes4 revertData) external;
}

/// @title EIP3009TokenTest
/// @notice Tests for gasless EIP-3009 transfers, replay protection, expiry,
///         cancellation, front-running protection, and basic ERC-20 behavior.
contract EIP3009TokenTest {
    Vm internal constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    EIP3009Token internal token;

    uint256 internal constant ALICE_PK = 0xA11CE;
    uint256 internal constant BOB_PK = 0xB0B;
    address internal alice;
    address internal bob;
    address internal relayer = address(0x9E1A7E9);

    uint256 internal constant INITIAL_SUPPLY = 1_000_000 * 10 ** 6;
    uint256 internal constant AMOUNT = 100 * 10 ** 6;

    function setUp() public {
        alice = vm.addr(ALICE_PK);
        bob = vm.addr(BOB_PK);
        token = new EIP3009Token("Saylani USD", "sUSD", 6, INITIAL_SUPPLY);
        // Fund Alice; the test contract is the deployer/owner.
        token.transfer(alice, 10_000 * 10 ** 6);
        vm.warp(1_700_000_000);
    }

    // ---------------------------------------------------------------------
    // Helpers
    // ---------------------------------------------------------------------

    function _signTransfer(
        uint256 pk,
        bytes32 typehash,
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce
    ) internal returns (uint8 v, bytes32 r, bytes32 s) {
        bytes32 structHash = keccak256(abi.encode(typehash, from, to, value, validAfter, validBefore, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", token.DOMAIN_SEPARATOR(), structHash));
        return vm.sign(pk, digest);
    }

    function _signCancel(uint256 pk, address authorizer, bytes32 nonce)
        internal
        returns (uint8 v, bytes32 r, bytes32 s)
    {
        bytes32 structHash = keccak256(abi.encode(token.CANCEL_AUTHORIZATION_TYPEHASH(), authorizer, nonce));
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", token.DOMAIN_SEPARATOR(), structHash));
        return vm.sign(pk, digest);
    }

    function _assertEq(uint256 a, uint256 b, string memory message) internal pure {
        require(a == b, message);
    }

    function _assertTrue(bool condition, string memory message) internal pure {
        require(condition, message);
    }

    // ---------------------------------------------------------------------
    // transferWithAuthorization
    // ---------------------------------------------------------------------

    function test_TransferWithAuthorization_RelayerPaysGas() public {
        bytes32 nonce = keccak256("nonce-1");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        uint256 aliceBefore = token.balanceOf(alice);
        uint256 bobBefore = token.balanceOf(bob);

        // A third-party relayer submits Alice's signature.
        vm.prank(relayer);
        token.transferWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);

        _assertEq(token.balanceOf(alice), aliceBefore - AMOUNT, "alice balance");
        _assertEq(token.balanceOf(bob), bobBefore + AMOUNT, "bob balance");
        _assertTrue(token.authorizationState(alice, nonce), "nonce marked used");
    }

    function test_TransferWithAuthorization_ReplayReverts() public {
        bytes32 nonce = keccak256("nonce-replay");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        token.transferWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);

        vm.expectRevert(EIP3009Token.AuthorizationAlreadyUsed.selector);
        token.transferWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);
    }

    function test_TransferWithAuthorization_ExpiredReverts() public {
        bytes32 nonce = keccak256("nonce-expired");
        uint256 validAfter = block.timestamp - 2 hours;
        uint256 validBefore = block.timestamp - 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        vm.expectRevert(EIP3009Token.AuthorizationExpired.selector);
        token.transferWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);
    }

    function test_TransferWithAuthorization_NotYetValidReverts() public {
        bytes32 nonce = keccak256("nonce-future");
        uint256 validAfter = block.timestamp + 1 hours;
        uint256 validBefore = block.timestamp + 2 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        vm.expectRevert(EIP3009Token.AuthorizationNotYetValid.selector);
        token.transferWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);
    }

    function test_TransferWithAuthorization_WrongSignerReverts() public {
        bytes32 nonce = keccak256("nonce-wrong-signer");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        // Bob signs, but the authorization claims the funds come from Alice.
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            BOB_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        vm.expectRevert(EIP3009Token.InvalidSignature.selector);
        token.transferWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);
    }

    function test_TransferWithAuthorization_TamperedAmountReverts() public {
        bytes32 nonce = keccak256("nonce-tampered");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        // Relayer tries to take more than Alice authorized.
        vm.expectRevert(EIP3009Token.InvalidSignature.selector);
        token.transferWithAuthorization(alice, bob, AMOUNT * 2, validAfter, validBefore, nonce, v, r, s);
    }

    function test_TransferWithAuthorization_InsufficientBalanceReverts() public {
        bytes32 nonce = keccak256("nonce-too-much");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        uint256 tooMuch = token.balanceOf(alice) + 1;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, tooMuch, validAfter, validBefore, nonce
        );

        vm.expectRevert(EIP3009Token.InsufficientBalance.selector);
        token.transferWithAuthorization(alice, bob, tooMuch, validAfter, validBefore, nonce, v, r, s);
        // The failed attempt must not consume the nonce.
        _assertTrue(!token.authorizationState(alice, nonce), "nonce still unused");
    }

    // ---------------------------------------------------------------------
    // receiveWithAuthorization
    // ---------------------------------------------------------------------

    function test_ReceiveWithAuthorization_PayeeSubmits() public {
        bytes32 nonce = keccak256("nonce-receive");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.RECEIVE_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        uint256 bobBefore = token.balanceOf(bob);
        vm.prank(bob); // Only the payee may submit.
        token.receiveWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);

        _assertEq(token.balanceOf(bob), bobBefore + AMOUNT, "bob received");
        _assertTrue(token.authorizationState(alice, nonce), "nonce marked used");
    }

    function test_ReceiveWithAuthorization_NonPayeeReverts() public {
        bytes32 nonce = keccak256("nonce-receive-frontrun");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.RECEIVE_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );

        vm.prank(relayer);
        vm.expectRevert(EIP3009Token.CallerMustBePayee.selector);
        token.receiveWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);
    }

    // ---------------------------------------------------------------------
    // cancelAuthorization
    // ---------------------------------------------------------------------

    function test_CancelAuthorization_BlocksLaterUse() public {
        bytes32 nonce = keccak256("nonce-cancel");
        uint256 validAfter = block.timestamp - 1;
        uint256 validBefore = block.timestamp + 1 hours;
        (uint8 v, bytes32 r, bytes32 s) = _signTransfer(
            ALICE_PK, token.TRANSFER_WITH_AUTHORIZATION_TYPEHASH(), alice, bob, AMOUNT, validAfter, validBefore, nonce
        );
        (uint8 cv, bytes32 cr, bytes32 cs) = _signCancel(ALICE_PK, alice, nonce);

        token.cancelAuthorization(alice, nonce, cv, cr, cs);
        _assertTrue(token.authorizationState(alice, nonce), "nonce canceled");

        vm.expectRevert(EIP3009Token.AuthorizationAlreadyUsed.selector);
        token.transferWithAuthorization(alice, bob, AMOUNT, validAfter, validBefore, nonce, v, r, s);
    }

    function test_CancelAuthorization_WrongSignerReverts() public {
        bytes32 nonce = keccak256("nonce-cancel-wrong");
        (uint8 cv, bytes32 cr, bytes32 cs) = _signCancel(BOB_PK, alice, nonce);

        vm.expectRevert(EIP3009Token.InvalidSignature.selector);
        token.cancelAuthorization(alice, nonce, cv, cr, cs);
    }

    // ---------------------------------------------------------------------
    // ERC-20 basics
    // ---------------------------------------------------------------------

    function test_ERC20_TransferApproveTransferFrom() public {
        vm.prank(alice);
        token.transfer(bob, AMOUNT);
        _assertEq(token.balanceOf(bob), AMOUNT, "bob after transfer");

        vm.prank(alice);
        token.approve(relayer, AMOUNT);
        vm.prank(relayer);
        token.transferFrom(alice, bob, AMOUNT);
        _assertEq(token.balanceOf(bob), AMOUNT * 2, "bob after transferFrom");
        _assertEq(token.allowance(alice, relayer), 0, "allowance spent");
    }

    function test_Mint_OnlyOwner() public {
        token.mint(bob, AMOUNT); // Test contract is the owner.
        _assertEq(token.balanceOf(bob), AMOUNT, "minted");

        vm.prank(alice);
        vm.expectRevert(EIP3009Token.NotOwner.selector);
        token.mint(alice, AMOUNT);
    }

    function test_DomainSeparator_BindsNameVersionChainAndContract() public view {
        bytes32 expected = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("Saylani USD")),
                keccak256(bytes("1")),
                block.chainid,
                address(token)
            )
        );
        _assertTrue(token.DOMAIN_SEPARATOR() == expected, "domain separator");
    }
}
