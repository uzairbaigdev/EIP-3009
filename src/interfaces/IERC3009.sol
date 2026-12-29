// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/// @title IERC3009
/// @notice Interface for EIP-3009: Transfer With Authorization.
/// @dev Lets a token holder authorize a transfer by signing an EIP-712 typed
///      message off-chain. Anyone (a relayer) can then submit that signature
///      on-chain and pay the gas, so the holder never needs ETH for the
///      transfer itself.
interface IERC3009 {
    /// @notice Emitted when a signed authorization is successfully used.
    event AuthorizationUsed(address indexed authorizer, bytes32 indexed nonce);

    /// @notice Emitted when a signed authorization is canceled before use.
    event AuthorizationCanceled(address indexed authorizer, bytes32 indexed nonce);

    /// @notice Returns whether an authorization nonce has been used or canceled.
    /// @param authorizer The address that signed the authorization.
    /// @param nonce The unique 32-byte nonce of the authorization.
    /// @return True if the authorization can no longer be used.
    function authorizationState(address authorizer, bytes32 nonce) external view returns (bool);

    /// @notice Transfer tokens using a signed authorization.
    /// @dev The signature must be an EIP-712 signature by `from` over the
    ///      TransferWithAuthorization struct. Any relayer may submit it.
    /// @param from Payer address (the signer).
    /// @param to Payee address.
    /// @param value Amount of tokens to transfer.
    /// @param validAfter Unix time after which the authorization becomes valid.
    /// @param validBefore Unix time before which the authorization must be used.
    /// @param nonce Unique nonce chosen by the signer (replay protection).
    /// @param v ECDSA recovery id.
    /// @param r ECDSA signature component.
    /// @param s ECDSA signature component.
    function transferWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;

    /// @notice Receive tokens using a signed authorization.
    /// @dev Same as {transferWithAuthorization}, except the caller must be the
    ///      payee (`to == msg.sender`). This prevents a relayer from
    ///      front-running the payment and redirecting its benefit.
    function receiveWithAuthorization(
        address from,
        address to,
        uint256 value,
        uint256 validAfter,
        uint256 validBefore,
        bytes32 nonce,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external;

    /// @notice Cancel an unused authorization so it can never be submitted.
    /// @dev The signature must be an EIP-712 signature by `authorizer` over
    ///      the CancelAuthorization struct.
    /// @param authorizer The address that signed the original authorization.
    /// @param nonce The nonce of the authorization to cancel.
    /// @param v ECDSA recovery id.
    /// @param r ECDSA signature component.
    /// @param s ECDSA signature component.
    function cancelAuthorization(address authorizer, bytes32 nonce, uint8 v, bytes32 r, bytes32 s) external;
}
