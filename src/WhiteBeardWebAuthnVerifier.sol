// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {WebAuthn} from "webauthn-sol/WebAuthn.sol";

/// @title WhiteBeardWebAuthnVerifier
/// @author WhiteBeard
/// @notice Stateless, ownerless. Checks a WebAuthn assertion (the client's passkey) over a 32-byte
///         challenge against a P-256 public key: the RIP-7212 precompile on Base, with the
///         FreshCryptoLib fallback where the precompile is absent. Deployed once; every `WhiteBeard`
///         client contract reads its address from the registry at deployment and keeps it as an
///         immutable, so the curve arithmetic is compiled once rather than repeated in each client
///         contract. Nothing here can be changed after deployment.
/// @dev A thin wrapper over `WebAuthn.verify` of webauthn-sol, with user verification required. What the
///      library checks: the signature is low-s (`s` at most half the curve order) and valid for (x, y) over
///      `sha256(authenticatorData ‖ sha256(clientDataJSON))`, first through the precompile at address 0x100
///      and otherwise through FreshCryptoLib; the client data's type is `webauthn.get`; its challenge field
///      equals the base64url encoding of the 32 challenge bytes; the user-present and user-verified flags are
///      set in the authenticator data. What it does not check, by design of the library: the origin and the
///      relying-party id hash (the client contracts check it themselves against `registry.rpIdHash`), the signature
///      counter, the backup state and the extensions. The client contracts bind every signed instruction to
///      a nonce and an expiry inside the challenge. Once the type and challenge checks have passed, an
///      `authenticatorData` shorter than 33 bytes reverts (out-of-bounds read) rather than returning false.
/// @custom:security-contact info@whitebeard.ai
contract WhiteBeardWebAuthnVerifier {
    /// @notice Verifies one assertion. Anyone may call; the result depends on the arguments alone.
    /// @param challenge the 32-byte challenge the assertion must carry; in the client contracts, the EIP-712
    ///                  digest of the signed instruction
    /// @param auth      the assertion: authenticatorData, clientDataJSON, the indexes of the challenge and
    ///                  type fields in the client data, r, s
    /// @param x         the x coordinate of the client's P-256 public key
    /// @param y         the y coordinate of the client's P-256 public key
    /// @return true only for a well-formed `webauthn.get` assertion over `challenge` with the user
    ///         present and verified flags set and a low-s P-256 signature by (x, y); false otherwise
    function verify(bytes32 challenge, WebAuthn.WebAuthnAuth calldata auth, uint256 x, uint256 y)
        external
        view
        returns (bool)
    {
        return WebAuthn.verify(abi.encodePacked(challenge), true, auth, x, y);
    }
}
