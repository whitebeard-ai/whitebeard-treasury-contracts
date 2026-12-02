// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Script, console} from "forge-std/Script.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {FCL_Elliptic_ZZ} from "FreshCryptoLib/FCL_elliptic.sol";

import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";
import {WhiteBeardFactory} from "../src/WhiteBeardFactory.sol";
import {WhiteBeard} from "../src/WhiteBeard.sol";
import {WhiteBeardWebAuthnVerifier} from "../src/WhiteBeardWebAuthnVerifier.sol";

/// @dev Not a deployment. Broadcasts a passkey-signed instruction to a local anvil started with
///      --optimism --fork-url <Base>, so the signature is verified by the node's RIP-7212 precompile
///      rather than forge's local EVM (which lacks it and takes the FreshCryptoLib fallback).
///      forge script script/PrecompileCheck.s.sol --rpc-url http://127.0.0.1:8547 --broadcast --private-key <anvil key 0>
contract PrecompileCheck is Script {
    uint256 internal constant CLIENT_KEY = 0xC11E27;

    function run() external {
        address sender = msg.sender;
        vm.startBroadcast();
        WhiteBeardWebAuthnVerifier verifier = new WhiteBeardWebAuthnVerifier();
        WhiteBeardRegistry registry = new WhiteBeardRegistry(
            0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913,
            address(verifier),
            sha256("whitebeard.ai"),
            sender,
            sender,
            sender,
            sender,
            sender,
            sender,
            1e10,
            1e11,
            address(0xdead),
            address(0),
            0,
            10_000,
            10_000
        );
        WhiteBeardFactory factory = new WhiteBeardFactory(address(registry));
        registry.setFactory(address(factory));
        (uint256 x, uint256 y) = vm.publicKeyP256(CLIENT_KEY);
        WhiteBeard quant = WhiteBeard(factory.deploy(keccak256("precompile-check"), x, y));

        address wallet = address(0xBEEF);
        uint256 nonce = quant.nonce();
        uint256 expiresAt = block.timestamp + 1 days;
        bytes32 digest =
            quant.hashTypedData(keccak256(abi.encode(quant.CHANGE_ADDRESS_TYPEHASH(), wallet, nonce, expiresAt)));
        quant.changeWithdrawalAddress(wallet, nonce, expiresAt, _assert(digest));
        vm.stopBroadcast();
        console.log("quant", address(quant));
    }

    function _assert(bytes32 digest) internal pure returns (WebAuthn.WebAuthnAuth memory auth) {
        auth.authenticatorData = abi.encodePacked(sha256("whitebeard.ai"), bytes1(0x05), uint32(1));
        auth.clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"',
            Base64.encodeURL(abi.encodePacked(digest)),
            '","origin":"https://whitebeard.ai"}'
        );
        auth.typeIndex = 1;
        auth.challengeIndex = 23;
        bytes32 messageHash = sha256(abi.encodePacked(auth.authenticatorData, sha256(bytes(auth.clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(CLIENT_KEY, messageHash);
        uint256 sU = uint256(s);
        if (sU > FCL_Elliptic_ZZ.n / 2) sU = FCL_Elliptic_ZZ.n - sU;
        auth.r = uint256(r);
        auth.s = sU;
    }
}
