// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "../Base.t.sol";
import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {WhiteBeard} from "../../src/WhiteBeard.sol";
import {WhiteBeardRegistry} from "../../src/WhiteBeardRegistry.sol";
import {MockUSDC} from "../mocks/MockUSDC.sol";

interface ISafeProxyFactory {
    function createProxyWithNonce(address singleton, bytes memory initializer, uint256 saltNonce)
        external
        returns (address proxy);
}

interface ISafe {
    function setup(
        address[] calldata owners,
        uint256 threshold,
        address to,
        bytes calldata data,
        address fallbackHandler,
        address paymentToken,
        uint256 payment,
        address payable paymentReceiver
    ) external;
    function getThreshold() external view returns (uint256);
    function getOwners() external view returns (address[] memory);
    function nonce() external view returns (uint256);
    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) external view returns (bytes32);
    function execTransaction(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address payable refundReceiver,
        bytes memory signatures
    ) external payable returns (bool success);
}

/// @dev Real Gnosis Safes (v1.4.1, the canonical deployment on Base) created in the fork with test
///      signers: an admin Safe 3-of-5 and a guardian Safe 2-of-6 (test fixtures, not the production
///      compositions), acting on the registry
///      and a client contract through `execTransaction`. Needs BASE_RPC_URL; skipped otherwise.
contract SafeForkTest is BaseTest {
    uint256 internal constant PINNED_BLOCK = 52_269_000;
    address internal constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    address internal constant SAFE_PROXY_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address internal constant SAFE_L2_SINGLETON = 0x29fcB43b46531BcA003ddC8FCB67FFE91900C762;
    address internal constant SAFE_FALLBACK_HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;

    bool internal forked;
    uint256[5] internal adminKeys = [uint256(0xA1), 0xA2, 0xA3, 0xA4, 0xA5];
    uint256[6] internal guardianKeys = [uint256(0x61), 0x62, 0x63, 0x64, 0x65, 0x66];
    ISafe internal adminSafe;
    ISafe internal guardianSafe;

    function setUp() public override {
        string memory url = vm.envOr("BASE_RPC_URL", string(""));
        if (bytes(url).length == 0) return;
        vm.createSelectFork(url, PINNED_BLOCK);
        forked = true;

        address[] memory admins = new address[](5);
        for (uint256 i = 0; i < 5; i++) {
            admins[i] = vm.addr(adminKeys[i]);
        }
        adminSafe = _createSafe(admins, 3, 1);
        address[] memory guardians = new address[](6);
        for (uint256 i = 0; i < 6; i++) {
            guardians[i] = vm.addr(guardianKeys[i]);
        }
        guardianSafe = _createSafe(guardians, 2, 2);

        safe = address(adminSafe);
        guardian = address(guardianSafe);
        _deployStack(BASE_USDC);
        (clientKeyX, clientKeyY) = vm.publicKeyP256(clientKey);
        vm.prank(deployer);
        quant = WhiteBeard(factory.deploy(clientId, clientKeyX, clientKeyY));
        usdc = MockUSDC(BASE_USDC);
    }

    modifier onFork() {
        vm.skip(!forked);
        _;
    }

    function _createSafe(address[] memory owners, uint256 threshold, uint256 saltNonce) internal returns (ISafe) {
        bytes memory init = abi.encodeCall(
            ISafe.setup, (owners, threshold, address(0), "", SAFE_FALLBACK_HANDLER, address(0), 0, payable(address(0)))
        );
        return ISafe(ISafeProxyFactory(SAFE_PROXY_FACTORY).createProxyWithNonce(SAFE_L2_SINGLETON, init, saltNonce));
    }

    /// @dev Signs with `count` keys from `keys`, ordered by signer address as the Safe requires.
    function _sign(ISafe s, uint256[] memory keys, uint256 count, address to, bytes memory data)
        internal
        view
        returns (bytes memory sigs)
    {
        bytes32 h = s.getTransactionHash(to, 0, data, 0, 0, 0, 0, address(0), address(0), s.nonce());
        // sort the chosen keys by address
        uint256[] memory chosen = new uint256[](count);
        for (uint256 i = 0; i < count; i++) {
            chosen[i] = keys[i];
        }
        for (uint256 i = 0; i < count; i++) {
            for (uint256 j = i + 1; j < count; j++) {
                if (vm.addr(chosen[j]) < vm.addr(chosen[i])) (chosen[i], chosen[j]) = (chosen[j], chosen[i]);
            }
        }
        for (uint256 i = 0; i < count; i++) {
            (uint8 v, bytes32 r, bytes32 sg) = vm.sign(chosen[i], h);
            sigs = abi.encodePacked(sigs, r, sg, v);
        }
    }

    function _exec(ISafe s, uint256[] memory keys, uint256 count, address to, bytes memory data)
        internal
        returns (bool)
    {
        bytes memory sigs = _sign(s, keys, count, to, data);
        return s.execTransaction(to, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sigs);
    }

    /// @dev Expects the Safe to refuse (too few signatures: GS020) or the inner call to fail (GS013).
    function _execExpectRevert(
        ISafe s,
        uint256[] memory keys,
        uint256 count,
        address to,
        bytes memory data,
        string memory reason
    ) internal {
        bytes memory sigs = _sign(s, keys, count, to, data);
        vm.expectRevert(bytes(reason));
        s.execTransaction(to, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sigs);
    }

    function _admin(uint256 count) internal view returns (uint256[] memory k) {
        k = new uint256[](5);
        for (uint256 i = 0; i < 5; i++) {
            k[i] = adminKeys[i];
        }
        count;
    }

    function _guard() internal view returns (uint256[] memory k) {
        k = new uint256[](6);
        for (uint256 i = 0; i < 6; i++) {
            k[i] = guardianKeys[i];
        }
    }

    function test_safes_areRealAndConfigured() public onFork {
        assertEq(adminSafe.getThreshold(), 3);
        assertEq(adminSafe.getOwners().length, 5);
        assertEq(guardianSafe.getThreshold(), 2);
        assertEq(guardianSafe.getOwners().length, 6);
        assertEq(registry.safe(), address(adminSafe));
        assertEq(registry.guardian(), address(guardianSafe));
    }

    function test_guardian2of6_pauses_admin3of5_unpauses() public onFork {
        bytes memory pauseData = abi.encodeCall(WhiteBeardRegistry.pause, ());
        // one guardian signature is not enough (the Safe itself refuses: GS020)
        _execExpectRevert(guardianSafe, _guard(), 1, address(registry), pauseData, "GS020");
        assertTrue(_exec(guardianSafe, _guard(), 2, address(registry), pauseData));
        assertTrue(registry.paused());

        bytes memory unpauseData = abi.encodeCall(WhiteBeardRegistry.unpause, ());
        // the guardian cannot unpause: the registry reverts inside the Safe transaction (GS013)
        _execExpectRevert(guardianSafe, _guard(), 2, address(registry), unpauseData, "GS013");
        assertTrue(registry.paused());
        // two admin signatures are not enough
        _execExpectRevert(adminSafe, _admin(3), 2, address(registry), unpauseData, "GS020");
        assertTrue(_exec(adminSafe, _admin(3), 3, address(registry), unpauseData));
        assertFalse(registry.paused());
    }

    function test_adminSafe_sweepsAndClearsFreeze_withinTheContractsBounds() public onFork {
        uint256 K = 1_000 * USDC_UNIT;
        deal(BASE_USDC, address(quant), 2 * K, true);
        _recordDeposit(K);
        // admin freeze from the guardian (2-of-6), clear from the admin Safe (3-of-5)
        assertTrue(_exec(guardianSafe, _guard(), 2, address(quant), abi.encodeCall(WhiteBeard.adminFreeze, ())));
        assertTrue(quant.adminFrozen());
        assertTrue(_exec(adminSafe, _admin(3), 3, address(quant), abi.encodeCall(WhiteBeard.clearAdminFreeze, ())));
        assertFalse(quant.adminFrozen());
        // a sweep above backing fails inside the contract even with the full quorum
        _execExpectRevert(
            adminSafe, _admin(3), 3, address(quant), abi.encodeCall(WhiteBeard.sweep, (K + 1, settlement)), "GS013"
        );
        assertTrue(_exec(adminSafe, _admin(3), 3, address(quant), abi.encodeCall(WhiteBeard.sweep, (K, settlement))));
        assertEq(quant.free(), K);
        assertEq(quant.backing(), 0);
    }

    function test_adminSafe_coSignsAboveCapPayout() public onFork {
        uint256 amount = DAILY_WITHDRAWAL_CAP + 1;
        deal(BASE_USDC, address(quant), 2 * amount, true);
        _recordDeposit(amount);
        _registerWallet();
        _recordWithdrawal(amount, keccak256("ref"));
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, amount, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory data = abi.encodeCall(WhiteBeard.exit, (amount, n, e, a, ""));
        assertTrue(_exec(adminSafe, _admin(3), 3, address(quant), data));
        assertEq(MockUSDC(BASE_USDC).balanceOf(clientWallet), amount);
    }

    function test_registry_timelocksThroughTheSafe() public onFork {
        address lp = makeAddr("lp");
        assertTrue(
            _exec(
                adminSafe, _admin(3), 3, address(registry), abi.encodeCall(WhiteBeardRegistry.proposeSettlement, (lp))
            )
        );
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateSettlement(lp);
        skip(48 hours);
        vm.prank(activator);
        registry.activateSettlement(lp);
        assertTrue(registry.isSettlement(lp));
    }
}
