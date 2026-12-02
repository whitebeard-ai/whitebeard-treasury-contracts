// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";
import {FactoryV2Mock} from "./mocks/ClientV2Mock.sol";
import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {WhiteBeard} from "../src/WhiteBeard.sol";
import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";
import {WhiteBeardPayoutVault} from "../src/WhiteBeardPayoutVault.sol";
import {MockToken} from "./mocks/MockUSDC.sol";

/// @dev SPEC.md section 10, the scenario catalog: every row whose outcome the contracts decide, numbered as there.
///      Rows that live entirely in the application (screening, MT5 calls, quotes, notices) are not here.
contract ScenariosTest is BaseTest {
    bytes32 internal constant REF = keccak256("WB-WDR-op");
    uint256 internal constant K = 1_000 * USDC_UNIT;

    function setUp() public override {
        super.setUp();
        _fund(address(vault), 1_000_000 * USDC_UNIT);
    }

    // ================================================================ Deposits
    function test_D1_cleanDeposit() public {
        _fund(stranger, 10 * K);
        vm.prank(stranger);
        usdc.transfer(address(quant), 10 * K); // from the client's exchange account
        assertEq(quant.free(), 10 * K, "arrives as free funds");
        _recordDeposit(10 * K);
        assertEq(quant.deposited(), 10 * K);
        assertEq(quant.free(), 0);
        assertEq(quant.balance(), 10 * K, "the USDC stays in the client's contract");
    }

    function test_D2_onlyTheClearedPartIsDeposited() public {
        _fundQuant(10 * K); // 8,000 cleared, 2,000 under review: the application offers 8,000
        _recordDeposit(8 * K);
        assertEq(quant.free(), 2 * K, "the reviewed part stays free, never credited");
    }

    function test_D3_dustNeverDepositsItself() public {
        for (uint256 i = 0; i < 20; i++) {
            address a = address(uint160(0xD05 + i));
            _fund(a, USDC_UNIT / 2);
            vm.prank(a);
            usdc.transfer(address(quant), USDC_UNIT / 2);
        }
        assertEq(quant.free(), 10 * USDC_UNIT);
        assertEq(quant.deposited(), 0, "nothing is deposited without the client's signature");
    }

    function test_D4_D5_D6_operatorReversesACreditThatDidNotHappen() public {
        _fundQuant(5 * K);
        _recordDeposit(5 * K);
        // MT5 refused, timed out and was found empty, or the block was reorged after the credit:
        // the Controller opens a back-office case and proposes the reversal; the admin Safe executes it
        // (F6: never the operator alone). It can only give the client free funds back.
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.reverseDeposit(5 * K);
        vm.prank(safe);
        quant.reverseDeposit(5 * K);
        assertEq(quant.deposited(), 0);
        assertEq(quant.free(), 5 * K);
        assertEq(quant.balance(), 5 * K, "no USDC moved either way");
    }

    function test_D7_oneOperationAtATime_nonceOrdersThem() public {
        _fundQuant(5 * K);
        _proposeAddress(clientWallet); // F27
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory first = _assert(clientKey, _depositDigest(quant, K, n, e));
        WebAuthn.WebAuthnAuth memory second = _assert(clientKey, _depositDigest(quant, K, n, e)); // signed in parallel
        quant.recordDeposit(K, n, e, first);
        vm.expectRevert(WhiteBeard.BadNonce.selector);
        quant.recordDeposit(K, n, e, second);
    }

    function test_D9_otherTokensAndEth() public {
        MockToken t = new MockToken();
        t.mint(address(quant), 1e18);
        assertEq(quant.free(), 0, "the USDC view is unaffected");
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = address(quant).call{value: 1 ether}("");
        assertFalse(ok, "ETH is refused");
        vm.prank(safe);
        quant.rescueToken(address(t));
        assertEq(t.balanceOf(safe), 1e18, "a listed token is rescued to the Safe, quietly");
    }

    // ================================================================ Withdrawals
    function test_W1_ownWallet_flat() public {
        _fundQuant(10 * K);
        _recordDeposit(10 * K);
        _recordWithdrawal(5 * K, REF);
        assertEq(quant.deposited(), 5 * K);
        assertEq(quant.free(), 5 * K, "available is real USDC after the withdrawal");
        assertEq(quant.balance(), 10 * K);
    }

    function test_W2_ownWallet_repeatedHalves() public {
        _fundQuant(10 * K);
        _recordDeposit(10 * K);
        _recordWithdrawal(5 * K, REF);
        _recordWithdrawal(25 * K / 10, REF);
        _recordWithdrawal(125 * K / 100, REF);
        assertEq(quant.deposited(), 125 * K / 100);
    }

    /// W3 (F21): a withdrawal to an outside address is two instructions, the trading-account debit
    /// recorded to the wallet, then the free funds paid to the registered address.
    function test_W3_toOutsideAddress_twoSteps_withinCap() public {
        _fundQuant(10 * K);
        _recordDeposit(10 * K);
        _registerWallet();
        _recordWithdrawal(5 * K, REF);
        assertEq(quant.deposited(), 5 * K);
        assertEq(quant.free(), 5 * K, "in the wallet, visible on chain, before anything leaves");
        _exit(5 * K);
        assertEq(usdc.balanceOf(clientWallet), 5 * K);
        assertEq(quant.deposited(), 5 * K);
    }

    function test_W4_toOutsideAddress_aboveCap_needsTheSafe() public {
        _fundQuant(30 * K);
        _recordDeposit(30 * K);
        _registerWallet();
        _recordWithdrawal(25 * K, REF); // the record is not a payout: no cap
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, 25 * K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDailyCap.selector);
        quant.exit(25 * K, n, e, a, c);
        // the Controller builds the Safe transaction; the signers execute it; same client signature
        vm.prank(safe);
        quant.exit(25 * K, n, e, a, "");
        assertEq(usdc.balanceOf(clientWallet), 25 * K);
    }

    function test_W4a_ownWallet_sweptBelowEntitlement_vaultTopsUp() public {
        _fundQuant(K);
        _recordDeposit(K);
        _sweepAs(safe, 600 * USDC_UNIT, settlement);
        assertEq(quant.balance(), 400 * USDC_UNIT);
        // the client asks for 700: owed afterward would be 300. The vault covers it in the same step.
        _vaultTopUp(300 * USDC_UNIT);
        _recordWithdrawal(700 * USDC_UNIT, REF);
        assertEq(quant.swept(), 300 * USDC_UNIT);
        assertEq(quant.deposited(), 300 * USDC_UNIT);
        assertEq(quant.backing(), 0);
        assertEq(quant.owed(), 0);
        assertEq(quant.free(), 700 * USDC_UNIT, "700 available with real USDC behind it");
        assertEq(quant.balance(), 700 * USDC_UNIT);
    }

    function test_W4a_withoutTopUp_owedIsVisible() public {
        _fundQuant(K);
        _recordDeposit(K);
        _sweepAs(safe, 600 * USDC_UNIT, settlement);
        _recordWithdrawal(700 * USDC_UNIT, REF);
        assertEq(quant.owed(), 300 * USDC_UNIT);
        assertEq(quant.free(), 400 * USDC_UNIT, "only 400 is real; the application offers 400");
    }

    function test_W5_profitAboveDeposits_vaultCovers() public {
        _fundQuant(10 * K);
        _recordDeposit(10 * K);
        _registerWallet();
        _vaultTopUp(1_500 * USDC_UNIT);
        assertEq(quant.free(), 0, "the profit is backing, not free: it cannot leave by exit");
        assertEq(quant.backing(), 11_500 * USDC_UNIT, "backing equals the trading-account balance");
        _recordWithdrawal(11_500 * USDC_UNIT, REF); // the whole trading-account balance, now free
        assertEq(quant.free(), 11_500 * USDC_UNIT);
        _exitBySafe(11_500 * USDC_UNIT); // above the 10k cap: the Safe
        assertEq(usdc.balanceOf(clientWallet), 11_500 * USDC_UNIT);
        assertEq(quant.deposited(), 0);
        assertEq(quant.balance(), 0);
    }

    function test_W5b_vaultCannotCover_contractOnlyPaysWhatItHolds() public {
        _fundQuant(10 * K);
        _recordDeposit(10 * K);
        _registerWallet();
        vm.prank(safe);
        vault.withdraw(1_000_000 * USDC_UNIT, settlement); // empty vault
        vm.prank(operator);
        vm.expectRevert();
        vault.topUp(address(quant), 1_500 * USDC_UNIT);
        // the record itself is bounded by deposited (10k): the profit cannot even be recorded before the top-up
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, 11_500 * USDC_UNIT, REF, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDeposited.selector);
        quant.recordWithdrawalToWallet(11_500 * USDC_UNIT, REF, n, e, a, c);
        // the largest amount payable now completes fully
        _recordWithdrawal(10 * K, REF);
        _exitBySafe(10 * K);
        assertEq(usdc.balanceOf(clientWallet), 10 * K);
    }

    function test_W5c_vaultDrainedBetweenCheckAndDebit_sameInstructionRetried() public {
        _fundQuant(10 * K);
        _recordDeposit(10 * K);
        _registerWallet();
        vm.prank(safe);
        vault.withdraw(1_000_000 * USDC_UNIT, settlement);
        uint256 n = quant.nonce();
        uint256 e = block.timestamp + 2 days;
        bytes32 d = _withdrawalDigest(quant, 11_500 * USDC_UNIT, REF, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDeposited.selector);
        quant.recordWithdrawalToWallet(11_500 * USDC_UNIT, REF, n, e, a, c);
        // the top-up is done by hand and the same signed instruction is relayed again: no second signature.
        // The manual top-up comes from a settlement address (the treasury wallet with its own keys), never
        // the admin Safe, which is not a settlement destination (P1)
        _fund(settlement, 1_500 * USDC_UNIT);
        vm.startPrank(settlement);
        usdc.approve(address(quant), 1_500 * USDC_UNIT);
        quant.topUp(1_500 * USDC_UNIT);
        vm.stopPrank();
        quant.recordWithdrawalToWallet(11_500 * USDC_UNIT, REF, n, e, a, c);
        assertEq(quant.free(), 11_500 * USDC_UNIT);
        _exitBySafe(11_500 * USDC_UNIT); // above the cap: the Safe is the co-signer, as msg.sender
        assertEq(usdc.balanceOf(clientWallet), 11_500 * USDC_UNIT);
    }

    function test_W6_addressChangedThreeHoursAgo() public {
        _fundQuant(K);
        _proposeAddress(clientWallet);
        skip(3 hours);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.NoWithdrawalAddress.selector);
        quant.exit(K, n, e, a, c);
        // the trading account and the wallet still work: nothing can leave the wallet yet
        _recordDeposit(K);
        _recordWithdrawal(K, REF);
    }

    function test_W7_adminFreeze_everythingStops() public {
        _fundQuant(2 * K);
        _recordDeposit(K);
        _registerWallet();
        vm.prank(freezer);
        quant.adminFreeze();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.exit(K, n, e, a, c);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.sweep(K, settlement);
        WebAuthn.WebAuthnAuth memory dep = _assert(clientKey, _depositDigest(quant, K, n, e));
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.recordDeposit(K, n, e, dep);
        vm.prank(safe);
        quant.clearAdminFreeze();
        quant.exit(K, n, e, a, c);
    }

    function test_W7a_clientFreeze_sweepsDepositsContinue_topUpsRefused() public {
        _fundQuant(2 * K);
        _recordDeposit(K);
        _registerWallet();
        vm.prank(operator);
        quant.clientFreeze();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.exit(K, n, e, a, c);
        _sweepAs(operator, K / 2, settlement);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.ClientFrozen.selector); // F24: no WhiteBeard money into a frozen contract
        vault.topUp(address(quant), K / 2);
        _recordDeposit(K / 2);
        assertEq(quant.deposited(), 3 * K / 2);
        vm.prank(safe);
        quant.clearClientFreeze();
        _vaultTopUp(K / 2); // the settlement catches up once the freeze is cleared
        assertEq(quant.swept(), 0);
    }

    function test_W7b_angryClient() public {
        _fundQuant(K);
        _recordDeposit(K);
        for (uint256 i = 0; i < 3; i++) {
            vm.prank(operator);
            quant.clientFreeze();
            _sweepAs(operator, K / 4, settlement);
        }
        assertEq(quant.swept(), 3 * K / 4, "the client freeze never blocks sweeps");
    }

    function test_W8_registryPaused_everythingEverywhere_usdcStillArrives() public {
        vm.prank(deployer);
        WhiteBeard q2 = WhiteBeard(factory.deploy(keccak256("c2"), clientKeyX, clientKeyY));
        _fundQuant(K);
        usdc.mint(address(q2), K);
        _recordDeposit(K);
        _recordDepositAs(q2, clientKey, K);
        vm.prank(guardian);
        registry.pause();
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.sweep(1, settlement);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        q2.sweep(1, settlement);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.IsPaused.selector);
        vault.topUp(address(quant), 1);
        _fund(stranger, K);
        vm.prank(stranger);
        usdc.transfer(address(q2), K);
        assertEq(q2.free(), K);
        vm.prank(safe);
        registry.unpause();
        _sweepAs(safe, 1, settlement);
    }

    function test_W9_sameInstructionTwice() public {
        _fundQuant(K);
        _recordDeposit(K);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, K, REF, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        quant.recordWithdrawalToWallet(K, REF, n, e, a, c);
        vm.expectRevert(WhiteBeard.BadNonce.selector);
        quant.recordWithdrawalToWallet(K, REF, n, e, a, c);
    }

    function test_W10_expiredSignature() public {
        _fundQuant(K);
        _proposeAddress(clientWallet); // F27
        uint256 n = quant.nonce();
        uint256 e = block.timestamp + 2 minutes;
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, K, n, e));
        skip(3 minutes);
        vm.expectRevert(WhiteBeard.Expired.selector);
        quant.recordDeposit(K, n, e, a);
    }

    function test_W11_keyRotatedBetweenSigningAndRelay() public {
        _fundQuant(K);
        _proposeAddress(clientWallet); // F27
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        uint256 n = quant.nonce();
        uint256 e = block.timestamp + 2 days;
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        n = quant.nonce();
        WebAuthn.WebAuthnAuth memory inFlight = _assert(clientKey, _depositDigest(quant, K, n, e));
        skip(24 hours);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(K, n, e, inFlight);
        _recordDepositAs(quant, 0x5EC0, K);
    }

    function test_W15_twoDevicesAtOnce() public {
        _fundQuant(2 * K);
        _recordDeposit(2 * K);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d1 = _withdrawalDigest(quant, K, REF, n, e);
        bytes32 d2 = _withdrawalDigest(quant, K / 2, keccak256("other"), n, e);
        WebAuthn.WebAuthnAuth memory a1 = _assert(clientKey, d1);
        WebAuthn.WebAuthnAuth memory a2 = _assert(clientKey, d2);
        bytes memory c1 = _coSign(d1);
        bytes memory c2 = _coSign(d2);
        quant.recordWithdrawalToWallet(K, REF, n, e, a1, c1);
        vm.expectRevert(WhiteBeard.BadNonce.selector);
        quant.recordWithdrawalToWallet(K / 2, keccak256("other"), n, e, a2, c2);
    }

    function test_W16_5b_operatorRevoked_safeCoSigns_newKeyAfter48h() public {
        _fundQuant(5 * K);
        _recordDeposit(5 * K);
        _registerWallet();
        // 3. revoke immediately
        bytes32 role = registry.ROLE_OPERATOR();
        vm.prank(safe);
        registry.removeRole(role);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, 2 * K, REF, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory stolen = _coSign(d);
        vm.expectRevert(WhiteBeard.BadCoSignature.selector);
        quant.recordWithdrawalToWallet(2 * K, REF, n, e, a, stolen);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotRegistryOrSweeper.selector);
        quant.sweep(1, settlement);
        // 4. instructions continue through the Safe: the record, then the payout
        vm.prank(safe);
        quant.recordWithdrawalToWallet(2 * K, REF, n, e, a, "");
        n = quant.nonce();
        e = _exp();
        d = _exitDigest(quant, K, n, e);
        a = _assert(clientKey, d);
        vm.expectRevert(WhiteBeard.BadCoSignature.selector);
        quant.exit(K, n, e, a, stolen);
        vm.prank(safe);
        quant.exit(K, n, e, a, "");
        // 5. new key after 48 h
        uint256 newKey = 0x0B5E;
        vm.prank(safe);
        registry.proposeRole(role, vm.addr(newKey));
        skip(48 hours);
        vm.prank(activator);
        registry.activateRole(role);
        n = quant.nonce();
        e = _exp();
        d = _exitDigest(quant, K, n, e);
        a = _assert(clientKey, d);
        bytes memory fresh = _coSignWith(newKey, d);
        quant.exit(K, n, e, a, fresh);
        assertEq(usdc.balanceOf(clientWallet), 2 * K);
    }

    function test_W17_usdcBlacklistsRegisteredAddress() public {
        _fundQuant(K);
        _registerWallet();
        usdc.setBlacklisted(clientWallet, true);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(bytes("Blacklistable: account is blacklisted"));
        quant.exit(K, n, e, a, c);
        assertEq(quant.nonce(), n, "a reverted transfer consumes nothing");
        // the client registers a new address: 24 h
        address fresh = makeAddr("freshWallet");
        _proposeAddress(fresh);
        skip(24 hours);
        n = quant.nonce();
        e = _exp();
        d = _exitDigest(quant, K, n, e);
        a = _assert(clientKey, d);
        c = _coSign(d);
        quant.exit(K, n, e, a, c);
        assertEq(usdc.balanceOf(fresh), K);
    }

    function test_W18_usdcBlacklistsClientContract() public {
        _fundQuant(K);
        _recordDeposit(K);
        usdc.setBlacklisted(address(quant), true);
        vm.prank(safe);
        vm.expectRevert(bytes("Blacklistable: account is blacklisted"));
        quant.sweep(K, settlement);
        vm.prank(safe);
        quant.adminFreeze();
        assertTrue(quant.adminFrozen());
    }

    // ================================================================ Keys and addresses
    function test_K1_keyInConstructor_factoryEmitsIt() public {
        bytes32 id = keccak256("new-client");
        vm.expectEmit(true, false, false, true);
        emit WhiteBeardFactoryEvents.ClientDeployed(
            id, factory.computeAddress(id, clientKeyX, clientKeyY, id), clientKeyX, clientKeyY
        );
        vm.prank(deployer);
        factory.deploy(id, clientKeyX, clientKeyY);
    }

    function test_K3_rotation() public {
        _fundQuant(3 * K);
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        skip(12 hours);
        n = quant.nonce();
        e = _exp();
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        skip(24 hours);
        _recordDeposit(K); // the old key stays
    }

    function test_K4_K5_recovery_oldKeyCancels_orNewKeyLands() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        // K5: the real owner still holds the old key and cancels inside the 72 h
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        // K4: nobody cancels; after 72 h the new key is live
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        skip(72 hours);
        _fundQuant(2 * K);
        _recordDepositAs(quant, 0x5EC0, K);
        n = quant.nonce();
        e = _exp();
        WebAuthn.WebAuthnAuth memory old = _assert(clientKey, _depositDigest(quant, 1, n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(1, n, e, old);
    }

    function test_K6_attackerChangesAddress_ownerFreezesAndCancels() public {
        _fundQuant(5 * K);
        _registerWallet();
        _proposeAddress(stranger); // the attacker, with the owner's passkey
        // meanwhile a payout has no destination argument: it can only go to the address in force, the owner's
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        quant.exit(K, n, e, a, c);
        assertEq(usdc.balanceOf(stranger), 0, "the attacker's pending address receives nothing");
        assertEq(usdc.balanceOf(clientWallet), K);
        // the owner clicks freeze
        vm.prank(operator);
        quant.clientFreeze();
        skip(2 days);
        assertEq(quant.activeWithdrawalAddress(), clientWallet, "held behind the freeze");
        // and cancels with the same key
        n = quant.nonce();
        e = _exp();
        quant.cancelWithdrawalAddressChange(
            n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_ADDRESS_TYPEHASH(), n, e))
        );
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.withdrawalAddress(), clientWallet);
    }

    function test_K6_sharedKeyStalemate_safeRecoverySettlesIt() public {
        _registerWallet();
        _proposeAddress(stranger);
        vm.prank(operator);
        quant.clientFreeze();
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        assertEq(quant.pendingWithdrawalAddress(), address(0), "the attacker's change is gone");
        skip(72 hours);
        vm.prank(safe);
        quant.clearClientFreeze();
        _fundQuant(K);
        _recordDepositAs(quant, 0x5EC0, K);
        assertEq(quant.withdrawalAddress(), clientWallet);
    }

    function test_K8_oneAddress_changeIs24h() public {
        _registerWallet();
        address second = makeAddr("second");
        _proposeAddress(second);
        assertEq(quant.withdrawalAddress(), clientWallet);
        assertEq(quant.pendingWithdrawalAddress(), second);
        skip(24 hours);
        assertEq(quant.activeWithdrawalAddress(), second);
    }

    // ================================================================ WhiteBeard operations
    function _threeClients() internal returns (WhiteBeard[3] memory qs) {
        qs[0] = quant;
        vm.prank(deployer);
        qs[1] = WhiteBeard(factory.deploy(keccak256("c2"), clientKeyX, clientKeyY));
        vm.prank(deployer);
        qs[2] = WhiteBeard(factory.deploy(keccak256("c3"), clientKeyX, clientKeyY));
        for (uint256 i = 0; i < 3; i++) {
            usdc.mint(address(qs[i]), 60 * K);
            _recordDepositAs(qs[i], clientKey, 60 * K);
        }
    }

    function test_O1_O1a_nightlySweep_operatorUpToTotal_safeAboveIt() public {
        WhiteBeard[3] memory qs = _threeClients();
        address[] memory addrs = new address[](3);
        uint256[] memory amts = new uint256[](3);
        // the launch total is 1,000,000; lower it for the scenario so three clients can exceed it
        vm.prank(safe);
        registry.lowerCaps(DAILY_WITHDRAWAL_CAP, 100 * K);
        for (uint256 i = 0; i < 3; i++) {
            addrs[i] = address(qs[i]);
            amts[i] = 40 * K;
        }
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.OperatorSweepCapExceeded.selector);
        registry.sweepMany(addrs, amts, settlement); // 120k > 100k
        amts[2] = 20 * K;
        vm.prank(operator);
        registry.sweepMany(addrs, amts, settlement); // 100k
        // O1a: the remainder goes to the Safe as one proposal
        amts[0] = 0 + 1;
        amts[1] = 1;
        amts[2] = 20 * K;
        vm.prank(safe);
        registry.sweepMany(addrs, amts, settlement);
        assertEq(usdc.balanceOf(settlement), 120 * K + 2);
    }

    function test_O1b_O5_compromisedOperatorSweepsOnlyToWhiteBeard() public {
        _fundQuant(2 * OPERATOR_DAILY_SWEEP_CAP);
        _recordDeposit(2 * OPERATOR_DAILY_SWEEP_CAP);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(K, stranger);
        _sweepAs(operator, OPERATOR_DAILY_SWEEP_CAP, settlement);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.OperatorSweepCapExceeded.selector);
        quant.sweep(1, settlement);
        assertEq(usdc.balanceOf(settlement), OPERATOR_DAILY_SWEEP_CAP, "it all landed in WhiteBeard's own address");
    }

    function test_O2_safeBoundedLikeEveryoneElse() public {
        _fundQuant(2 * K);
        _recordDeposit(K);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.ExceedsBacking.selector);
        quant.sweep(K + 1, settlement);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(K, makeAddr("newAddress"));
    }

    function test_O3_addSettlement48h_removeNow() public {
        _fundQuant(K);
        _recordDeposit(K);
        address lp = makeAddr("lpDedicated");
        vm.prank(safe);
        registry.proposeSettlement(lp);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(K, lp);
        skip(48 hours);
        vm.prank(activator);
        registry.activateSettlement(lp);
        _sweepAs(safe, K / 2, lp);
        vm.prank(safe);
        registry.removeSettlement(lp);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(K / 2, lp);
    }

    function test_O4_plannedOperatorRotation() public {
        _fundQuant(K);
        _recordDeposit(K);
        _registerWallet();
        bytes32 role = registry.ROLE_OPERATOR();
        uint256 newKey = 0x0B5E;
        vm.prank(safe);
        registry.proposeRole(role, vm.addr(newKey));
        // the old key keeps working for 48 h
        _recordWithdrawal(K / 2, REF);
        skip(48 hours);
        vm.prank(activator);
        registry.activateRole(role);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, K / 4, REF, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory old = _coSign(d);
        vm.expectRevert(WhiteBeard.BadCoSignature.selector);
        quant.recordWithdrawalToWallet(K / 4, REF, n, e, a, old);
        quant.recordWithdrawalToWallet(K / 4, REF, n, e, a, _coSignWith(newKey, d));
    }

    /// O9a (2026-10-15). The hacked Safe traps: removes the operator, refuses to co-sign, pauses, freezes.
    /// Every client leaves with their whole balance 30 days after asking; WhiteBeard debits MT5 off-chain.
    function test_O9a_hostileSafeTrap_clientsLeaveAfter30Days() public {
        _registerWallet();
        _fundQuant(10 * K);
        _recordDeposit(6 * K);
        vm.startPrank(safe);
        registry.removeRole(registry.ROLE_OPERATOR());
        registry.pause();
        quant.clientFreeze();
        quant.adminFreeze();
        vm.stopPrank();
        // no payout of any kind is possible: the Safe is the only co-signer and will not sign
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.exit(K, n, e, a, "");
        // the client pulls the switch
        n = quant.nonce();
        e = _exp();
        quant.requestForcedExit(
            n, e, _assert(clientKey, _simpleDigest(quant, quant.REQUEST_FORCED_EXIT_TYPEHASH(), n, e))
        );
        skip(30 days);
        vm.prank(clientWallet); // from their own wallet, paying their own gas
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), 10 * K, "principal home; MT5 settled off-chain by WhiteBeard");
        assertEq(quant.deposited(), 0);
    }

    /// O9b (2026-10-15). The hacked Safe tries to make theft possible: its own settlement address, its own
    /// operator, its own factory, itself as the new Safe. The guardian (cold, different keys) vetoes each.
    function test_O9b_hostileSafeProposals_guardianVetoes() public {
        _fundQuant(10 * K);
        _recordDeposit(10 * K);
        address thief = makeAddr("thief");
        FactoryV2Mock evil = new FactoryV2Mock(address(registry));
        vm.startPrank(safe);
        registry.proposeSettlement(thief);
        registry.proposeRole(registry.ROLE_OPERATOR(), thief);
        registry.proposeFactory(address(evil));
        registry.proposeSafe(thief);
        registry.proposeRole(registry.ROLE_GUARDIAN(), thief); // and tries to remove the guardian
        vm.stopPrank();
        vm.startPrank(guardian);
        registry.cancelSettlementProposal(thief);
        registry.cancelRoleProposal(registry.ROLE_OPERATOR());
        registry.cancelFactoryProposal();
        registry.cancelSafeProposal();
        registry.cancelRoleProposal(registry.ROLE_GUARDIAN());
        vm.stopPrank();
        skip(8 days);
        // nothing activated; the only sweep the hostile Safe can make goes to WhiteBeard's own address
        vm.startPrank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(K, thief);
        quant.sweep(K, settlement);
        vm.stopPrank();
        assertEq(usdc.balanceOf(thief), 0);
        assertEq(usdc.balanceOf(settlement), K, "WhiteBeard's money in WhiteBeard's account: no theft");
        assertEq(registry.safe(), safe);
        assertEq(registry.guardian(), guardian);
    }

    /// B1. A broker invited from WhiteBeard's back office: nothing on-chain at invitation; the contract is deployed by
    /// the operator when the owner enrolls their first passkey; the broker funds it, is invoiced, takes the
    /// rest back to its registered wallet. The same contract as every other client.
    function test_B1_brokerLifecycle_deployAtFirstPasskey_invoice_exit() public {
        bytes32 brokerId = keccak256("broker-company-uuid");
        (uint256 bx, uint256 by) = vm.publicKeyP256(0xB40C);
        assertEq(registry.currentOf(brokerId), address(0), "nothing exists at invitation");
        vm.prank(deployer); // the Controller, at the owner's first passkey
        WhiteBeard broker = WhiteBeard(factory.deploy(brokerId, bx, by));
        assertTrue(registry.isClient(address(broker)));
        usdc.mint(address(broker), 10 * K); // the broker funds its fee float
        assertEq(broker.free(), 10 * K);
        assertEq(broker.backing(), 0, "a broker has no MT5 funding: everything is free");
        vm.prank(billing);
        broker.settleInvoice("INV-2026-10", 2_000_000e6, 10e6, K);
        assertEq(broker.free(), 9 * K);
        assertEq(usdc.balanceOf(address(dividendPool)), 450e6);
        assertEq(usdc.balanceOf(treasury), 550e6);
        // the broker registers its wallet and takes the rest back: the first time a broker could do that
        uint256 n = broker.nonce();
        uint256 e = _exp();
        broker.changeWithdrawalAddress(
            clientWallet,
            n,
            e,
            _assert(
                0xB40C,
                broker.hashTypedData(keccak256(abi.encode(broker.CHANGE_ADDRESS_TYPEHASH(), clientWallet, n, e)))
            )
        );
        skip(24 hours);
        n = broker.nonce();
        e = _exp();
        bytes32 d = broker.hashTypedData(keccak256(abi.encode(broker.EXIT_TYPEHASH(), 9 * K, n, e)));
        broker.exit(9 * K, n, e, _assert(0xB40C, d), _coSign(d));
        assertEq(usdc.balanceOf(clientWallet), 9 * K);
        assertEq(broker.balance(), 0);
    }

    /// B2. The billing key is stolen: a client's free funds can be invoiced, up to the billing cap per
    /// client per day (F41), but only into WhiteBeard's own two places; the Safe removes the role at once; a
    /// refund, not a loss.
    function test_B2_stolenBillingKey_moneyOnlyReachesWhiteBeard_safeStopsItAtOnce() public {
        _fundQuant(10 * K);
        _recordDeposit(4 * K); // the MT5-backed part is out of reach
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.settleInvoice("THEFT", 0, 0, 10 * K);
        vm.prank(billing);
        quant.settleInvoice("THEFT", 0, 0, 6 * K);
        assertEq(quant.backing(), 4 * K, "backing untouched");
        vm.prank(safe);
        usdc.mint(address(quant), 10 * K); // more free funds arrive: the thief's day is still bounded by the cap
        vm.prank(billing);
        vm.expectRevert(WhiteBeardRegistry.BillingCapExceeded.selector);
        quant.settleInvoice("THEFT-MORE", 0, 0, DAILY_BILLING_CAP - 6 * K + 1);
        vm.prank(billing);
        quant.settleInvoice("THEFT-MORE", 0, 0, DAILY_BILLING_CAP - 6 * K);
        assertEq(registry.billedInWindow(address(quant)), DAILY_BILLING_CAP, "the cap for the day is spent");
        assertEq(
            usdc.balanceOf(treasury) + usdc.balanceOf(address(dividendPool)),
            DAILY_BILLING_CAP,
            "all of it in WhiteBeard's hands, and no more than the cap"
        );
        assertEq(usdc.balanceOf(billing), 0);
        bytes32 role = registry.ROLE_BILLING();
        vm.prank(safe);
        registry.removeRole(role); // immediate, no delay
        _fundQuant(K);
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.NotBilling.selector);
        quant.settleInvoice("THEFT-2", 0, 0, K);
        // refund: the treasury Safe sends the money back by a plain transfer (free funds, screened like any inflow)
        uint256 held = usdc.balanceOf(treasury);
        vm.prank(treasury);
        usdc.transfer(address(quant), held);
        assertGt(quant.free(), K);
    }

    /// S1 (the nightly settlement). At 5 pm the service reads every trading-account balance. Clients who lost
    /// are swept into the vault; clients who gained are topped up from it. Afterward every contract's
    /// backing equals its trading-account balance, and the vault netted the day's P&L.
    function test_S1_nightlySettlement_backingEqualsTradingBalance() public {
        // the vault is a settlement destination so losses flow into it
        vm.prank(safe);
        registry.proposeSettlement(address(vault));
        skip(48 hours);
        vm.prank(activator);
        registry.activateSettlement(address(vault));
        // three clients, each funded and deposited 10k
        WhiteBeard[3] memory qs;
        qs[0] = quant;
        for (uint256 i = 1; i < 3; i++) {
            vm.prank(deployer);
            qs[i] = WhiteBeard(factory.deploy(keccak256(abi.encode("s1", i)), clientKeyX, clientKeyY));
        }
        for (uint256 i = 0; i < 3; i++) {
            usdc.mint(address(qs[i]), 10 * K);
            _recordDepositAs(qs[i], clientKey, 10 * K);
        }
        // trading-account balances at 5 pm: 9,000 (lost 1,000), 10,000 (flat), 12,500 (gained 2,500)
        uint256[3] memory mt5 = [uint256(9 * K), 10 * K, 12_500 * USDC_UNIT];
        usdc.mint(address(vault), 2_500 * USDC_UNIT); // float to cover the day's gains
        uint256 vaultBefore = usdc.balanceOf(address(vault));
        // losses leg: one batch into the vault
        address[] memory losers = new address[](1);
        uint256[] memory lossAmounts = new uint256[](1);
        losers[0] = address(qs[0]);
        lossAmounts[0] = K;
        vm.prank(operator);
        registry.sweepMany(losers, lossAmounts, address(vault));
        // gains leg: one batch out of the vault
        address[] memory winners = new address[](1);
        uint256[] memory gainAmounts = new uint256[](1);
        winners[0] = address(qs[2]);
        gainAmounts[0] = 2_500 * USDC_UNIT;
        vm.prank(operator);
        vault.topUpMany(winners, gainAmounts);
        // every contract's backing equals its trading-account balance; nobody gained free funds
        for (uint256 i = 0; i < 3; i++) {
            assertEq(qs[i].backing(), mt5[i], "backing == trading-account balance");
            assertEq(qs[i].balance(), mt5[i], "the contract holds exactly the statement figure");
            assertEq(qs[i].free(), 0);
        }
        assertEq(
            usdc.balanceOf(address(vault)),
            vaultBefore + K - 2_500 * USDC_UNIT,
            "the vault netted the day: +1,000 in, -2,500 out"
        );
        // the winner takes profit out the normal way: the trading-account debit recorded, then the payout
        _registerWalletFor(qs[2]);
        uint256 n = qs[2].nonce();
        uint256 e = _exp();
        bytes32 d = qs[2].hashTypedData(
            keccak256(abi.encode(qs[2].RECORD_WITHDRAWAL_TYPEHASH(), 2_500 * USDC_UNIT, REF, n, e))
        );
        qs[2].recordWithdrawalToWallet(2_500 * USDC_UNIT, REF, n, e, _assert(clientKey, d), _coSign(d));
        assertEq(qs[2].free(), 2_500 * USDC_UNIT);
        n = qs[2].nonce();
        d = qs[2].hashTypedData(keccak256(abi.encode(qs[2].EXIT_TYPEHASH(), 2_500 * USDC_UNIT, n, e)));
        qs[2].exit(2_500 * USDC_UNIT, n, e, _assert(clientKey, d), _coSign(d));
        assertEq(usdc.balanceOf(clientWallet), 2_500 * USDC_UNIT);
        assertEq(qs[2].backing(), 10 * K);
    }

    function _registerWalletFor(WhiteBeard q) internal {
        if (q.pendingWithdrawalAddress() == address(0)) {
            // (F27: a deposit may already have put the wallet pending)
            uint256 n = q.nonce();
            uint256 e = _exp();
            q.changeWithdrawalAddress(
                clientWallet,
                n,
                e,
                _assert(
                    clientKey, q.hashTypedData(keccak256(abi.encode(q.CHANGE_ADDRESS_TYPEHASH(), clientWallet, n, e)))
                )
            );
        }
        skip(24 hours);
    }

    function test_O9_compromisedQuorum_cannotPayOutsideOrShortenTimelocks() public {
        _fundQuant(2 * K);
        _recordDeposit(K);
        _registerWallet();
        vm.startPrank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(K, stranger);
        vm.expectRevert(WhiteBeard.ExceedsBacking.selector);
        quant.sweep(K + 1, settlement);
        registry.proposeSettlement(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector); // the Safe can propose, never apply
        registry.activateSettlement(stranger);
        bytes32 opRole = registry.ROLE_OPERATOR();
        registry.proposeRole(opRole, stranger);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
        registry.activateRole(opRole);
        vm.expectRevert(WhiteBeardPayoutVault.NotSettlement.selector);
        vault.withdraw(K, stranger);
        vm.stopPrank();
        // every timelock start is an event; the earliest the quorum can move money elsewhere is 48 h, and
        // only if the activator (or the guardian) applies the proposal: here they are assumed to have missed it
        skip(48 hours);
        vm.prank(activator);
        registry.activateSettlement(stranger);
        _sweepAs(safe, K, stranger); // and even then only backing, never the client's free funds
        assertEq(quant.free(), K);
    }

    function test_O10_hostileGuardian_isANuisance() public {
        vm.startPrank(guardian);
        registry.pause();
        quant.adminFreeze();
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.unpause();
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.clearAdminFreeze();
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.sweep(1, settlement);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeSettlement(stranger);
        vm.stopPrank();
        vm.startPrank(safe);
        registry.unpause();
        quant.clearAdminFreeze();
        bytes32 gRole = registry.ROLE_GUARDIAN();
        registry.proposeRole(gRole, makeAddr("newGuardian"));
        vm.stopPrank();
        skip(48 hours);
        vm.prank(activator);
        registry.activateRole(gRole);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.pause();
    }

    function test_O11_defect_pauseThenMigratePerClient() public {
        _fundQuant(3 * K);
        _recordDeposit(2 * K);
        _sweepAs(safe, K, settlement);
        vm.prank(guardian);
        registry.pause();
        vm.prank(safe);
        WhiteBeard fixedVersion = WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2")));
        vm.prank(safe);
        quant.migrate(address(fixedVersion));
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        assertEq(fixedVersion.balance(), 2 * K);
        assertEq(fixedVersion.deposited(), 2 * K);
        assertEq(fixedVersion.swept(), K);
        assertEq(fixedVersion.backing(), K);
        assertEq(fixedVersion.free(), K);
        vm.prank(safe);
        registry.unpause();
        _registerWalletOn(fixedVersion);
    }

    function _registerWalletOn(WhiteBeard q) internal {
        if (q.pendingWithdrawalAddress() == address(0)) {
            uint256 n = q.nonce();
            uint256 e = _exp();
            q.changeWithdrawalAddress(
                clientWallet, n, e, _assert(clientKey, _changeAddressDigest(q, clientWallet, n, e))
            );
        }
        skip(24 hours);
        q.syncWithdrawalAddress();
        assertEq(q.withdrawalAddress(), clientWallet);
    }

    function test_O13_sameCalldataResubmitted_landsOnce() public {
        _fundQuant(K);
        _proposeAddress(clientWallet); // F27
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes memory data =
            abi.encodeCall(WhiteBeard.recordDeposit, (K, n, e, _assert(clientKey, _depositDigest(quant, K, n, e))));
        (bool ok,) = address(quant).call(data);
        assertTrue(ok);
        (ok,) = address(quant).call(data);
        assertFalse(ok, "the replacement with identical calldata cannot land twice");
        assertEq(quant.deposited(), K);
    }
}

library WhiteBeardFactoryEvents {
    event ClientDeployed(bytes32 indexed clientId, address indexed quant, uint256 keyX, uint256 keyY);
}
