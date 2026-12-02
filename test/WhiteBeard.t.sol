// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";
import {ClientV2Mock, FactoryV2Mock} from "./mocks/ClientV2Mock.sol";
import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {FCL_Elliptic_ZZ} from "FreshCryptoLib/FCL_elliptic.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {IERC20Errors} from "@openzeppelin/contracts/interfaces/draft-IERC6093.sol";
import {WhiteBeard} from "../src/WhiteBeard.sol";
import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";
import {WhiteBeardFactory} from "../src/WhiteBeardFactory.sol";
import {MockToken} from "./mocks/MockUSDC.sol";

/// @dev SPEC.md section 4, one group per function row, and section 5, what each party cannot do.
contract WhiteBeardTest is BaseTest {
    bytes32 internal constant REF = keccak256("WB-WDR-1");
    uint256 internal constant D = 1_000 * USDC_UNIT;

    // ================================================================ recordDeposit
    function test_recordDeposit_raisesCounter_eventsNonce() public {
        _fundQuant(5 * D);
        _proposeAddress(clientWallet); // F27: an address on file
        uint256 n = quant.nonce();
        uint256 e = _exp();
        vm.expectEmit(true, false, false, true);
        emit WhiteBeard.DepositRecorded(n, 2 * D, 2 * D);
        WebAuthn.WebAuthnAuth memory a1 = _assert(clientKey, _depositDigest(quant, 2 * D, n, e));
        vm.prank(relayer);
        quant.recordDeposit(2 * D, n, e, a1);
        assertEq(quant.deposited(), 2 * D);
        assertEq(quant.backing(), 2 * D);
        assertEq(quant.free(), 3 * D);
        assertEq(quant.balance(), 5 * D, "no USDC moves");
        assertEq(quant.nonce(), 2);
    }

    function test_recordDeposit_boundedByFree() public {
        _fundQuant(D);
        _recordDeposit(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a2 = _assert(clientKey, _depositDigest(quant, 1, n, e));
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.recordDeposit(1, n, e, a2);
    }

    function test_recordDeposit_needsAddressOnFile_pendingIsEnough() public {
        // F27: no deposit into the trading account before a payout address is registered or pending
        _fundQuant(3 * D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.NoWithdrawalAddress.selector);
        quant.recordDeposit(D, n, e, a);
        assertEq(quant.free(), 3 * D, "the USDC itself always lands");
        _proposeAddress(clientWallet); // pending, not matured
        _recordDeposit(D);
        assertEq(quant.deposited(), D);
        // a client freeze cleared by the Safe drops the pending address: register again before the next deposit
        vm.prank(operator);
        quant.clientFreeze();
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.pendingWithdrawalAddress(), address(0));
        n = quant.nonce();
        a = _assert(clientKey, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.NoWithdrawalAddress.selector);
        quant.recordDeposit(D, n, e, a);
        _registerWallet(); // in force now
        _recordDeposit(D);
        assertEq(quant.deposited(), 2 * D);
    }

    function test_recordDeposit_zeroRefused() public {
        _proposeAddress(clientWallet); // F27: an address on file
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a3 = _assert(clientKey, _depositDigest(quant, 0, n, e));
        vm.expectRevert(WhiteBeard.AmountZero.selector);
        quant.recordDeposit(0, n, e, a3);
    }

    function test_recordDeposit_needsClientKey() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a4 = _assert(0xBAD, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e, a4);
    }

    function test_recordDeposit_signatureOverOtherAmountRefused() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a5 = _assert(clientKey, _depositDigest(quant, D - 1, n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e, a5);
    }

    function test_recordDeposit_wrongRpIdRefused() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a =
            _assertWith(clientKey, _depositDigest(quant, D, n, e), sha256("evil.example"), 0x05);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e, a);
    }

    function test_recordDeposit_userVerifiedFlagRequired() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assertWith(clientKey, _depositDigest(quant, D, n, e), RP_ID_HASH, 0x01);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e, a);
    }

    function test_recordDeposit_truncatedAuthDataRefused() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        a.authenticatorData = hex"00";
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e, a);
    }

    function test_recordDeposit_highSRefused() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        a.s = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551 - a.s; // n - s
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e, a);
    }

    function test_recordDeposit_nonceReplayAndSkip() public {
        _fundQuant(3 * D);
        _proposeAddress(clientWallet); // F27: an address on file
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        quant.recordDeposit(D, n, e, a);
        vm.expectRevert(WhiteBeard.BadNonce.selector);
        quant.recordDeposit(D, n, e, a);
        // nonce n + 2 while n + 1 is expected
        WebAuthn.WebAuthnAuth memory b = _assert(clientKey, _depositDigest(quant, D, n + 2, e));
        vm.expectRevert(WhiteBeard.BadNonce.selector);
        quant.recordDeposit(D, n + 2, e, b);
    }

    function test_recordDeposit_expired() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = block.timestamp + 60;
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        skip(61);
        vm.expectRevert(WhiteBeard.Expired.selector);
        quant.recordDeposit(D, n, e, a);
        // and the nonce was not consumed
        assertEq(quant.nonce(), n);
    }

    function test_recordDeposit_otherContractCannotReplay() public {
        // same key, second contract: the digest carries the verifying contract address
        vm.prank(deployer);
        WhiteBeard other = WhiteBeard(factory.deploy(keccak256("company-2"), clientKeyX, clientKeyY));
        _fundQuant(D);
        usdc.mint(address(other), D);
        _proposeAddress(clientWallet);
        _ensureAddressOnFile(other, clientKey); // F27: both contracts have an address, so only the signature decides
        uint256 n = other.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        other.recordDeposit(D, n, e, a);
    }

    function test_recordDeposit_blockedByPauseAndAdminFreeze_notByClientFreeze() public {
        _fundQuant(3 * D);
        _proposeAddress(clientWallet); // F27: before the pause and the freezes
        vm.prank(guardian);
        registry.pause();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a6 = _assert(clientKey, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.recordDeposit(D, n, e, a6);
        vm.prank(safe);
        registry.unpause();

        vm.prank(freezer);
        quant.adminFreeze();
        WebAuthn.WebAuthnAuth memory a7 = _assert(clientKey, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.recordDeposit(D, n, e, a7);
        vm.prank(safe);
        quant.clearAdminFreeze();

        vm.prank(operator);
        quant.clientFreeze();
        _recordDeposit(D); // deposits continue under the client's own freeze
        assertEq(quant.deposited(), D);
    }

    // ================================================================ recordWithdrawalToWallet
    function test_recordWithdrawal_lowersCounter_noUsdcMoves() public {
        _fundQuant(2 * D);
        _recordDeposit(2 * D);
        _recordWithdrawal(D / 2, REF);
        assertEq(quant.deposited(), 3 * D / 2);
        assertEq(quant.balance(), 2 * D);
        assertEq(quant.free(), D / 2);
    }

    function test_recordWithdrawal_boundedByDeposited() public {
        _fundQuant(2 * D);
        _recordDeposit(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, D + 1, REF, n, e);
        WebAuthn.WebAuthnAuth memory a8 = _assert(clientKey, d);
        bytes memory c8 = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDeposited.selector);
        quant.recordWithdrawalToWallet(D + 1, REF, n, e, a8, c8);
    }

    function test_recordWithdrawal_needsOperatorCoSign() public {
        _fundQuant(D);
        _recordDeposit(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, D, REF, n, e);
        WebAuthn.WebAuthnAuth memory a9 = _assert(clientKey, d);
        bytes memory c9 = _coSignWith(0xBAD, d);
        vm.expectRevert(WhiteBeard.BadCoSignature.selector);
        quant.recordWithdrawalToWallet(D, REF, n, e, a9, c9);
        WebAuthn.WebAuthnAuth memory a10 = _assert(clientKey, d);
        vm.expectRevert(WhiteBeard.BadCoSignature.selector);
        quant.recordWithdrawalToWallet(D, REF, n, e, a10, "");
    }

    function test_recordWithdrawal_safeAsSenderIsCoSigner() public {
        _fundQuant(D);
        _recordDeposit(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, D, REF, n, e);
        WebAuthn.WebAuthnAuth memory a11 = _assert(clientKey, d);
        vm.prank(safe);
        quant.recordWithdrawalToWallet(D, REF, n, e, a11, "");
        assertEq(quant.deposited(), 0);
    }

    function test_recordWithdrawal_operatorAloneCannot() public {
        _fundQuant(D);
        _recordDeposit(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, D, REF, n, e);
        WebAuthn.WebAuthnAuth memory a12 = _assert(0xBAD, d);
        bytes memory c12 = _coSign(d);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordWithdrawalToWallet(D, REF, n, e, a12, c12);
    }

    function test_recordWithdrawal_blockedByClientFreeze() public {
        _fundQuant(D);
        _recordDeposit(D);
        vm.prank(operator);
        quant.clientFreeze();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, D, REF, n, e);
        WebAuthn.WebAuthnAuth memory a13 = _assert(clientKey, d);
        bytes memory c13 = _coSign(d);
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.recordWithdrawalToWallet(D, REF, n, e, a13, c13);
    }

    // ================================================================ exit: the only payout to the client
    // A trading-account withdrawal is two instructions: recordWithdrawalToWallet, then exit (F21).
    function test_exit_afterRecordedWithdrawal_paysRegisteredAddress() public {
        _fundQuant(2 * D);
        _recordDeposit(D);
        _registerWallet();
        _recordWithdrawal(D / 2, REF);
        assertEq(quant.free(), 3 * D / 2);
        _exit(3 * D / 2);
        assertEq(usdc.balanceOf(clientWallet), 3 * D / 2);
        assertEq(quant.deposited(), D / 2, "exit never touches deposited");
        assertEq(quant.balance(), D / 2);
        assertEq(quant.free(), 0);
    }

    function test_exit_cannotTakeTradingAccountFundsBeforeTheRecord() public {
        _fundQuant(D);
        _recordDeposit(D);
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, 1, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.exit(1, n, e, a, c);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector); // the Safe is bound by free() too
        quant.exit(1, n, e, a, "");
        _withdrawToWalletAndExit(D, REF);
        assertEq(usdc.balanceOf(clientWallet), D);
    }

    function test_exit_noRegisteredAddress() public {
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a14 = _assert(clientKey, d);
        bytes memory c14 = _coSign(d);
        vm.expectRevert(WhiteBeard.NoWithdrawalAddress.selector);
        quant.exit(D, n, e, a14, c14);
    }

    function test_exit_pendingAddressNotYetUsable() public {
        _fundQuant(D);
        _proposeAddress(clientWallet);
        skip(24 hours - 1);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a17 = _assert(clientKey, d);
        bytes memory c17 = _coSign(d);
        vm.expectRevert(WhiteBeard.NoWithdrawalAddress.selector);
        quant.exit(D, n, e, a17, c17);
        skip(1);
        _exit(D); // lazy promotion inside the call
        assertEq(usdc.balanceOf(clientWallet), D);
    }

    function test_exit_dailyCap_operator_rolling() public {
        _fundQuant(30 * D);
        _registerWallet();
        _exit(DAILY_WITHDRAWAL_CAP);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, 1, n, e);
        WebAuthn.WebAuthnAuth memory a19 = _assert(clientKey, d);
        bytes memory c19 = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDailyCap.selector);
        quant.exit(1, n, e, a19, c19);
        skip(24 hours);
        _exit(1);
    }

    function test_exit_aboveCap_safeOnly() public {
        _fundQuant(30 * D);
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        uint256 amount = DAILY_WITHDRAWAL_CAP + 1;
        bytes32 d = _exitDigest(quant, amount, n, e);
        WebAuthn.WebAuthnAuth memory a20 = _assert(clientKey, d);
        bytes memory c20 = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDailyCap.selector);
        quant.exit(amount, n, e, a20, c20);
        _exitBySafe(amount);
        assertEq(usdc.balanceOf(clientWallet), amount);
        assertEq(quant.withdrawnInWindow(), 0, "Safe payouts do not consume the operator window");
    }

    function test_exit_safeStillNeedsClient() public {
        _fundQuant(D);
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a21 = _assert(0xBAD, d);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.exit(D, n, e, a21, "");
    }

    function test_exit_blockedByFreezesAndPause() public {
        _fundQuant(D);
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);

        vm.prank(operator);
        quant.clientFreeze();
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.exit(D, n, e, a, c);
        vm.prank(safe);
        quant.clearClientFreeze();

        vm.prank(guardian);
        quant.adminFreeze();
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.exit(D, n, e, a, c);
        vm.prank(safe);
        quant.clearAdminFreeze();

        vm.prank(guardian);
        registry.pause();
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.exit(D, n, e, a, c);
        vm.prank(safe);
        registry.unpause();

        quant.exit(D, n, e, a, c);
    }

    function test_exit_freeOnly() public {
        _fundQuant(2 * D);
        _recordDeposit(D);
        _registerWallet();
        _exit(D);
        assertEq(usdc.balanceOf(clientWallet), D);
        assertEq(quant.deposited(), D, "exit never touches deposited");
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, 1, n, e);
        WebAuthn.WebAuthnAuth memory a22 = _assert(clientKey, d);
        bytes memory c22 = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.exit(1, n, e, a22, c22);
    }

    function test_exit_sameHoldsAsWithdrawal() public {
        _fundQuant(30 * D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a23 = _assert(clientKey, d);
        bytes memory c23 = _coSign(d);
        vm.expectRevert(WhiteBeard.NoWithdrawalAddress.selector);
        quant.exit(D, n, e, a23, c23);
        _registerWallet();
        n = quant.nonce();
        e = _exp();
        d = _exitDigest(quant, DAILY_WITHDRAWAL_CAP + 1, n, e);
        WebAuthn.WebAuthnAuth memory a24 = _assert(clientKey, d);
        bytes memory c24 = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDailyCap.selector);
        quant.exit(DAILY_WITHDRAWAL_CAP + 1, n, e, a24, c24);
        d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a26 = _assert(clientKey, d);
        vm.expectRevert(WhiteBeard.BadCoSignature.selector);
        quant.exit(D, n, e, a26, "");
    }

    function test_exit_dailyWindow_isCumulative() public {
        _fundQuant(30 * D);
        _registerWallet();
        _exit(DAILY_WITHDRAWAL_CAP / 2);
        _exit(DAILY_WITHDRAWAL_CAP / 2);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, 1, n, e);
        WebAuthn.WebAuthnAuth memory a27 = _assert(clientKey, d);
        bytes memory c27 = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsDailyCap.selector);
        quant.exit(1, n, e, a27, c27);
    }

    // ================================================================ reverseDeposit
    /// F6 (2026-10-10): Safe-only. The operator key alone must never be able to turn backing into free funds.
    function test_reverseDeposit_safeOnly_boundedByDeposited() public {
        _fundQuant(D);
        _recordDeposit(D);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.reverseDeposit(1);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.reverseDeposit(1);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.reverseDeposit(1);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.ExceedsDeposited.selector);
        quant.reverseDeposit(D + 1);
        vm.prank(safe);
        quant.reverseDeposit(D / 2);
        assertEq(quant.deposited(), D / 2);
        assertEq(quant.free(), D / 2);
        assertEq(quant.balance(), D, "nothing moves");
    }

    /// F6, the attack the Safe-only rule closes: operator reverses, colluding client exits MT5-backed money.
    function test_reverseDeposit_operatorCannotFreeBackingForAnExit() public {
        _registerWallet();
        _fundQuant(D);
        _recordDeposit(D); // MT5 credited D
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.reverseDeposit(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.exit(D, n, e, a, c);
        assertEq(quant.backing(), D, "the backing stands");
    }

    // ================================================================ sweep
    function test_sweep_safe_toSettlement_upToBacking() public {
        _fundQuant(2 * D);
        _recordDeposit(D);
        _sweepAs(safe, D / 2, settlement);
        assertEq(usdc.balanceOf(settlement), D / 2);
        assertEq(quant.swept(), D / 2);
        assertEq(quant.backing(), D / 2);
        assertEq(quant.free(), D, "the client's free funds are untouched");
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.ExceedsBacking.selector);
        quant.sweep(D / 2 + 1, settlement);
    }

    function test_sweep_onlySettlementAddresses() public {
        _fundQuant(D);
        _recordDeposit(D);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(D, stranger);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(D, safe == settlement ? stranger : clientWallet);
    }

    function test_sweep_operator_withinRegistryDailyTotal() public {
        _fundQuant(2 * OPERATOR_DAILY_SWEEP_CAP);
        _recordDeposit(2 * OPERATOR_DAILY_SWEEP_CAP);
        _sweepAs(operator, OPERATOR_DAILY_SWEEP_CAP, settlement);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.OperatorSweepCapExceeded.selector);
        quant.sweep(1, settlement);
        // the Safe is not bounded by the operator's total
        _sweepAs(safe, OPERATOR_DAILY_SWEEP_CAP / 2, settlement);
        skip(24 hours);
        _sweepAs(operator, OPERATOR_DAILY_SWEEP_CAP / 2, settlement);
        assertEq(quant.swept(), 2 * OPERATOR_DAILY_SWEEP_CAP);
    }

    function test_sweep_strangerAndGuardianCannot() public {
        _fundQuant(D);
        _recordDeposit(D);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NotRegistryOrSweeper.selector);
        quant.sweep(1, settlement);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeard.NotRegistryOrSweeper.selector);
        quant.sweep(1, settlement);
    }

    function test_sweep_removedOperatorCannot() public {
        _fundQuant(D);
        _recordDeposit(D);
        bytes32 role = registry.ROLE_OPERATOR();
        vm.prank(safe);
        registry.removeRole(role);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotRegistryOrSweeper.selector);
        quant.sweep(1, settlement);
        // and address(0) is not a sweeper either
        vm.prank(address(0));
        vm.expectRevert(WhiteBeard.NotRegistryOrSweeper.selector);
        quant.sweep(1, settlement);
    }

    function test_sweep_blockedByPauseAndAdminFreeze_notClientFreeze() public {
        _fundQuant(D);
        _recordDeposit(D);
        vm.prank(operator);
        quant.clientFreeze();
        _sweepAs(safe, D / 4, settlement); // W7b: the angry client cannot hold the backing hostage
        vm.prank(freezer);
        quant.adminFreeze();
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.sweep(D / 4, settlement);
        vm.prank(safe);
        quant.clearAdminFreeze();
        vm.prank(guardian);
        registry.pause();
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.sweep(D / 4, settlement);
    }

    function test_sweepMany_batch_operatorTotalAppliesToSum() public {
        vm.prank(deployer);
        WhiteBeard q2 = WhiteBeard(factory.deploy(keccak256("company-2"), clientKeyX, clientKeyY));
        uint256 C = OPERATOR_DAILY_SWEEP_CAP;
        _fundQuant(C);
        usdc.mint(address(q2), C);
        _recordDeposit(C);
        _recordDepositAs(q2, clientKey, C);

        address[] memory qs = new address[](2);
        uint256[] memory amts = new uint256[](2);
        qs[0] = address(quant);
        qs[1] = address(q2);
        amts[0] = C * 6 / 10;
        amts[1] = C * 6 / 10; // sum 120 percent of the operator total
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.OperatorSweepCapExceeded.selector);
        registry.sweepMany(qs, amts, settlement);

        amts[1] = C * 4 / 10;
        vm.prank(operator);
        registry.sweepMany(qs, amts, settlement); // exactly the total
        assertEq(usdc.balanceOf(settlement), C);
        assertEq(registry.currentSweeper(), address(0));

        // the Safe batch is unbounded by the operator total
        amts[0] = C * 4 / 10;
        amts[1] = C * 6 / 10;
        vm.prank(safe);
        registry.sweepMany(qs, amts, settlement);
        assertEq(quant.backing() + q2.backing(), 0);
    }

    function test_sweepMany_toNonSettlementReverts() public {
        _fundQuant(D);
        _recordDeposit(D);
        address[] memory qs = new address[](1);
        uint256[] memory amts = new uint256[](1);
        qs[0] = address(quant);
        amts[0] = D;
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        registry.sweepMany(qs, amts, stranger);
    }

    // ================================================================ topUp
    function test_topUp_fromVault_repaysSweptFirst() public {
        _fundQuant(D);
        _recordDeposit(D);
        _sweepAs(safe, 100 * USDC_UNIT, settlement);
        _fund(address(vault), 300 * USDC_UNIT);
        _vaultTopUp(200 * USDC_UNIT);
        assertEq(quant.swept(), 0, "top-up first repays what was swept");
        assertEq(quant.balance(), 1_100 * USDC_UNIT);
        assertEq(quant.deposited(), 1_100 * USDC_UNIT, "the excess raised deposited");
        assertEq(quant.backing(), 1_100 * USDC_UNIT, "WhiteBeard's money is always backing");
        assertEq(quant.free(), 0, "never the client's free funds: it leaves only through a trading-account debit");
    }

    function test_topUp_fromSettlement_manual() public {
        _fundQuant(D);
        _recordDeposit(D);
        _sweepAs(safe, D, settlement);
        vm.startPrank(settlement);
        usdc.approve(address(quant), D);
        quant.topUp(D);
        vm.stopPrank();
        assertEq(quant.swept(), 0);
        assertEq(quant.balance(), D);
    }

    function test_topUp_strangerAndOperatorRefused() public {
        _fund(stranger, D);
        vm.startPrank(stranger);
        usdc.approve(address(quant), D);
        vm.expectRevert(WhiteBeard.NotVaultOrSettlement.selector);
        quant.topUp(D);
        vm.stopPrank();
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotVaultOrSettlement.selector);
        quant.topUp(D);
    }

    function test_topUp_blockedByAnyFreeze_plainTransferStillWorks() public {
        // F24: a frozen contract takes no WhiteBeard money, under either freeze
        vm.prank(operator);
        quant.clientFreeze();
        vm.prank(settlement);
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.topUp(1);
        vm.prank(safe);
        quant.clearClientFreeze();
        vm.prank(freezer);
        quant.adminFreeze();
        vm.prank(settlement);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.topUp(1);
        _fund(stranger, D);
        vm.prank(stranger);
        usdc.transfer(address(quant), D); // USDC still arrives under a freeze
        assertEq(quant.free(), D);
        vm.prank(safe);
        quant.clearAdminFreeze();
        _fund(settlement, D);
        vm.startPrank(settlement);
        usdc.approve(address(quant), D);
        quant.topUp(D); // and the top-up works again once cleared
        vm.stopPrank();
        assertEq(quant.deposited(), D);
    }

    function test_topUp_pausedRefused_plainTransferStillWorks() public {
        vm.prank(guardian);
        registry.pause();
        vm.prank(settlement);
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.topUp(1);
        _fund(stranger, D);
        vm.prank(stranger);
        usdc.transfer(address(quant), D); // USDC still arrives under pause
        assertEq(quant.free(), D);
    }

    // ================================================================ changeWithdrawalAddress
    function test_changeAddress_24h_onePending_cancel() public {
        _proposeAddress(clientWallet);
        assertEq(quant.withdrawalAddress(), address(0));
        assertEq(quant.pendingWithdrawalAddress(), clientWallet);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a28 = _assert(clientKey, _changeAddressDigest(quant, stranger, n, e));
        vm.expectRevert(WhiteBeard.ChangePending.selector);
        quant.changeWithdrawalAddress(stranger, n, e, a28);

        bytes32 d = _simpleDigest(quant, quant.CANCEL_ADDRESS_TYPEHASH(), n, e);
        quant.cancelWithdrawalAddressChange(n, e, _assert(clientKey, d));
        assertEq(quant.pendingWithdrawalAddress(), address(0));
        skip(24 hours);
        quant.syncWithdrawalAddress();
        assertEq(quant.withdrawalAddress(), address(0), "a canceled change never activates");
    }

    function test_changeAddress_activatesAfter24h_replaceable() public {
        _registerWallet();
        assertEq(quant.withdrawalAddress(), clientWallet);
        address second = makeAddr("second");
        _proposeAddress(second);
        assertEq(quant.activeWithdrawalAddress(), clientWallet);
        skip(24 hours);
        assertEq(quant.activeWithdrawalAddress(), second);
        quant.syncWithdrawalAddress();
        assertEq(quant.withdrawalAddress(), second);
    }

    function test_changeAddress_zeroRefused_clientKeyOnly_blockedByClientFreeze() public {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a29 = _assert(clientKey, _changeAddressDigest(quant, address(0), n, e));
        vm.expectRevert(WhiteBeard.ZeroAddress.selector);
        quant.changeWithdrawalAddress(address(0), n, e, a29);
        WebAuthn.WebAuthnAuth memory a30 = _assert(0xBAD, _changeAddressDigest(quant, clientWallet, n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.changeWithdrawalAddress(clientWallet, n, e, a30);
        vm.prank(operator);
        quant.clientFreeze();
        WebAuthn.WebAuthnAuth memory a31 = _assert(clientKey, _changeAddressDigest(quant, clientWallet, n, e));
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.changeWithdrawalAddress(clientWallet, n, e, a31);
    }

    function test_changeAddress_cancelWorksWhileFrozen() public {
        _proposeAddress(stranger); // "attacker's" change
        vm.prank(operator);
        quant.clientFreeze();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelWithdrawalAddressChange(
            n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_ADDRESS_TYPEHASH(), n, e))
        );
        assertEq(quant.pendingWithdrawalAddress(), address(0));
    }

    /// A REPLACEMENT of an address in force waits behind the client's freeze and is dropped by the clear. (A FIRST
    /// address, with none in force, is held only by a compliance hold since F34: see test_F34_*.)
    function test_changeAddress_pendingHeldBehindFreeze_droppedOnClear() public {
        _registerWallet();
        _proposeAddress(stranger);
        vm.prank(operator);
        quant.clientFreeze();
        skip(30 days);
        quant.syncWithdrawalAddress();
        assertEq(quant.withdrawalAddress(), clientWallet, "never activates while frozen");
        assertEq(quant.activeWithdrawalAddress(), clientWallet);
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.pendingWithdrawalAddress(), address(0), "discarded when the Safe clears the freeze");
        quant.syncWithdrawalAddress();
        assertEq(quant.withdrawalAddress(), clientWallet);
    }

    function test_cancelAddress_nothingPending() public {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a32 =
            _assert(clientKey, _simpleDigest(quant, quant.CANCEL_ADDRESS_TYPEHASH(), n, e));
        vm.expectRevert(WhiteBeard.NothingPending.selector);
        quant.cancelWithdrawalAddressChange(n, e, a32);
    }

    // ================================================================ rotateClientKey / recoverClientKey
    function test_rotateKey_24h_oldKeyUntilThen_newKeyAfter() public {
        uint256 newKey = 0x5EC0;
        (uint256 nx, uint256 ny) = vm.publicKeyP256(newKey);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        _fundQuant(3 * D);
        _recordDeposit(D); // old key still works
        skip(24 hours - 1);
        _recordDeposit(D);
        skip(1);
        n = quant.nonce();
        WebAuthn.WebAuthnAuth memory a33 = _assert(clientKey, _depositDigest(quant, D, n, e + 1 days));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e + 1 days, a33);
        _recordDepositAs(quant, newKey, D);
        assertEq(quant.deposited(), 3 * D);
        quant.syncClientKey();
        assertEq(quant.clientKeyX(), nx);
        assertEq(quant.pendingKeyX(), 0);
    }

    function test_rotateKey_freezeAfterMaturity_cannotResurrectOldKey() public {
        // F25: a freeze set after a rotation matured (never synced) must not un-mature it
        uint256 newKey = 0x5EC0;
        (uint256 nx, uint256 ny) = vm.publicKeyP256(newKey);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        skip(24 hours);
        _fundQuant(3 * D);
        _recordDepositAs(quant, newKey, D); // the new key is in force; nobody called syncClientKey
        vm.prank(operator);
        quant.clientFreeze(); // promotes the matured key before freezing
        (uint256 ax,) = quant.activeClientKey();
        assertEq(ax, nx, "the key in force survives the freeze");
        assertEq(quant.clientKeyX(), nx);
        assertEq(quant.pendingKeyX(), 0);
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.clientKeyX(), nx, "nothing to drop: the clear keeps the new key");
        // same with the admin freeze and a second rotation
        uint256 thirdKey = 0x7E57;
        (uint256 tx_, uint256 ty) = vm.publicKeyP256(thirdKey);
        n = quant.nonce();
        e = _exp();
        quant.rotateClientKey(tx_, ty, n, e, _assert(newKey, _rotateDigest(quant, tx_, ty, n, e)));
        skip(24 hours);
        vm.prank(freezer);
        quant.adminFreeze();
        (ax,) = quant.activeClientKey();
        assertEq(ax, tx_, "the admin freeze promotes too");
        assertEq(quant.pendingKeyX(), 0);
    }

    function test_changeAddress_freezeAfterMaturity_cannotRevertToOld() public {
        // F25: the address counterpart
        _registerWallet();
        _proposeAddress(stranger);
        skip(24 hours);
        assertEq(quant.activeWithdrawalAddress(), stranger);
        vm.prank(operator);
        quant.clientFreeze();
        assertEq(quant.activeWithdrawalAddress(), stranger, "the address in force survives the freeze");
        assertEq(quant.withdrawalAddress(), stranger);
        assertEq(quant.pendingWithdrawalAddress(), address(0));
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.withdrawalAddress(), stranger, "nothing to drop");
    }

    function test_recoverKey_replacesPendingRotation_withCancelEvent() public {
        // F25: a Safe recovery over a pending client rotation emits the rotation's cancel event
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        (uint256 rx, uint256 ry) = vm.publicKeyP256(0x5AFE);
        vm.expectEmit(true, true, true, true);
        emit WhiteBeard.ClientKeyChangeCancelled();
        vm.prank(safe);
        quant.recoverClientKey(rx, ry);
        assertEq(quant.pendingKeyX(), rx);
        assertTrue(quant.pendingKeyBySafe());
    }

    function test_rotateKey_onePending_cancel_zeroKey_frozen() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a34 = _assert(clientKey, _rotateDigest(quant, 0, ny, n, e));
        vm.expectRevert(WhiteBeard.ZeroKey.selector);
        quant.rotateClientKey(0, ny, n, e, a34);
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        n = quant.nonce();
        WebAuthn.WebAuthnAuth memory a35 = _assert(clientKey, _rotateDigest(quant, nx, ny, n, e));
        vm.expectRevert(WhiteBeard.ChangePending.selector);
        quant.rotateClientKey(nx, ny, n, e, a35);
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        assertEq(quant.pendingKeyX(), 0);
        vm.prank(operator);
        quant.clientFreeze();
        n = quant.nonce();
        WebAuthn.WebAuthnAuth memory a36 = _assert(clientKey, _rotateDigest(quant, nx, ny, n, e));
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.rotateClientKey(nx, ny, n, e, a36);
    }

    function test_recoverKey_safeOnly_72h_oldKeyCancels() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.recoverClientKey(nx, ny);
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        assertEq(quant.keyActiveFrom(), block.timestamp + 72 hours);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        assertEq(quant.pendingKeyX(), 0);
        skip(72 hours);
        quant.syncClientKey();
        assertEq(quant.clientKeyX(), clientKeyX, "canceled recovery never lands");
    }

    function test_recoverKey_landsAfter72h_dropsPendingAddress() public {
        uint256 newKey = 0x5EC0;
        (uint256 nx, uint256 ny) = vm.publicKeyP256(newKey);
        _proposeAddress(stranger); // the old key's pending change
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        assertEq(quant.pendingWithdrawalAddress(), address(0), "the old key's pending address is dropped");
        skip(72 hours);
        _fundQuant(D);
        _recordDepositAs(quant, newKey, D);
        assertEq(quant.deposited(), D);
    }

    function test_recoverKey_overridesPendingRotation() public {
        (uint256 ax, uint256 ay) = vm.publicKeyP256(0xA77AC);
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(ax, ay, n, e, _assert(clientKey, _rotateDigest(quant, ax, ay, n, e)));
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        assertEq(quant.pendingKeyX(), nx);
        skip(72 hours);
        quant.syncClientKey();
        assertEq(quant.clientKeyX(), nx);
    }

    /// SPEC.md sections 1 and 5 (F2, reverted 2026-10-10): a compromised admin Safe freezes the client and starts a
    /// recovery to a key it controls; the client's key cancels it, frozen or not, so the Safe never holds
    /// the client key and the money never moves.
    function test_recoverKey_hostileSafe_clientKeyCancelsWhileFrozen() public {
        _registerWallet();
        _fundQuant(D);
        (uint256 hx, uint256 hy) = vm.publicKeyP256(0xBAD);
        vm.startPrank(safe);
        quant.clientFreeze();
        quant.recoverClientKey(hx, hy);
        vm.stopPrank();
        skip(71 hours);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        assertEq(quant.pendingKeyX(), 0, "canceled under the client freeze");
        // the Safe tries again under an admin freeze
        vm.startPrank(safe);
        quant.adminFreeze();
        quant.recoverClientKey(hx, hy);
        vm.stopPrank();
        skip(72 hours - 1);
        n = quant.nonce();
        e = _exp();
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        skip(1);
        quant.syncClientKey();
        assertEq(quant.clientKeyX(), clientKeyX, "the client's key is still the key");
        assertEq(quant.balance(), D, "nothing moved");
    }

    /// Not frozen: the owner who still holds the key answers a false "I lost my passkey" (K5) by canceling.
    function test_recoverKey_cancelableByClientKeyWhileNotFrozen() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        assertEq(quant.pendingKeyX(), 0);
    }

    function test_cancelKey_nothingPending_orMatured() public {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a37 = _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e));
        vm.expectRevert(WhiteBeard.NothingPending.selector);
        quant.cancelKeyChange(n, e, a37);
    }

    // ================================================================ freezes
    function test_clientFreeze_operatorOrSafe_clearSafeOnly() public {
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NotOperatorOrSafe.selector);
        quant.clientFreeze();
        vm.prank(guardian);
        vm.expectRevert(WhiteBeard.NotOperatorOrSafe.selector);
        quant.clientFreeze();
        vm.prank(operator);
        quant.clientFreeze();
        assertTrue(quant.clientFrozen());
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.clearClientFreeze();
        vm.prank(safe);
        quant.clearClientFreeze();
        assertFalse(quant.clientFrozen());
    }

    function test_adminFreeze_safeGuardianFreezer_clearSafeOnly() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotFreezeAuthority.selector);
        quant.adminFreeze();
        vm.prank(freezer);
        quant.adminFreeze();
        vm.prank(guardian);
        quant.adminFreeze();
        vm.prank(safe);
        quant.adminFreeze();
        assertTrue(quant.adminFrozen());
        vm.prank(guardian);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.clearAdminFreeze();
        vm.prank(freezer);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.clearAdminFreeze();
        vm.prank(safe);
        quant.clearAdminFreeze();
        assertFalse(quant.adminFrozen());
    }

    function test_freezer_removedLosesPower() public {
        bytes32 role = registry.ROLE_FREEZER();
        vm.prank(safe);
        registry.removeRole(role);
        vm.prank(freezer);
        vm.expectRevert(WhiteBeard.NotFreezeAuthority.selector);
        quant.adminFreeze();
    }

    // ================================================================ migration
    function _successor() internal returns (WhiteBeard) {
        vm.prank(safe);
        return WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2")));
    }

    function test_migrate_safeOnly_factorySuccessor_sameKeyAndClient() public {
        WhiteBeard s = _successor();
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.migrate(address(s));
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector);
        quant.migrate(stranger);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector);
        quant.migrate(address(quant));

        (uint256 ox, uint256 oy) = vm.publicKeyP256(0x07E2);
        vm.prank(safe);
        address wrongKey = factory.deploySuccessor(clientId, ox, oy, keccak256("wrong-key"));
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.KeyMismatch.selector);
        quant.migrate(wrongKey);

        vm.prank(safe);
        address wrongClient =
            factory.deploySuccessor(keccak256("other"), clientKeyX, clientKeyY, keccak256("wrong-client"));
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector);
        quant.migrate(wrongClient);

        vm.prank(safe);
        quant.migrate(address(s));
        assertEq(quant.pendingMigration(), address(s));
        assertEq(quant.migrationActiveFrom(), block.timestamp + 7 days);
    }

    function test_migrate_clientAcceptsAfter7Days_movesEverything() public {
        _fundQuant(3 * D);
        _recordDeposit(2 * D);
        _sweepAs(safe, D / 2, settlement);
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));

        uint256 n = quant.nonce();
        uint256 e = block.timestamp + 8 days;
        bytes32 d = _acceptDigest(quant, quant.pendingMigration(), n, e);
        WebAuthn.WebAuthnAuth memory a38 = _assert(clientKey, d);
        vm.expectRevert(WhiteBeard.TooEarly.selector);
        quant.acceptMigration(address(s), n, e, a38);
        skip(7 days);
        quant.acceptMigration(quant.pendingMigration(), n, e, _assert(clientKey, d));

        assertTrue(quant.retired());
        assertEq(quant.balance(), 0);
        assertEq(s.balance(), 5 * D / 2);
        assertEq(s.deposited(), 2 * D);
        assertEq(s.swept(), D / 2);
        assertEq(s.migratedFrom(), address(quant));
        assertEq(s.backing(), 3 * D / 2);
        assertEq(s.free(), D);

        // the retired contract accepts nothing more
        uint256 n2 = quant.nonce();
        WebAuthn.WebAuthnAuth memory a39 = _assert(clientKey, _depositDigest(quant, 1, n2, e));
        vm.expectRevert(WhiteBeard.Retired.selector);
        quant.recordDeposit(1, n2, e, a39);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.Retired.selector);
        quant.sweep(1, settlement);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.Retired.selector);
        quant.reverseDeposit(1); // F23: the migrated counters are the record and stay as they were
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.Retired.selector);
        quant.migrate(address(s));
    }

    function test_migrate_clientCancels() public {
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelMigration(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_MIGRATION_TYPEHASH(), n, e)));
        assertEq(quant.pendingMigration(), address(0));
        assertEq(quant.migrationActiveFrom(), 0);
        // the Safe may propose again, which restarts the 7 days
        skip(60 days);
        vm.prank(safe);
        quant.migrate(address(s));
        assertEq(quant.migrationActiveFrom(), block.timestamp + 7 days);
    }

    /// F3 (2026-10-10): a frozen client cannot accept a migration into an unfrozen successor; once the Safe
    /// clears the freeze they can (F30: there is no other way to complete one).
    function test_migrate_acceptRefusedWhileFrozen_untilCleared() public {
        _fundQuant(D);
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));
        vm.prank(operator);
        quant.clientFreeze();
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e));
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.acceptMigration(address(s), n, e, a);
        vm.prank(safe);
        quant.clearClientFreeze();
        vm.prank(freezer);
        quant.adminFreeze();
        a = _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e));
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.acceptMigration(address(s), n, e, a);
        assertEq(quant.nonce(), n, "a refused acceptance consumes no nonce");
        assertFalse(quant.retired());
        vm.prank(safe);
        quant.clearAdminFreeze();
        a = _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e));
        quant.acceptMigration(quant.pendingMigration(), n, e, a);
        assertEq(s.balance(), D);
        assertTrue(quant.retired());
    }

    /// SPEC.md section 2.9 (2026-10-10; F30, 2026-11-12): code of any version reaches a client only by their own
    /// acceptance,
    /// so a hostile Safe with a new factory gains nothing.
    function test_migrate_newCode_onlyTheClientAccepts() public {
        _fundQuant(D);
        _recordDeposit(D / 2);
        FactoryV2Mock f2 = new FactoryV2Mock(address(registry));
        vm.prank(safe);
        registry.proposeFactory(address(f2));
        // not yet a factory: it cannot register anything, and an unregistered contract is no successor
        vm.expectRevert(WhiteBeardRegistry.NotFactory.selector);
        f2.deploy(clientId, clientKeyX, clientKeyY);
        address early = address(new ClientV2Mock(address(registry), clientId, clientKeyX, clientKeyY));
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector);
        quant.migrate(early);
        skip(7 days);
        vm.prank(activator);
        registry.activateFactory();
        ClientV2Mock v2 = ClientV2Mock(f2.deploy(clientId, clientKeyX, clientKeyY));
        vm.prank(safe);
        quant.migrate(address(v2));
        skip(7 days);
        // the client accepts: everything moves
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        assertTrue(quant.retired());
        assertEq(quant.balance(), 0);
        assertEq(v2.balance(), D);
        assertEq(v2.deposited(), D / 2);
        assertEq(v2.migratedFrom(), address(quant));
    }

    /// F30 (2026-11-12): a proposal has no deadline and nobody completes it for the client; it simply waits.
    function test_migrate_proposalWaitsForTheClient_noSilentCompletion() public {
        _fundQuant(D);
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));
        skip(400 days);
        assertEq(quant.pendingMigration(), address(s), "still pending, nothing moved");
        assertFalse(quant.retired());
        assertEq(quant.balance(), D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        assertEq(s.balance(), D);
        assertTrue(quant.retired());
    }

    /// F28 (2026-11-12): the key is checked again when the migration executes. A rotation after the proposal
    /// (a stolen passkey, say) must not hand the funds to a successor still carrying the old key.
    function test_migrate_keyRotatedAfterProposal_refused_reproposeWithNewKey() public {
        _fundQuant(D);
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));
        uint256 newKey = 0xF28;
        (uint256 nx, uint256 ny) = vm.publicKeyP256(newKey);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        skip(7 days); // the rotation matured after 24 h, the migration is acceptable in time

        n = quant.nonce();
        e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(newKey, _acceptDigest(quant, quant.pendingMigration(), n, e));
        vm.expectRevert(WhiteBeard.KeyMismatch.selector);
        quant.acceptMigration(address(s), n, e, a);
        assertEq(quant.pendingMigration(), address(s), "the proposal stands, nothing moved");
        assertFalse(quant.retired());
        assertEq(quant.balance(), D);

        // the Safe deploys a successor with the key now in force and proposes again
        vm.prank(safe);
        WhiteBeard s2 = WhiteBeard(factory.deploySuccessor(clientId, nx, ny, keccak256("v2-newkey")));
        vm.prank(safe);
        quant.migrate(address(s2));
        skip(7 days);
        n = quant.nonce();
        e = _exp();
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(newKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        assertTrue(quant.retired());
        assertEq(s2.balance(), D);
        assertEq(s2.migratedFrom(), address(quant));
        assertEq(registry.currentOf(clientId), address(s2));
        // the first successor is an orphan: never migrated into, not retired, pointed at by nothing
        assertEq(s.migratedFrom(), address(0));
        assertFalse(s.retired());
        assertEq(s.balance(), 0);
    }

    /// F28: the same for a Safe recovery that matures while the migration is pending.
    function test_migrate_keyRecoveredAfterProposal_refused() public {
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));
        uint256 recoveredKey = 0x5AFE;
        (uint256 rx, uint256 ry) = vm.publicKeyP256(recoveredKey);
        vm.prank(safe);
        quant.recoverClientKey(rx, ry);
        skip(7 days);
        (uint256 ax,) = quant.activeClientKey();
        assertEq(ax, rx, "the recovered key is the one in force");
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(recoveredKey, _acceptDigest(quant, quant.pendingMigration(), n, e));
        vm.expectRevert(WhiteBeard.KeyMismatch.selector);
        quant.acceptMigration(address(s), n, e, a);
        assertFalse(quant.retired());
    }

    /// F29 (2026-11-12): the payout address in force travels with the migration, so a client admin-frozen on
    /// the successor right after the move can still leave from it (an admin freeze never blocks the exit path, and
    /// that guarantee is kept across a move).
    function test_migrate_carriesAddress_clientExitsFromSuccessorUnderAdminFreeze() public {
        _registerWallet();
        _fundQuant(D);
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e));
        vm.expectEmit(true, true, true, true, address(s));
        emit WhiteBeard.WithdrawalAddressActivated(clientWallet);
        vm.expectEmit(true, true, true, true, address(s));
        emit WhiteBeard.MigrationReceived(address(quant), 0, 0, clientWallet);
        quant.acceptMigration(quant.pendingMigration(), n, e, a);
        assertEq(s.withdrawalAddress(), clientWallet, "in force on the successor at once");
        assertEq(s.pendingWithdrawalAddress(), address(0));
        assertEq(s.balance(), D);

        vm.prank(safe);
        s.adminFreeze(); // the Safe freezes the successor at once (no compliance hold: Safe alone)
        n = s.nonce();
        e = _exp();
        s.requestForcedExit(n, e, _assert(clientKey, _simpleDigest(s, s.REQUEST_FORCED_EXIT_TYPEHASH(), n, e)));
        skip(30 days);
        s.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), D, "the client left from the successor without the Safe");
    }

    /// F29: a pending address does not travel, and a successor with its own address in force keeps it.
    function test_migrate_pendingAddressNotCarried_successorKeepsOwn() public {
        _registerWallet();
        WhiteBeard s = _successor();
        vm.prank(safe);
        quant.migrate(address(s));
        skip(7 days);
        _proposeAddress(stranger); // pending on the predecessor at the moment of the move
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        assertEq(s.withdrawalAddress(), clientWallet, "the address in force traveled");
        assertEq(s.pendingWithdrawalAddress(), address(0), "the pending one did not");

        // a successor that already registered its own address keeps it
        vm.prank(safe);
        WhiteBeard s2 = WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v3")));
        n = s2.nonce();
        e = _exp();
        vm.prank(relayer);
        s2.changeWithdrawalAddress(stranger, n, e, _assert(clientKey, _changeAddressDigest(s2, stranger, n, e)));
        skip(24 hours); // matured but never synced on s2
        vm.prank(safe);
        s.migrate(address(s2));
        skip(7 days);
        n = s.nonce();
        e = _exp();
        s.acceptMigration(s.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(s, s.pendingMigration(), n, e)));
        assertEq(s2.withdrawalAddress(), stranger, "its own matured address, promoted and kept");
        assertEq(s2.migratedFrom(), address(s));
    }

    function test_migrate_successorUsedOnce_receiveOnlyFromQuants() public {
        WhiteBeard s = _successor();
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NotClient.selector);
        s.receiveMigration(1, 1, address(0));
        vm.prank(safe);
        quant.migrate(address(s));
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        // a second predecessor cannot migrate into the same successor
        vm.prank(deployer);
        WhiteBeard q2 = WhiteBeard(factory.deploy(keccak256("company-2"), clientKeyX, clientKeyY));
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector); // different clientId
        q2.migrate(address(s));
        // and a successor already migrated into is refused for the same client
        vm.prank(safe);
        address s2 = factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v3"));
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.AlreadyMigrated.selector);
        WhiteBeard(s2).migrate(address(s));
    }

    // ================================================================ rescueToken
    // ================================================================ forced exit: the dead man's switch (P4, 2026-10-15)
    function _requestForcedExit() internal {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.requestForcedExit(
            n, e, _assert(clientKey, _simpleDigest(quant, quant.REQUEST_FORCED_EXIT_TYPEHASH(), n, e))
        );
    }

    function _cancelForcedExit() internal {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelForcedExit(
            n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_FORCED_EXIT_TYPEHASH(), n, e))
        );
    }

    /// The trap: operator removed, Safe refuses to co-sign. 30 days later the whole balance goes home.
    function test_forcedExit_after30Days_wholeBalance_noCoSigner_countersSettle() public {
        _registerWallet();
        _fundQuant(D);
        _recordDeposit(D / 2); // MT5 credited 500
        _sweepAs(safe, D / 5, settlement); // WhiteBeard swept 200: backing 300, balance 800
        bytes32 opRole = registry.ROLE_OPERATOR();
        vm.prank(safe);
        registry.removeRole(opRole);
        _requestForcedExit();
        assertEq(quant.forcedExitRequestedAt(), block.timestamp);
        vm.expectRevert(WhiteBeard.TooEarly.selector);
        quant.executeForcedExit();
        skip(30 days - 1);
        vm.expectRevert(WhiteBeard.TooEarly.selector);
        quant.executeForcedExit();
        skip(1);
        vm.prank(stranger); // anyone may execute; the money can only go to the registered address
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), 4 * D / 5, "entire balance to the registered address");
        assertEq(quant.balance(), 0);
        assertEq(
            quant.deposited(),
            D / 5,
            "deposited fell by the backing returned (300): what WhiteBeard swept still backs MT5"
        );
        assertEq(quant.swept(), D / 5);
        assertEq(quant.backing(), 0);
        assertEq(quant.owed(), 0);
        assertEq(quant.forcedExitRequestedAt(), 0);
        vm.expectRevert(WhiteBeard.NothingPending.selector);
        quant.executeForcedExit();
    }

    /// Normal life: WhiteBeard processes a withdrawal as usual, which clears the request. The switch never fires.
    function test_forcedExit_clearedByAnyCoSignedPayout_orByTheClient() public {
        _registerWallet();
        _fundQuant(D);
        _recordDeposit(D / 2);
        _requestForcedExit();
        _recordWithdrawal(1, REF);
        assertEq(quant.forcedExitRequestedAt(), 0, "a co-signed instruction clears it");
        _requestForcedExit();
        _exit(1);
        assertEq(quant.forcedExitRequestedAt(), 0);
        _requestForcedExit();
        _cancelForcedExit();
        assertEq(quant.forcedExitRequestedAt(), 0, "the client cancels");
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a =
            _assert(clientKey, _simpleDigest(quant, quant.CANCEL_FORCED_EXIT_TYPEHASH(), n, e));
        vm.expectRevert(WhiteBeard.NothingPending.selector);
        quant.cancelForcedExit(n, e, a);
        _requestForcedExit();
        n = quant.nonce();
        e = _exp();
        a = _assert(clientKey, _simpleDigest(quant, quant.REQUEST_FORCED_EXIT_TYPEHASH(), n, e));
        vm.expectRevert(WhiteBeard.ChangePending.selector);
        quant.requestForcedExit(n, e, a); // the first request stands; no clock restart
        // a sweep is WhiteBeard taking money, not serving the client: it does not clear the request
        _sweepAs(safe, 1, settlement);
        assertGt(quant.forcedExitRequestedAt(), 0);
    }

    /// A hostile Safe holds pause, the client's freeze and its own admin freeze; none of them block the switch.
    function test_forcedExit_ignoresPause_clientFreeze_safeAdminFreeze() public {
        _registerWallet();
        _fundQuant(D);
        vm.startPrank(safe);
        registry.pause();
        quant.clientFreeze();
        quant.adminFreeze();
        vm.stopPrank();
        assertTrue(quant.adminFrozen());
        assertFalse(quant.complianceHold(), "a Safe-set freeze is not a compliance hold");
        _requestForcedExit(); // allowed under everything
        skip(30 days);
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), D);
    }

    /// Compliance (the guardian, or the back office's freezer key) can hold a client; the admin Safe cannot downgrade
    /// that hold.
    function test_releaseComplianceHold_guardianOnly_exitPathOnly() public {
        // F26: the guardian releases the hold and nothing else
        _registerWallet();
        _fundQuant(D);
        _requestForcedExit();
        vm.prank(guardian);
        vm.expectRevert(WhiteBeard.NothingPending.selector); // no hold yet
        quant.releaseComplianceHold();
        vm.prank(freezer);
        quant.adminFreeze();
        assertTrue(quant.complianceHold());
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotGuardian.selector);
        quant.releaseComplianceHold();
        vm.prank(freezer);
        vm.expectRevert(WhiteBeard.NotGuardian.selector);
        quant.releaseComplianceHold();
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotGuardian.selector);
        quant.releaseComplianceHold();
        vm.expectEmit(true, true, true, true);
        emit WhiteBeard.ComplianceHoldReleased();
        vm.prank(guardian);
        quant.releaseComplianceHold();
        assertFalse(quant.complianceHold(), "hold released");
        assertTrue(quant.adminFrozen(), "the admin freeze stays");
        // normal flows stay stopped
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.exit(D, n, e, a, c);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.sweep(1, settlement);
        // only the exit path is open again
        skip(30 days);
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), D);
        // a hold the guardian set itself can be released by the guardian too
        vm.prank(guardian);
        quant.adminFreeze();
        assertTrue(quant.complianceHold());
        vm.prank(guardian);
        quant.releaseComplianceHold();
        assertFalse(quant.complianceHold());
        assertTrue(quant.adminFrozen());
    }

    function test_releaseComplianceHold_safeAndFreezerCompromised_clientsStillLeave() public {
        // F26: the Safe + freezer lock-in. The stolen freezer holds, the hostile Safe will not clear; the
        // guardian releases, a re-hold cannot interpose a batched release + execute, and the client leaves.
        _registerWallet();
        _fundQuant(D);
        _requestForcedExit();
        vm.prank(freezer);
        quant.adminFreeze(); // stolen freezer key
        skip(30 days);
        vm.expectRevert(WhiteBeard.ComplianceHold.selector);
        quant.executeForcedExit();
        vm.prank(safe);
        quant.adminFreeze(); // the hostile Safe piles on; irrelevant to the exit
        // the guardian's batch: release, then execute, in one transaction
        vm.startPrank(guardian);
        quant.releaseComplianceHold();
        quant.executeForcedExit();
        vm.stopPrank();
        assertEq(usdc.balanceOf(clientWallet), D, "the client's whole on-chain balance left");
        assertEq(quant.balance(), 0);
        assertTrue(quant.adminFrozen(), "the freeze is still there, with nothing left to hold");
    }

    function test_forcedExit_blockedByComplianceHold_guardianOrFreezer() public {
        _registerWallet();
        _fundQuant(D);
        _requestForcedExit();
        vm.prank(freezer);
        quant.adminFreeze();
        assertTrue(quant.complianceHold());
        vm.prank(safe);
        quant.adminFreeze(); // a later Safe call never downgrades the hold
        assertTrue(quant.complianceHold());
        skip(30 days);
        vm.expectRevert(WhiteBeard.ComplianceHold.selector);
        quant.executeForcedExit();
        vm.prank(safe);
        quant.clearAdminFreeze(); // the honest Safe lifts it once compliance is resolved
        assertFalse(quant.complianceHold());
        vm.prank(guardian);
        quant.adminFreeze();
        assertTrue(quant.complianceHold(), "the guardian's freeze is a compliance hold too");
        vm.expectRevert(WhiteBeard.ComplianceHold.selector);
        quant.executeForcedExit();
        vm.prank(safe);
        quant.clearAdminFreeze();
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), D);
    }

    function test_forcedExit_needsRegisteredAddress_andBalance_clientKeyOnly() public {
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory bad =
            _assert(0xBAD, _simpleDigest(quant, quant.REQUEST_FORCED_EXIT_TYPEHASH(), n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.requestForcedExit(n, e, bad);
        _requestForcedExit();
        skip(30 days);
        vm.expectRevert(WhiteBeard.NoWithdrawalAddress.selector);
        quant.executeForcedExit();
        // the client registers an address meanwhile: 24 h, then the exit can run
        _proposeAddress(clientWallet);
        skip(24 hours);
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), D);
        // nothing left: a new request with an empty contract cannot execute
        _requestForcedExit();
        skip(30 days);
        vm.expectRevert(WhiteBeard.NoBalance.selector);
        quant.executeForcedExit();
    }

    /// The nightly loss sweep keeps backing ≤ the MT5 balance, so the client never gets more than their due:
    /// here they deposited 1,000, lost 400 (swept by the loss sweep), and leave with 600 + nothing else.
    function test_forcedExit_afterLossSweep_paysExactlyWhatBacksMt5() public {
        _registerWallet();
        _fundQuant(D);
        _recordDeposit(D); // MT5 1,000
        _sweepAs(operator, 2 * D / 5, settlement); // MT5 balance fell to 600; nightly loss sweep took 400
        _requestForcedExit();
        skip(30 days);
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), 3 * D / 5, "600: exactly the MT5 balance the Controller now debits");
        assertEq(quant.deposited(), 2 * D / 5, "the 400 WhiteBeard holds no longer backs anything the client is owed");
    }

    // ================================================================ billing
    function test_settleInvoice_split_event_billingOnly() public {
        _fundQuant(D);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NotBilling.selector);
        quant.settleInvoice("INV-1", 1_000_000e6, 5e6, D / 10);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotBilling.selector);
        quant.settleInvoice("INV-1", 1_000_000e6, 5e6, D / 10);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotBilling.selector);
        quant.settleInvoice("INV-1", 1_000_000e6, 5e6, D / 10);
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.AmountZero.selector);
        quant.settleInvoice("INV-1", 1_000_000e6, 5e6, 0);
        // 100 USDC at 45%: 45 to the pool, 55 to the treasury
        vm.expectEmit(address(quant));
        emit WhiteBeard.InvoiceSettled("INV-1", 1_000_000e6, 5e6, D / 10, 55e6, 45e6, treasury, address(dividendPool));
        vm.prank(billing);
        quant.settleInvoice("INV-1", 1_000_000e6, 5e6, D / 10);
        assertEq(usdc.balanceOf(treasury), 55e6);
        assertEq(usdc.balanceOf(address(dividendPool)), 45e6);
        assertEq(usdc.balanceOf(safe), 0, "the admin Safe never receives funds");
        assertEq(quant.balance(), D - D / 10);
        assertEq(quant.deposited(), 0, "counters untouched");
    }

    /// Only free funds can be invoiced: money the client moved into MT5 is out of billing's reach.
    function test_settleInvoice_freeOnly_neverBacking() public {
        _fundQuant(D);
        _recordDeposit(D / 2); // backing 500, free 500
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.settleInvoice("INV-2", 0, 0, D / 2 + 1);
        vm.prank(billing);
        quant.settleInvoice("INV-2", 0, 0, D / 2); // the entire free balance, within the day's cap
        assertEq(quant.free(), 0);
        assertEq(quant.backing(), D / 2, "backing intact");
        assertEq(quant.balance(), D / 2);
    }

    /// F41 (2026-11-20): the billing key takes at most the registry's billing cap from one client per
    /// fixed 24-hour window, the same window arithmetic as the payout cap. Invoices settle once a day, so an
    /// honest settlement always opens a fresh window; the cap bounds a stolen key.
    function test_settleInvoice_F41_cappedPerClientPerWindow() public {
        _fundQuant(1_000_000 * D);
        uint256 cap = registry.dailyBillingCap();
        assertEq(cap, DAILY_BILLING_CAP);
        vm.prank(billing);
        vm.expectRevert(WhiteBeardRegistry.BillingCapExceeded.selector);
        quant.settleInvoice("INV-BIG", 0, 0, cap + 1); // free funds would allow it; the cap does not
        vm.prank(billing);
        quant.settleInvoice("INV-A", 0, 0, cap / 4);
        assertEq(registry.billingWindowStart(address(quant)), block.timestamp, "the first settlement opens the window");
        assertEq(registry.billedInWindow(address(quant)), cap / 4);
        skip(12 hours);
        vm.prank(billing);
        quant.settleInvoice("INV-B", 0, 0, cap - cap / 4); // exactly the cap, same window
        assertEq(registry.billedInWindow(address(quant)), cap);
        vm.prank(billing);
        vm.expectRevert(WhiteBeardRegistry.BillingCapExceeded.selector);
        quant.settleInvoice("INV-C", 0, 0, 1);
        skip(12 hours); // 24 hours since the window opened: a new one
        vm.prank(billing);
        quant.settleInvoice("INV-D", 0, 0, cap);
        assertEq(registry.billedInWindow(address(quant)), cap, "the window reset and was filled again");
        assertEq(usdc.balanceOf(treasury) + usdc.balanceOf(address(dividendPool)), 2 * cap);
        // the Safe lowers the cap at once: the next window is narrower; to zero means no invoice at all
        vm.prank(safe);
        registry.lowerBillingCap(0);
        skip(24 hours);
        vm.prank(billing);
        vm.expectRevert(WhiteBeardRegistry.BillingCapExceeded.selector);
        quant.settleInvoice("INV-E", 0, 0, 1);
        // the capped amount still cannot exceed free funds
        vm.prank(safe);
        registry.proposeBillingCap(cap);
        skip(12 hours);
        vm.prank(activator);
        registry.activateBillingCap();
        _recordDeposit(quant.free() - 1);
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.settleInvoice("INV-F", 0, 0, 2);
    }

    function test_settleInvoice_pauseAndAdminFreezeRefuse_clientFreezeAllows_removedBillingRefused() public {
        _fundQuant(D);
        vm.prank(guardian);
        registry.pause();
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.IsPaused.selector);
        quant.settleInvoice("INV-4", 0, 0, 1);
        vm.prank(safe);
        registry.unpause();
        vm.prank(freezer);
        quant.adminFreeze();
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        quant.settleInvoice("INV-4", 0, 0, 1);
        vm.prank(safe);
        quant.clearAdminFreeze();
        vm.prank(operator);
        quant.clientFreeze();
        vm.prank(billing);
        quant.settleInvoice("INV-4", 0, 0, 1); // the client's own stop does not block fees (D-E)
        bytes32 role = registry.ROLE_BILLING();
        vm.prank(safe);
        registry.removeRole(role);
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.NotBilling.selector);
        quant.settleInvoice("INV-4", 0, 0, 1);
    }

    function test_settleInvoice_zeroBps_allToTreasury_dividendUnsetRefused() public {
        _fundQuant(D);
        vm.prank(safe);
        registry.proposeDividendBps(0);
        skip(48 hours);
        vm.prank(activator);
        registry.activateDividendBps();
        vm.prank(billing);
        quant.settleInvoice("INV-5", 0, 0, D / 10);
        assertEq(usdc.balanceOf(treasury), D / 10);
        assertEq(usdc.balanceOf(address(dividendPool)), 0);
        // split back on, pool removed: refused rather than burning or misrouting the share
        vm.prank(safe);
        registry.proposeDividendBps(DIVIDEND_BPS);
        skip(48 hours);
        vm.prank(activator);
        registry.activateDividendBps();
        bytes32 role = registry.ROLE_DIVIDEND();
        vm.prank(safe);
        registry.removeRole(role);
        vm.prank(billing);
        vm.expectRevert(WhiteBeard.NoDividend.selector);
        quant.settleInvoice("INV-6", 0, 0, D / 10);
    }

    /// F41: a pending forced exit neither clears nor blocks billing, so a client cannot dodge fees by pulling
    /// the switch; the exit on day 30 returns what is left.
    function test_settleInvoice_doesNotClearForcedExit_norBlockedByIt() public {
        _registerWallet();
        _fundQuant(D);
        _requestForcedExit();
        vm.prank(billing);
        quant.settleInvoice("INV-7", 0, 0, 1);
        assertGt(quant.forcedExitRequestedAt(), 0, "WhiteBeard taking a fee is not serving the client");
        skip(29 days);
        vm.prank(billing);
        quant.settleInvoice("INV-8", 0, 0, D / 10); // invoiced normally for the whole 30 days
        skip(1 days);
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), D - 1 - D / 10, "the exit pays what the invoices left");
    }

    function test_rescueToken_nonUsdcToSafe_neverUsdc() public {
        MockToken t = new MockToken();
        t.mint(address(quant), 5e18);
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.NotSafe.selector);
        quant.rescueToken(address(t));
        vm.prank(safe);
        quant.rescueToken(address(t));
        assertEq(t.balanceOf(safe), 5e18);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.UsdcNotRescuable.selector);
        quant.rescueToken(address(usdc));
    }

    // ================================================================ section 5: what the Safe cannot do
    function test_safe_cannotTakeFreeFunds_orSendAnywhereElse() public {
        _fundQuant(2 * D);
        _recordDeposit(D);
        // free funds: a sweep above backing fails
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.ExceedsBacking.selector);
        quant.sweep(D + 1, settlement);
        // backing can only go to the allowlist
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NotSettlement.selector);
        quant.sweep(D, safe == settlement ? stranger : stranger);
        // the Safe cannot sign for the client
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a40 = _assert(0xBAD, d);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.exit(D, n, e, a40, "");
    }

    function test_client_cannotTakeBacking_orBypassFreeze() public {
        _fundQuant(D);
        _recordDeposit(D);
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, 1, n, e);
        WebAuthn.WebAuthnAuth memory a41 = _assert(clientKey, d);
        bytes memory c41 = _coSign(d);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.exit(1, n, e, a41, c41);
        vm.prank(operator);
        quant.clientFreeze();
        // the client's key cannot clear its own freeze: no such function exists; outflows revert
        d = _withdrawalDigest(quant, 1, REF, n, e);
        WebAuthn.WebAuthnAuth memory a42 = _assert(clientKey, d);
        bytes memory c42 = _coSign(d);
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        quant.recordWithdrawalToWallet(1, REF, n, e, a42, c42);
    }
}

/// @dev Pending changes and freezes: an attacker's rotation or address change is held behind the
///      owner's freeze; only the Safe's recovery lands while frozen (SPEC.md section 2.1a, K6).
/// The EIP-712 path checked against the standard by hand, independently of the OpenZeppelin library the contract
/// inherits: domain separator = keccak256(TYPE_HASH ‖ keccak256("WhiteBeard") ‖ keccak256("1") ‖ chainId ‖ this),
/// digest = keccak256("\x19\x01" ‖ domainSeparator ‖ structHash). Also pins every public type string, since a
/// changed character would silently invalidate every signature the dashboard produces.
contract WhiteBeardEip712Test is BaseTest {
    bytes32 private constant DOMAIN_TYPE_HASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    function test_eip712_domainSeparator_byHand_perContractAndChain() public {
        bytes32 expected = keccak256(
            abi.encode(DOMAIN_TYPE_HASH, keccak256("WhiteBeard"), keccak256("1"), block.chainid, address(quant))
        );
        assertEq(quant.domainSeparator(), expected, "domain separator per the standard");
        // another client's contract has another separator: a signature for one is meaningless on the other
        vm.prank(deployer);
        WhiteBeard other = WhiteBeard(factory.deploy(keccak256("other-client"), clientKeyX, clientKeyY));
        assertTrue(other.domainSeparator() != quant.domainSeparator(), "separator binds the contract address");
        // another chain: the separator changes too (the library recomputes when chainid differs from the cached one)
        uint256 chainBefore = block.chainid;
        vm.chainId(chainBefore + 1);
        assertTrue(quant.domainSeparator() != expected, "separator binds the chain id");
        vm.chainId(chainBefore);
    }

    function test_eip712_digest_byHand() public view {
        bytes32 structHash =
            keccak256(abi.encode(quant.RECORD_DEPOSIT_TYPEHASH(), uint256(1_000e6), uint256(0), uint256(1)));
        bytes32 expected = keccak256(abi.encodePacked(hex"1901", quant.domainSeparator(), structHash));
        assertEq(quant.hashTypedData(structHash), expected, "digest per the standard");
    }

    function test_eip712_typeStrings_pinned() public view {
        assertEq(
            quant.RECORD_DEPOSIT_TYPEHASH(), keccak256("RecordDeposit(uint256 amount,uint256 nonce,uint256 expiresAt)")
        );
        assertEq(
            quant.RECORD_WITHDRAWAL_TYPEHASH(),
            keccak256("RecordWithdrawalToWallet(uint256 amount,bytes32 mt5Ref,uint256 nonce,uint256 expiresAt)")
        );
        assertEq(quant.EXIT_TYPEHASH(), keccak256("Exit(uint256 amount,uint256 nonce,uint256 expiresAt)"));
        assertEq(
            quant.CHANGE_ADDRESS_TYPEHASH(),
            keccak256("ChangeWithdrawalAddress(address newAddress,uint256 nonce,uint256 expiresAt)")
        );
        assertEq(
            quant.CANCEL_ADDRESS_TYPEHASH(), keccak256("CancelWithdrawalAddressChange(uint256 nonce,uint256 expiresAt)")
        );
        assertEq(
            quant.ROTATE_KEY_TYPEHASH(),
            keccak256("RotateClientKey(uint256 keyX,uint256 keyY,uint256 nonce,uint256 expiresAt)")
        );
        assertEq(quant.CANCEL_KEY_TYPEHASH(), keccak256("CancelKeyChange(uint256 nonce,uint256 expiresAt)"));
        assertEq(quant.CANCEL_MIGRATION_TYPEHASH(), keccak256("CancelMigration(uint256 nonce,uint256 expiresAt)"));
        assertEq(
            quant.ACCEPT_MIGRATION_TYPEHASH(),
            keccak256("AcceptMigration(address successor,uint256 nonce,uint256 expiresAt)")
        );
        assertEq(quant.REQUEST_FORCED_EXIT_TYPEHASH(), keccak256("RequestForcedExit(uint256 nonce,uint256 expiresAt)"));
        assertEq(quant.CANCEL_FORCED_EXIT_TYPEHASH(), keccak256("CancelForcedExit(uint256 nonce,uint256 expiresAt)"));
    }
}

/// The signature path read as an auditor would: every way an assertion can be malformed, mis-bound or reused, and
/// the contract's answer to each. Everything here is refused with `BadClientSignature`, `BadNonce` or `Expired`
/// before any state changes, and a key that is not on the curve can never sign at all.
contract WhiteBeardWebAuthnEdgeTest is BaseTest {
    uint256 internal constant D = 1_000 * USDC_UNIT;
    uint256 private constant N = FCL_Elliptic_ZZ.n;
    uint256 private constant P = FCL_Elliptic_ZZ.p;

    /// A full assertion over a caller-chosen clientDataJSON, so the JSON-level checks can be exercised on
    /// correctly signed data (a wrong signature would mask them).
    function _assertJson(uint256 privKey, string memory json, uint256 typeIndex, uint256 challengeIndex)
        private
        pure
        returns (WebAuthn.WebAuthnAuth memory auth)
    {
        auth.authenticatorData = abi.encodePacked(RP_ID_HASH, bytes1(0x05), uint32(1));
        auth.clientDataJSON = json;
        auth.typeIndex = typeIndex;
        auth.challengeIndex = challengeIndex;
        bytes32 messageHash = sha256(abi.encodePacked(auth.authenticatorData, sha256(bytes(json))));
        (bytes32 r, bytes32 s) = vm.signP256(privKey, messageHash);
        uint256 sU = uint256(s);
        if (sU > N / 2) sU = N - sU;
        auth.r = uint256(r);
        auth.s = sU;
    }

    function _deposit(WebAuthn.WebAuthnAuth memory a, uint256 n, uint256 e) private {
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.recordDeposit(D, n, e, a);
    }

    function test_userPresentFlagRequired() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        // UV set, UP clear: a well-formed assertion still needs the user-present bit
        _deposit(_assertWith(clientKey, _depositDigest(quant, D, n, e), RP_ID_HASH, 0x04), n, e);
        // extra flag bits (AT, ED) beside UP and UV do not matter
        WebAuthn.WebAuthnAuth memory ok = _assertWith(clientKey, _depositDigest(quant, D, n, e), RP_ID_HASH, 0xC5);
        quant.recordDeposit(D, n, e, ok);
        assertEq(quant.deposited(), D);
    }

    function test_signatureScalarsOutOfRangeRefused() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _depositDigest(quant, D, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        a.r = 0;
        _deposit(a, n, e);
        a = _assert(clientKey, d);
        a.s = 0;
        _deposit(a, n, e);
        a = _assert(clientKey, d);
        a.r = N; // r must be in [1, n-1]
        _deposit(a, n, e);
        a = _assert(clientKey, d);
        a.r = a.r + 1; // any bit flip
        _deposit(a, n, e);
        assertEq(quant.nonce(), n, "nothing consumed");
    }

    function test_clientDataJSON_typeMustBeGet() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        string memory challenge = Base64.encodeURL(abi.encodePacked(_depositDigest(quant, D, n, e)));
        // a registration ceremony's JSON, correctly signed, is not an authentication
        string memory json =
            string.concat('{"type":"webauthn.create","challenge":"', challenge, '","origin":"https://whitebeard.ai"}');
        _deposit(_assertJson(clientKey, json, 1, 26), n, e);
        // the right JSON with the type index pointing elsewhere
        json = string.concat('{"type":"webauthn.get","challenge":"', challenge, '","origin":"https://whitebeard.ai"}');
        _deposit(_assertJson(clientKey, json, 2, 23), n, e);
        // and with the challenge index pointing elsewhere, including past the end of the string
        _deposit(_assertJson(clientKey, json, 1, 22), n, e);
        _deposit(_assertJson(clientKey, json, 1, 10_000), n, e);
        // the exact indexes work
        quant.recordDeposit(D, n, e, _assertJson(clientKey, json, 1, 23));
        assertEq(quant.deposited(), D);
    }

    function test_clientDataJSON_challengeForAnotherDigestRefused_evenIfPresentElsewhere() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        string memory right = Base64.encodeURL(abi.encodePacked(_depositDigest(quant, D, n, e)));
        string memory wrong = Base64.encodeURL(abi.encodePacked(_depositDigest(quant, D - 1, n, e)));
        // the real challenge field carries another digest; ours appears later in a field we do not read
        string memory json = string.concat(
            '{"type":"webauthn.get","challenge":"', wrong, '","origin":"https://whitebeard.ai","x":"', right, '"}'
        );
        _deposit(_assertJson(clientKey, json, 1, 23), n, e);
        // pointing the index at our digest inside the other field still fails: the slice must read
        // the whole `"challenge":"<value>"` text, and that field name is not there
        uint256 idx = 23 + bytes(wrong).length + 2 + bytes('"origin":"https://whitebeard.ai",').length;
        _deposit(_assertJson(clientKey, json, 1, idx), n, e);
    }

    function test_signatureBoundToFunction_notReusableAcrossInstructions() public {
        _fundQuant(D);
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        // a valid deposit signature presented to exit with the same amount, nonce and expiry
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        bytes memory co = _coSign(_exitDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.exit(D, n, e, a, co);
        // and, with a key rotation pending, a valid cancel-address signature presented as a cancel-key instruction
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        n = quant.nonce();
        WebAuthn.WebAuthnAuth memory c = _assert(clientKey, _simpleDigest(quant, quant.CANCEL_ADDRESS_TYPEHASH(), n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.cancelKeyChange(n, e, c);
        // the matching signature works
        WebAuthn.WebAuthnAuth memory k = _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e));
        quant.cancelKeyChange(n, e, k);
        assertEq(quant.pendingKeyX(), 0);
    }

    function test_sameKeyOnTwoContracts_signaturesDoNotCross() public {
        // one passkey enrolled for two clients: each contract has its own domain, so an instruction signed for
        // one is meaningless on the other even with identical fields
        vm.prank(deployer);
        WhiteBeard other = WhiteBeard(factory.deploy(keccak256("second-client"), clientKeyX, clientKeyY));
        _fundQuant(D);
        usdc.mint(address(other), D);
        _proposeAddress(clientWallet);
        _ensureAddressOnFile(other, clientKey); // F27
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        other.recordDeposit(D, n, e, a);
        quant.recordDeposit(D, n, e, a);
        assertEq(other.deposited(), 0);
        assertEq(quant.deposited(), D);
    }

    function test_keyNotOnCurve_refusedAtEveryEntry() public {
        // a point off the curve could never sign, so it is refused where a key enters rather than installed
        vm.prank(deployer);
        vm.expectRevert(WhiteBeard.InvalidKey.selector);
        factory.deploy(keccak256("off-curve"), 1, 1);
        vm.prank(deployer);
        vm.expectRevert(WhiteBeard.InvalidKey.selector);
        factory.deploy(keccak256("off-field"), P, 1); // a coordinate at the field prime
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardFactory.ZeroKey.selector); // zero is still reported as zero, by the factory first
        factory.deploy(keccak256("zero"), 0, 1);

        // client rotation
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory r = _assert(clientKey, _rotateDigest(quant, 1, 1, n, e));
        vm.expectRevert(WhiteBeard.InvalidKey.selector);
        quant.rotateClientKey(1, 1, n, e, r);
        assertEq(quant.nonce(), n, "nothing consumed");

        // Safe recovery
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.InvalidKey.selector);
        quant.recoverClientKey(1, 1);
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.ZeroKey.selector);
        quant.recoverClientKey(0, 1);
        assertEq(quant.pendingKeyX(), 0);

        // a real key passes all three (the fixture's deployment already did the constructor)
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        assertEq(quant.pendingKeyX(), nx);
    }

    function test_pastExpiryExact_andFutureNonce() public {
        _proposeAddress(clientWallet); // F27: an address on file
        _fundQuant(D);
        uint256 n = quant.nonce();
        uint256 e = block.timestamp; // expires at this very second: still valid (block.timestamp > expiresAt fails it)
        quant.recordDeposit(D, n, e, _assert(clientKey, _depositDigest(quant, D, n, e)));
        n = quant.nonce();
        e = block.timestamp - 1;
        WebAuthn.WebAuthnAuth memory late = _assert(clientKey, _depositDigest(quant, D, n, e));
        vm.expectRevert(WhiteBeard.Expired.selector);
        quant.recordDeposit(D, n, e, late);
    }
}

contract WhiteBeardFreezeHoldTest is BaseTest {
    function test_clientRotation_heldBehindFreeze_droppedOnClear() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0xA77AC);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        vm.prank(operator);
        quant.clientFreeze();
        skip(30 days);
        (uint256 x,) = quant.activeClientKey();
        assertEq(x, clientKeyX, "held behind the freeze");
        quant.syncClientKey();
        assertEq(quant.clientKeyX(), clientKeyX);
        // the owner can still cancel it with the current key while frozen
        n = quant.nonce();
        e = _exp();
        quant.cancelKeyChange(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_KEY_TYPEHASH(), n, e)));
        assertEq(quant.pendingKeyX(), 0);
        // or, if they do not, the Safe's clear drops it
        vm.prank(safe);
        quant.clearClientFreeze();
        n = quant.nonce();
        e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        vm.prank(operator);
        quant.clientFreeze();
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.pendingKeyX(), 0, "dropped when the Safe clears the freeze");
    }

    function test_safeRecovery_landsWhileFrozen() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(operator);
        quant.clientFreeze();
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        assertTrue(quant.pendingKeyBySafe());
        skip(72 hours);
        (uint256 x,) = quant.activeClientKey();
        assertEq(x, nx, "a Safe recovery matures even while frozen");
        quant.syncClientKey();
        assertEq(quant.clientKeyX(), nx);
        assertFalse(quant.pendingKeyBySafe());
        vm.prank(safe);
        quant.clearClientFreeze();
        _fundQuant(1e6);
        _recordDepositAs(quant, 0x5EC0, 1e6);
    }

    function test_adminFreeze_alsoHoldsClientChanges() public {
        _proposeAddress(clientWallet);
        vm.prank(freezer);
        quant.adminFreeze();
        skip(2 days);
        assertEq(quant.activeWithdrawalAddress(), address(0));
        vm.prank(safe);
        quant.clearAdminFreeze(); // an admin clear does not drop the change: it was not the client's stop
        assertEq(quant.activeWithdrawalAddress(), clientWallet);
    }
}

/// @dev Findings of the 2026-11-13 contract-wide review: F33 (a matured change survives a Safe clear or recovery),
///      F35 (USDC sent to a retired contract is forwarded to the client's current contract), F40 (a migration is
///      received only from a predecessor carrying the same client id).
contract WhiteBeardReview2026_11_13Test is BaseTest {
    uint256 internal constant D = 1_000 * USDC_UNIT;

    function _requestForcedExit() internal {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.requestForcedExit(
            n, e, _assert(clientKey, _simpleDigest(quant, quant.REQUEST_FORCED_EXIT_TYPEHASH(), n, e))
        );
    }

    /// F33, sequence A: the client changed their address, 24 h passed, nobody synced storage; the client then loses
    /// their passkey and the Safe starts a recovery. Before the fix the recovery dropped the pending slot and the
    /// OLD address came back; now the matured address is promoted first and stays.
    function test_F33_recoveryKeepsAMaturedAddress() public {
        _registerWallet();
        _proposeAddress(stranger);
        skip(24 hours); // matured, in force by activeWithdrawalAddress(), storage not yet written
        assertEq(quant.activeWithdrawalAddress(), stranger);
        assertEq(quant.withdrawalAddress(), clientWallet);
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(safe);
        quant.recoverClientKey(nx, ny);
        assertEq(quant.withdrawalAddress(), stranger, "the matured address was promoted, not dropped");
        assertEq(quant.pendingWithdrawalAddress(), address(0));
        assertEq(quant.activeWithdrawalAddress(), stranger);
    }

    /// F33, sequence B: the client rotated their key because the old one leaked, 24 h passed unsynced. A Safe clear
    /// on an unfrozen contract used to delete the new key and resurrect the old one; now the clear is refused when
    /// nothing is frozen, and under a real freeze a change that matured before the freeze is promoted first (F25).
    function test_F33_clearRefusedWhenNotFrozen_andFreezePromotesFirst() public {
        _registerWallet();
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC1);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        vm.prank(relayer);
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        skip(24 hours);
        (uint256 ax,) = quant.activeClientKey();
        assertEq(ax, nx, "the new key is in force");
        vm.prank(safe);
        vm.expectRevert(WhiteBeard.NothingPending.selector);
        quant.clearClientFreeze();
        (ax,) = quant.activeClientKey();
        assertEq(ax, nx, "nothing happened");
        // a freeze promotes the matured key first (F25); the clear then keeps it (F33)
        vm.prank(operator);
        quant.clientFreeze();
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.clientKeyX(), nx, "the rotation the client completed survives the freeze and its clear");
        assertEq(quant.pendingKeyX(), 0);
        // the old key no longer signs
        n = quant.nonce();
        e = _exp();
        WebAuthn.WebAuthnAuth memory stale =
            _assert(clientKey, _simpleDigest(quant, quant.REQUEST_FORCED_EXIT_TYPEHASH(), n, e)); // built before expectRevert
        vm.prank(relayer);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.requestForcedExit(n, e, stale);
    }

    /// F33: the designed behavior is unchanged. A rotation signed DURING a freeze is held behind it and discarded
    /// by the clear; a Safe recovery that matured under the freeze lands.
    function test_F33_clearStillDropsAChangeHeldBehindTheFreeze() public {
        _registerWallet();
        _proposeAddress(stranger);
        vm.prank(operator);
        quant.clientFreeze();
        skip(24 hours); // would have matured, but the freeze holds it
        assertEq(quant.activeWithdrawalAddress(), clientWallet);
        vm.prank(safe);
        quant.clearClientFreeze();
        assertEq(quant.pendingWithdrawalAddress(), address(0), "held behind the freeze, dropped by the clear");
        assertEq(quant.withdrawalAddress(), clientWallet);
    }

    /// F35: after a migration the old address keeps receiving transfers from anyone who saved it. Anyone may forward
    /// that USDC to the client's current contract, and nowhere else; a live contract refuses the call.
    function test_F35_forwardToCurrent_retiredOnly_currentOnly() public {
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NotRetired.selector);
        quant.forwardToCurrent();
        _fundQuant(D);
        _registerWallet();
        vm.prank(safe);
        WhiteBeard s = WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2")));
        vm.prank(safe);
        quant.migrate(address(s));
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        vm.prank(relayer);
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        assertTrue(quant.retired());
        assertEq(registry.currentOf(clientId), address(s));
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NoBalance.selector);
        quant.forwardToCurrent();
        // a client (or anyone) sends to the old address by mistake
        _fund(address(quant), 3 * D);
        uint256 before = s.balance();
        vm.prank(stranger);
        vm.expectEmit(true, false, false, true, address(quant));
        emit WhiteBeard.ForwardedToCurrent(address(s), 3 * D);
        quant.forwardToCurrent();
        assertEq(s.balance(), before + 3 * D, "landed on the current contract as free funds");
        assertEq(quant.balance(), 0);
        assertEq(s.free(), s.balance() - s.backing(), "free, never pledged");
        // the retired counters are untouched
        assertEq(quant.deposited(), 0);
    }

    /// F35: the retired contract forwards to nothing but the registry's current contract for ITS client id; if the
    /// Safe points the id at a retired contract there is no destination and the call reverts.
    function test_F35_forwardRefusedWithoutALiveCurrent() public {
        _registerWallet();
        vm.prank(safe);
        WhiteBeard s = WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2")));
        vm.prank(safe);
        quant.migrate(address(s));
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        vm.prank(relayer);
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        _fund(address(quant), D);
        vm.prank(address(s)); // the current contract hands the pointer to the retired one (not reachable in practice)
        registry.recordMigration(address(quant));
        vm.prank(stranger);
        vm.expectRevert(WhiteBeard.NoCurrentContract.selector);
        quant.forwardToCurrent();
        vm.prank(address(quant));
        registry.recordMigration(address(s));
        vm.prank(stranger);
        quant.forwardToCurrent();
        assertEq(s.balance(), D);
    }

    /// F40: a registered client contract of ANOTHER client id cannot hand this one a migration.
    function test_F40_receiveMigration_sameClientIdOnly() public {
        vm.prank(deployer);
        WhiteBeard other = WhiteBeard(factory.deploy(keccak256("company-2"), clientKeyX, clientKeyY));
        vm.prank(address(other));
        vm.expectRevert(WhiteBeard.NotClient.selector);
        quant.receiveMigration(1, 1, address(0));
        vm.prank(safe);
        WhiteBeard s = WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2")));
        vm.prank(address(s)); // same id: accepted (what _executeMigration does)
        quant.receiveMigration(1, 1, address(0));
        assertEq(quant.migratedFrom(), address(s));
    }

    /// F34, the lock-in: a client registers their first address and funds at once (F27). The Safe freezes them
    /// inside the 24 hours. Before the fix the address never landed, a new one could not be registered while
    /// frozen, and the forced exit reverted NoWithdrawalAddress: a Safe-alone lock-in. Now the first address
    /// matures under a Safe or operator freeze and the forced exit pays it.
    function test_F34_firstAddressMaturesUnderSafeFreeze_forcedExitPaysIt() public {
        _fundQuant(D);
        _proposeAddress(clientWallet);
        _recordDeposit(D / 2);
        vm.prank(safe);
        quant.adminFreeze(); // no compliance hold
        vm.prank(operator);
        quant.clientFreeze();
        _requestForcedExit();
        skip(24 hours);
        assertEq(quant.activeWithdrawalAddress(), clientWallet, "the first address is in force despite both freezes");
        skip(30 days);
        quant.executeForcedExit();
        assertEq(usdc.balanceOf(clientWallet), D);
        assertEq(quant.withdrawalAddress(), clientWallet);
    }

    /// F34, the thief: a thief holding the key before any address exists proposes their own. The owner cancels
    /// it while frozen (nothing to pay out to); or the freezer's compliance hold keeps it pending and blocks the
    /// forced exit while the Safe recovers the key. A REPLACEMENT of an address in force still waits behind any
    /// freeze, as before.
    function test_F34_thiefFirstAddress_cancelOrComplianceHold_replacementStillHeld() public {
        _fundQuant(D);
        // (a) the owner cancels the thief's pending address while frozen
        _proposeAddress(stranger);
        vm.prank(operator);
        quant.clientFreeze();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        vm.prank(relayer);
        quant.cancelWithdrawalAddressChange(
            n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_ADDRESS_TYPEHASH(), n, e))
        );
        skip(24 hours);
        assertEq(quant.activeWithdrawalAddress(), address(0));
        vm.prank(safe);
        quant.clearClientFreeze();
        // (b) the owner missed it: a compliance hold keeps the first address pending and blocks the exit
        _proposeAddress(stranger);
        _requestForcedExit();
        vm.prank(freezer);
        quant.adminFreeze(); // compliance hold
        skip(31 days);
        assertEq(quant.activeWithdrawalAddress(), address(0), "held by the compliance hold");
        vm.expectRevert(WhiteBeard.ComplianceHold.selector);
        quant.executeForcedExit();
        vm.prank(safe);
        quant.clearAdminFreeze();
        quant.syncWithdrawalAddress();
        assertEq(quant.withdrawalAddress(), stranger, "resumes once the hold is lifted, as any pending change");
        // (c) a replacement of an address in force waits behind an ordinary freeze
        _proposeAddress(clientWallet);
        vm.prank(safe);
        quant.adminFreeze();
        skip(24 hours);
        assertEq(quant.activeWithdrawalAddress(), stranger, "the replacement is held");
        vm.prank(safe);
        quant.clearAdminFreeze();
        assertEq(quant.activeWithdrawalAddress(), clientWallet, "and resumes");
    }

    function _freshStartDigest(address successor, uint256 n, uint256 e) internal view returns (bytes32) {
        return quant.hashTypedData(keccak256(abi.encode(quant.ACCEPT_FRESH_START_TYPEHASH(), successor, n, e)));
    }

    /// F36, the fresh start: the owner's passkey leaked, they froze, the thief vetoes every recovery (stalemate).
    /// The Safe deploys a contract with the owner's new key; the owner points their id at it with the OLD key,
    /// frozen, at once; no funds move; the old balance leaves to the registered address as before.
    function test_F36_freshStart_clientSignsWithOldKey_frozen_noFundsMove() public {
        _fundQuant(D);
        _registerWallet();
        vm.prank(operator);
        quant.clientFreeze();
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(safe);
        WhiteBeard fresh = WhiteBeard(factory.deploySuccessor(clientId, nx, ny, keccak256("fresh")));
        uint256 n = quant.nonce();
        uint256 e = _exp();
        vm.prank(relayer);
        vm.expectEmit(true, false, false, true, address(quant));
        emit WhiteBeard.FreshStartAccepted(address(fresh));
        quant.acceptFreshStart(address(fresh), n, e, _assert(clientKey, _freshStartDigest(address(fresh), n, e)));
        assertEq(registry.currentOf(clientId), address(fresh));
        assertEq(quant.balance(), D, "nothing moved");
        assertEq(fresh.balance(), 0);
        assertFalse(quant.retired());
        // the old contract still pays only the registered address: the Safe clears the freeze and co-signs the exit
        vm.prank(safe);
        quant.clearClientFreeze();
        _exitBySafe(D);
        assertEq(usdc.balanceOf(clientWallet), D);
        // a second fresh start from the old contract is refused: it is no longer current
        vm.prank(safe);
        WhiteBeard fresh2 = WhiteBeard(factory.deploySuccessor(clientId, nx, ny, keccak256("fresh2")));
        n = quant.nonce();
        e = _exp();
        WebAuthn.WebAuthnAuth memory a2 = _assert(clientKey, _freshStartDigest(address(fresh2), n, e));
        vm.prank(relayer);
        vm.expectRevert(WhiteBeardRegistry.NotCurrent.selector);
        quant.acceptFreshStart(address(fresh2), n, e, a2);
    }

    /// F36, what a thief with the old key cannot do: point the id at a same-key copy (the operator can stage
    /// those), at a stranger, at another client's contract, or at a contract that already received a migration.
    function test_F36_freshStart_refusals() public {
        uint256 n;
        uint256 e;
        WebAuthn.WebAuthnAuth memory a;
        // same key: that is a migration, not a fresh start
        vm.prank(operator);
        address copy = factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("copy"));
        n = quant.nonce();
        e = _exp();
        a = _assert(clientKey, _freshStartDigest(copy, n, e));
        vm.prank(relayer);
        vm.expectRevert(WhiteBeard.SameKey.selector);
        quant.acceptFreshStart(copy, n, e, a);
        // not a client contract
        a = _assert(clientKey, _freshStartDigest(stranger, n, e));
        vm.prank(relayer);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector);
        quant.acceptFreshStart(stranger, n, e, a);
        // another client's contract
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(deployer);
        address other = factory.deploy(keccak256("company-2"), nx, ny);
        a = _assert(clientKey, _freshStartDigest(other, n, e));
        vm.prank(relayer);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector);
        quant.acceptFreshStart(other, n, e, a);
        // the Safe cannot sign for the client: a wrong key fails the signature
        vm.prank(safe);
        address fresh = factory.deploySuccessor(clientId, nx, ny, keccak256("fresh"));
        a = _assert(0x5EC0, _freshStartDigest(fresh, n, e)); // the NEW key does not sign on the old contract
        vm.prank(relayer);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.acceptFreshStart(fresh, n, e, a);
        // the old key does
        a = _assert(clientKey, _freshStartDigest(fresh, n, e));
        vm.prank(relayer);
        quant.acceptFreshStart(fresh, n, e, a);
        assertEq(registry.currentOf(clientId), fresh);
    }

    /// F39: the acceptance names the successor. A client who signed for s1 with a long expiry is not moved to s2
    /// when the Safe re-proposes; the nonce is not consumed, and a signature for s2 is what completes it.
    function test_F39_acceptanceNamesTheSuccessor() public {
        _fundQuant(D);
        _registerWallet();
        vm.prank(safe);
        WhiteBeard s1 = WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("s1")));
        vm.prank(safe);
        WhiteBeard s2 = WhiteBeard(factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("s2")));
        vm.prank(safe);
        quant.migrate(address(s1));
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = block.timestamp + 30 days; // a long-lived acceptance for s1
        WebAuthn.WebAuthnAuth memory forS1 = _assert(clientKey, _acceptDigest(quant, address(s1), n, e));
        vm.prank(safe);
        quant.migrate(address(s2)); // the Safe changes its mind
        skip(7 days);
        vm.prank(relayer);
        vm.expectRevert(WhiteBeard.NotSuccessor.selector);
        quant.acceptMigration(address(s1), n, e, forS1);
        // and the s1 signature cannot be presented as an acceptance of s2 either
        vm.prank(relayer);
        vm.expectRevert(WhiteBeard.BadClientSignature.selector);
        quant.acceptMigration(address(s2), n, e, forS1);
        assertEq(quant.nonce(), n, "nothing consumed");
        assertFalse(quant.retired());
        WebAuthn.WebAuthnAuth memory forS2 = _assert(clientKey, _acceptDigest(quant, address(s2), n, e));
        vm.prank(relayer);
        quant.acceptMigration(address(s2), n, e, forS2);
        assertTrue(quant.retired());
        assertEq(s2.balance(), D);
        assertEq(s1.balance(), 0);
    }
}

