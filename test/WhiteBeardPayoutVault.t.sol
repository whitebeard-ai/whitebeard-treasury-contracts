// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";
import {WhiteBeardPayoutVault} from "../src/WhiteBeardPayoutVault.sol";
import {WhiteBeard} from "../src/WhiteBeard.sol";

/// @dev SPEC.md section 3.2a: USDC leaves the vault only into a factory-deployed client contract (operator,
///      capped, not while paused) or to a settlement address (Safe). Nothing else, for anyone.
contract WhiteBeardPayoutVaultTest is BaseTest {
    uint256 internal constant D = 1_000 * USDC_UNIT;

    function setUp() public override {
        super.setUp();
        _fund(address(vault), 1_000_000 * USDC_UNIT);
    }

    function test_topUp_operatorOnly() public {
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.NotOperator.selector);
        vault.topUp(address(quant), D);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardPayoutVault.NotOperator.selector);
        vault.topUp(address(quant), D);
        _vaultTopUp(D);
        assertEq(quant.balance(), D);
        assertEq(quant.backing(), D, "vault money is backing, never the client's free funds");
        assertEq(quant.free(), 0);
    }

    /// The nightly settlement's gains leg: many clients in one transaction, every check per entry, atomic.
    function test_topUpMany_batch_atomic_capsPerEntry() public {
        WhiteBeard q2;
        WhiteBeard q3;
        vm.startPrank(deployer);
        q2 = WhiteBeard(factory.deploy(keccak256("m2"), clientKeyX, clientKeyY));
        q3 = WhiteBeard(factory.deploy(keccak256("m3"), clientKeyX, clientKeyY));
        vm.stopPrank();
        address[] memory cs = new address[](3);
        uint256[] memory as_ = new uint256[](3);
        cs[0] = address(quant);
        cs[1] = address(q2);
        cs[2] = address(q3);
        as_[0] = D;
        as_[1] = 2 * D;
        as_[2] = 3 * D;
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardPayoutVault.NotOperator.selector);
        vault.topUpMany(cs, as_);
        vm.prank(operator);
        vault.topUpMany(cs, as_);
        assertEq(quant.backing(), D);
        assertEq(q2.backing(), 2 * D);
        assertEq(q3.backing(), 3 * D);
        (, uint256 total) = vault.totalWindow();
        assertEq(total, 6 * D, "every entry charged against the total");
        // one bad entry reverts the whole batch
        cs[1] = stranger;
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotClient.selector);
        vault.topUpMany(cs, as_);
        assertEq(quant.backing(), D, "nothing from the failed batch landed");
        // the per-client cap applies per entry: a repeated client exceeds it within the batch
        cs[1] = address(quant);
        as_[1] = VAULT_CLIENT_CAP;
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.ExceedsClientDailyCap.selector);
        vault.topUpMany(cs, as_);
        uint256[] memory short = new uint256[](2);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.LengthMismatch.selector);
        vault.topUpMany(cs, short);
        vm.prank(guardian);
        registry.pause();
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.IsPaused.selector);
        vault.topUpMany(cs, as_);
    }

    function test_topUp_onlyFactoryDeployedContracts() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotClient.selector);
        vault.topUp(stranger, D);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotClient.selector);
        vault.topUp(settlement, D);
    }

    function test_topUp_zero_paused() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.AmountZero.selector);
        vault.topUp(address(quant), 0);
        vm.prank(guardian);
        registry.pause();
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.IsPaused.selector);
        vault.topUp(address(quant), D);
    }

    function test_topUp_perClientCap_rolling() public {
        _vaultTopUp(VAULT_CLIENT_CAP);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.ExceedsClientDailyCap.selector);
        vault.topUp(address(quant), 1);
        skip(24 hours);
        _vaultTopUp(1);
    }

    function test_topUp_totalCap_acrossClients() public {
        vm.prank(deployer);
        WhiteBeard q2 = WhiteBeard(factory.deploy(keccak256("c2"), clientKeyX, clientKeyY));
        vm.prank(deployer);
        WhiteBeard q3 = WhiteBeard(factory.deploy(keccak256("c3"), clientKeyX, clientKeyY));
        vm.prank(deployer);
        WhiteBeard q4 = WhiteBeard(factory.deploy(keccak256("c4"), clientKeyX, clientKeyY));
        vm.prank(deployer);
        WhiteBeard q5 = WhiteBeard(factory.deploy(keccak256("c5"), clientKeyX, clientKeyY));
        _vaultTopUp(VAULT_CLIENT_CAP);
        vm.startPrank(operator);
        vault.topUp(address(q2), VAULT_CLIENT_CAP);
        vault.topUp(address(q3), VAULT_CLIENT_CAP);
        vault.topUp(address(q4), VAULT_CLIENT_CAP); // 200k = total cap
        vm.expectRevert(WhiteBeardPayoutVault.ExceedsTotalDailyCap.selector);
        vault.topUp(address(q5), 1);
        skip(24 hours);
        vault.topUp(address(q5), 1);
        vm.stopPrank();
    }

    function test_topUp_boundedByVaultBalance() public {
        vm.prank(safe);
        vault.withdraw(1_000_000 * USDC_UNIT - 1, settlement);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.InsufficientBalance.selector);
        vault.topUp(address(quant), 2);
    }

    function test_topUp_leavesNoAllowanceBehind() public {
        _vaultTopUp(D);
        assertEq(usdc.allowance(address(vault), address(quant)), 0);
    }

    function test_topUp_refusedWhenFrozen_refusedWhenRetired() public {
        // F24: the client contract refuses under either freeze, which reverts the vault's call
        vm.prank(freezer);
        quant.adminFreeze();
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.AdminFrozen.selector);
        vault.topUp(address(quant), D);
        vm.prank(safe);
        quant.clearAdminFreeze();
        vm.prank(operator);
        quant.clientFreeze();
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.ClientFrozen.selector);
        vault.topUp(address(quant), D);
        vm.prank(safe);
        quant.clearClientFreeze();
        _vaultTopUp(D); // cleared: the top-up lands
        assertEq(quant.balance(), D);
        // a retired contract refuses, which reverts the vault's call
        vm.prank(safe);
        address s = factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2"));
        vm.prank(safe);
        quant.migrate(s);
        skip(7 days);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        vm.prank(operator);
        vm.expectRevert(WhiteBeard.Retired.selector);
        vault.topUp(address(quant), D);
    }

    function test_withdraw_safeOnly_settlementOnly() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotSafe.selector);
        vault.withdraw(D, settlement);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.NotSettlement.selector);
        vault.withdraw(D, stranger);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.NotSettlement.selector);
        vault.withdraw(D, address(quant));
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.AmountZero.selector);
        vault.withdraw(0, settlement);
        uint256 held = vault.balance();
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.InsufficientBalance.selector);
        vault.withdraw(held + 1, settlement);
        vm.prank(safe);
        vault.withdraw(D, settlement);
        assertEq(usdc.balanceOf(settlement), D);
    }

    function test_caps_raise48h_lowerNow_safeOnly() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotSafe.selector);
        vault.proposeCaps(1, 1);
        vm.prank(safe);
        vault.proposeCaps(VAULT_CLIENT_CAP * 2, VAULT_TOTAL_CAP * 2);
        vm.prank(activator);
        vm.expectRevert(WhiteBeardPayoutVault.TooEarly.selector);
        vault.activateCaps();
        skip(48 hours);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.NotActivator.selector); // the Safe decided; it cannot also apply
        vault.activateCaps();
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardPayoutVault.NotActivator.selector);
        vault.activateCaps();
        vm.prank(activator);
        vault.activateCaps();
        assertEq(vault.perClientDailyCap(), VAULT_CLIENT_CAP * 2);
        assertEq(vault.totalDailyCap(), VAULT_TOTAL_CAP * 2);
        assertEq(vault.pendingPerClientDailyCap(), 0, "pending values cleared on activation");
        assertEq(vault.pendingTotalDailyCap(), 0);
        assertEq(vault.capsActiveFrom(), 0);
        vm.expectRevert(WhiteBeardPayoutVault.NothingPending.selector);
        vm.prank(activator);
        vault.activateCaps();

        vm.prank(safe);
        vault.lowerCaps(D, 2 * D);
        assertEq(vault.perClientDailyCap(), D);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.RaiseNeedsDelay.selector);
        vault.lowerCaps(D + 1, 2 * D);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotSafe.selector);
        vault.lowerCaps(0, 0);
    }

    /// F4 (2026-10-10): lowering drops a pending raise; the Safe can also cancel one outright.
    function test_caps_lowerDropsPending_cancelProposal() public {
        vm.prank(safe);
        vault.proposeCaps(VAULT_CLIENT_CAP * 2, VAULT_TOTAL_CAP * 2);
        vm.prank(safe);
        vault.lowerCaps(D, 2 * D);
        skip(48 hours);
        vm.expectRevert(WhiteBeardPayoutVault.NothingPending.selector);
        vm.prank(activator);
        vault.activateCaps();
        assertEq(vault.perClientDailyCap(), D);

        vm.prank(safe);
        vault.proposeCaps(VAULT_CLIENT_CAP * 2, VAULT_TOTAL_CAP * 2);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotSafeOrGuardian.selector);
        vault.cancelCapsProposal();
        vm.prank(guardian); // the veto reaches the vault's caps too (F38)
        vault.cancelCapsProposal();
        vm.prank(safe);
        vault.proposeCaps(VAULT_CLIENT_CAP * 2, VAULT_TOTAL_CAP * 2);
        vm.prank(safe);
        vault.cancelCapsProposal();
        vm.prank(safe);
        vm.expectRevert(WhiteBeardPayoutVault.NothingPending.selector);
        vault.cancelCapsProposal();
        skip(48 hours);
        vm.expectRevert(WhiteBeardPayoutVault.NothingPending.selector);
        vm.prank(activator);
        vault.activateCaps();
    }

    /// O9c: a hostile admin Safe sweeps every client's backing into the vault and refuses to withdraw it. The
    /// guardian moves the vault to the treasury Safe, and only there; nothing is held hostage.
    function test_withdrawToTreasury_guardianOrSafe_treasuryOnly() public {
        _fundQuant(D);
        _recordDeposit(D);
        // the vault is a settlement destination; the hostile Safe sweeps the client's backing into it
        vm.prank(safe);
        registry.proposeSettlement(address(vault));
        skip(48 hours);
        vm.prank(activator);
        registry.activateSettlement(address(vault));
        uint256 before = vault.balance();
        _sweepAs(safe, D, address(vault));
        assertEq(vault.balance(), before + D, "client backing now sits in the vault under the Safe");
        // nobody else can move it
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardPayoutVault.NotSafeOrGuardian.selector);
        vault.withdrawToTreasury(D);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardPayoutVault.NotSafeOrGuardian.selector);
        vault.withdrawToTreasury(D);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardPayoutVault.AmountZero.selector);
        vault.withdrawToTreasury(0);
        uint256 over = vault.balance() + 1;
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardPayoutVault.InsufficientBalance.selector);
        vault.withdrawToTreasury(over);
        // the guardian takes it all out of the fight, to the treasury Safe
        uint256 all = vault.balance();
        vm.expectEmit(address(vault));
        emit WhiteBeardPayoutVault.Withdrawn(treasury, all, guardian);
        vm.prank(guardian);
        vault.withdrawToTreasury(all);
        assertEq(vault.balance(), 0);
        assertEq(usdc.balanceOf(treasury), all, "in the treasury Safe, under its own signers");
        assertEq(usdc.balanceOf(guardian), 0, "the guardian received nothing");
        assertEq(usdc.balanceOf(safe), 0, "the admin Safe received nothing");
        // the admin Safe may use the same function; the guardian still cannot use the general withdraw
        _fund(address(vault), D);
        vm.prank(safe);
        vault.withdrawToTreasury(D);
        assertEq(usdc.balanceOf(treasury), all + D);
        _fund(address(vault), D);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardPayoutVault.NotSafe.selector);
        vault.withdraw(D, settlement);
    }

    function test_vault_hasNoOtherExit() public {
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = address(vault).call{value: 1 ether}("");
        assertFalse(ok);
        (ok,) = address(vault).call(abi.encodeWithSignature("rescueToken(address)", address(usdc)));
        assertFalse(ok);
    }

    function test_O5a_compromisedOperatorCanOnlyMoveFloatIntoClientContracts() public {
        // bounded by the caps, and the money is still inside audited contracts under the Safe's rules
        _vaultTopUp(VAULT_CLIENT_CAP);
        assertEq(quant.backing(), VAULT_CLIENT_CAP, "the float became backing, not the client's free funds");
        assertEq(quant.free(), 0);
        // the attacker gains nothing: the money is backing, so WhiteBeard sweeps it straight back
        _sweepAs(safe, VAULT_CLIENT_CAP, settlement);
        assertEq(quant.balance(), 0);
        assertEq(usdc.balanceOf(settlement), VAULT_CLIENT_CAP, "recovered in full to WhiteBeard's own address");
        (, uint256 t) = vault.totalWindow();
        assertLe(t, VAULT_TOTAL_CAP);
    }
}
