// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";
import {WhiteBeardDividend} from "../src/WhiteBeardDividend.sol";
import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";

/// @dev The dividend pool pays only allowlisted payees, only on the distributor's call, never
///      while paused; the admin Safe may move it only to the treasury Safe; nothing else gets out.
contract WhiteBeardDividendTest is BaseTest {
    uint256 internal constant D = 1_000 * USDC_UNIT;

    function setUp() public override {
        super.setUp();
        _fund(address(dividendPool), 10 * D);
    }

    function test_disburse_distributorOnly_toPayeesOnly() public {
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardDividend.NotDistributor.selector);
        dividendPool.disburse(payee, D);
        vm.prank(billing);
        vm.expectRevert(WhiteBeardDividend.NotDistributor.selector);
        dividendPool.disburse(payee, D);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardDividend.NotDistributor.selector);
        dividendPool.disburse(payee, D);
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.NotPayee.selector);
        dividendPool.disburse(stranger, D);
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.NotPayee.selector);
        dividendPool.disburse(distributor, D); // not even to itself
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.InvalidAmount.selector);
        dividendPool.disburse(payee, 0);
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.InsufficientBalance.selector);
        dividendPool.disburse(payee, 11 * D);
        vm.prank(distributor);
        dividendPool.disburse(payee, D);
        assertEq(usdc.balanceOf(payee), D);
        assertEq(dividendPool.getUsdcBalance(), 9 * D);
        assertTrue(dividendPool.isDistributor(distributor));
        assertFalse(dividendPool.isDistributor(stranger));
    }

    function test_disburseMany_atomic_lengths() public {
        address payee2 = makeAddr("shareholder2");
        vm.prank(safe);
        registry.proposePayee(payee2);
        skip(48 hours);
        vm.prank(activator);
        registry.activatePayee(payee2);
        address[] memory to = new address[](2);
        uint256[] memory amounts = new uint256[](2);
        to[0] = payee;
        to[1] = payee2;
        amounts[0] = D;
        amounts[1] = 2 * D;
        vm.prank(distributor);
        dividendPool.disburseMany(to, amounts);
        assertEq(usdc.balanceOf(payee), D);
        assertEq(usdc.balanceOf(payee2), 2 * D);
        // one bad entry reverts the whole batch
        to[1] = stranger;
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.NotPayee.selector);
        dividendPool.disburseMany(to, amounts);
        assertEq(usdc.balanceOf(payee), D, "nothing from the failed batch landed");
        uint256[] memory short = new uint256[](1);
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.LengthMismatch.selector);
        dividendPool.disburseMany(to, short);
    }

    function test_disburse_pausedRefused_removedDistributorAndPayeeRefused() public {
        vm.prank(guardian);
        registry.pause();
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.IsPaused.selector);
        dividendPool.disburse(payee, D);
        vm.prank(safe);
        registry.unpause();
        bytes32 role = registry.ROLE_DISTRIBUTOR();
        vm.prank(safe);
        registry.removeRole(role);
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.NotDistributor.selector);
        dividendPool.disburse(payee, D);
        assertFalse(dividendPool.isDistributor(distributor));
        // reinstall, then remove the payee
        vm.prank(safe);
        registry.proposeRole(role, distributor);
        skip(48 hours);
        vm.prank(activator);
        registry.activateRole(role);
        vm.prank(safe);
        registry.removePayee(payee);
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.NotPayee.selector);
        dividendPool.disburse(payee, D);
    }

    function test_withdraw_safeOnly_toTreasuryOnly() public {
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.NotSafe.selector);
        dividendPool.withdraw(D);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardDividend.NotSafe.selector);
        dividendPool.withdraw(D);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardDividend.InvalidAmount.selector);
        dividendPool.withdraw(0);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardDividend.InsufficientBalance.selector);
        dividendPool.withdraw(10 * D + 1); // the pool holds 10 * D
        vm.prank(safe);
        dividendPool.withdraw(D);
        assertEq(usdc.balanceOf(treasury), D, "to the treasury Safe");
        assertEq(usdc.balanceOf(safe), 0, "never to the admin Safe");
    }

    function test_pool_hasNoOtherExit() public {
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = address(dividendPool).call{value: 1 ether}("");
        assertFalse(ok, "ETH refused");
        (ok,) = address(dividendPool).call(abi.encodeWithSignature("emergencyWithdraw()"));
        assertFalse(ok, "no emergency withdrawal");
        (ok,) = address(dividendPool).call(abi.encodeWithSignature("emergencyWithdrawToken(address)", address(usdc)));
        assertFalse(ok);
        (ok,) = address(dividendPool).call(abi.encodeWithSignature("rescueToken(address)", address(usdc)));
        assertFalse(ok);
    }

    /// Both automated fee keys stolen (billing + distributor): money ends only where WhiteBeard chose in advance.
    function test_B3_billingAndDistributorStolen_moneyStaysWithWhiteBeardOrShareholders() public {
        _fundQuant(10 * D);
        vm.prank(billing);
        quant.settleInvoice("INV-THEFT", 0, 0, 10 * D); // every free cent of the client, exactly the day's cap (F41)
        uint256 pool = dividendPool.getUsdcBalance();
        vm.prank(distributor);
        vm.expectRevert(WhiteBeardDividend.NotPayee.selector);
        dividendPool.disburse(stranger, pool);
        vm.prank(distributor);
        dividendPool.disburse(payee, pool); // the worst case: shareholders paid early; a refund, not a loss
        assertEq(usdc.balanceOf(stranger), 0);
        assertEq(
            usdc.balanceOf(treasury) + usdc.balanceOf(payee),
            10 * D + 10 * D,
            "all of it with WhiteBeard or its shareholders"
        );
    }
}
