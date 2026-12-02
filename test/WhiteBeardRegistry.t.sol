// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";
import {FactoryV2Mock} from "./mocks/ClientV2Mock.sol";
import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";

/// @dev SPEC.md section 3.1: every setting that changes where money can go is timelocked; every stop is immediate.
contract WhiteBeardRegistryTest is BaseTest {
    address internal newSafe = makeAddr("newSafe");
    address internal newOperator = makeAddr("newOperator");

    // ------------------------------------------------------------ constructor
    function deployRegistry(address usdc_, address verifier_, address safe_, address guardian_) external {
        new WhiteBeardRegistry(
            usdc_,
            verifier_,
            RP_ID_HASH,
            safe_,
            guardian_,
            operator,
            freezer,
            activator,
            deployer,
            1,
            1,
            treasury,
            address(0),
            0,
            5_000,
            5_000
        );
    }

    function deployRegistryFee(address treasury_, address dividend_, uint256 bps_)
        external
        returns (WhiteBeardRegistry)
    {
        return new WhiteBeardRegistry(
            address(usdc),
            address(verifier),
            RP_ID_HASH,
            safe,
            guardian,
            operator,
            freezer,
            activator,
            deployer,
            1,
            1,
            treasury_,
            dividend_,
            bps_,
            5_000,
            5_000
        );
    }

    function test_constructor_rejectsZeroAddresses() public {
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        this.deployRegistry(address(0), address(verifier), safe, guardian);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        this.deployRegistry(address(usdc), address(0), safe, guardian);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        this.deployRegistry(address(usdc), address(verifier), address(0), guardian);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        this.deployRegistry(address(usdc), address(verifier), safe, address(0));
    }

    function test_constructor_operatorMayBeZero() public {
        WhiteBeardRegistry r = new WhiteBeardRegistry(
            address(usdc),
            address(verifier),
            RP_ID_HASH,
            safe,
            guardian,
            address(0),
            address(0),
            address(0),
            address(0),
            1,
            1,
            treasury,
            address(0),
            0,
            5_000,
            5_000
        );
        assertEq(r.operator(), address(0));
        assertEq(r.freezer(), address(0));
        assertEq(r.activator(), address(0), "the guardian alone activates until one is installed");
    }

    function test_immutables() public view {
        assertEq(registry.usdc(), address(usdc));
        assertEq(registry.verifier(), address(verifier));
        assertEq(registry.rpIdHash(), RP_ID_HASH);
    }

    // ------------------------------------------------------------ factories: the first at once, then 7 days
    function test_setFactory_onlyOnce() public {
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.FactoryAlreadySet.selector);
        registry.setFactory(stranger);
        assertEq(registry.factory(), address(factory));
        assertEq(registry.factories().length, 1);
        assertTrue(registry.isFactory(address(factory)));
    }

    /// SPEC.md sections 2.9 and 3.1 (2026-10-10): a further factory carries new client-contract code and waits 7 days.
    function test_proposeFactory_sevenDays_activatorActivates_newestIsCurrent() public {
        FactoryV2Mock f2 = new FactoryV2Mock(address(registry));
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeFactory(address(f2));
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        registry.proposeFactory(address(0));
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.FactoryAlreadySet.selector);
        registry.proposeFactory(address(factory));
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateFactory();

        vm.prank(safe);
        registry.proposeFactory(address(f2));
        assertEq(registry.factoryActiveFrom(), block.timestamp + 7 days);
        skip(7 days - 1);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateFactory();
        skip(1);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
        registry.activateFactory();
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
        registry.activateFactory();
        vm.prank(activator);
        registry.activateFactory();
        assertTrue(registry.isFactory(address(f2)));
        assertEq(registry.factory(), address(f2), "new clients come from the newest factory");
        assertEq(registry.factories().length, 2);
        assertEq(registry.pendingFactory(), address(0));

        // isClient spans every factory
        address q2 = f2.deploy(keccak256("c2"), 1, 1);
        assertTrue(registry.isClient(q2));
        assertTrue(registry.isClient(address(quant)));
        assertFalse(registry.isClient(stranger));
    }

    function test_proposeFactory_cancel_safeOnly() public {
        FactoryV2Mock f2 = new FactoryV2Mock(address(registry));
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.cancelFactoryProposal();
        vm.prank(safe);
        registry.proposeFactory(address(f2));
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.cancelFactoryProposal();
        vm.prank(safe);
        registry.cancelFactoryProposal();
        skip(7 days);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateFactory();
        assertFalse(registry.isFactory(address(f2)));
    }

    /// No ceiling on the number of factories, and the lookups stay one mapping read each.
    function test_factories_unbounded_constantLookup() public {
        for (uint256 i = 1; i <= 40; i++) {
            vm.prank(safe);
            registry.proposeFactory(address(uint160(0xF00 + i)));
            skip(7 days);
            vm.prank(activator);
            registry.activateFactory();
        }
        assertEq(registry.factories().length, 41);
        assertEq(registry.factory(), address(uint160(0xF00 + 40)));
        uint256 g = gasleft();
        bool q = registry.isClient(address(quant));
        g -= gasleft();
        assertTrue(q);
        assertLt(g, 10_000, "one cold mapping read, not a loop over 41 factories");
        assertEq(registry.factoryOf(address(quant)), address(factory));
    }

    function test_registerClient_onlyFactories_once() public {
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotFactory.selector);
        registry.registerClient(stranger);
        vm.prank(address(factory));
        vm.expectRevert(WhiteBeardRegistry.AlreadyRegistered.selector);
        registry.registerClient(address(quant));
        vm.prank(address(factory));
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        registry.registerClient(address(0));
        // a factory that is only proposed, not yet active, cannot register anything
        vm.prank(safe);
        registry.proposeFactory(stranger);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotFactory.selector);
        registry.registerClient(address(0xAB));
    }

    function test_setFactory_onlySafe() public {
        WhiteBeardRegistry r = new WhiteBeardRegistry(
            address(usdc),
            address(verifier),
            RP_ID_HASH,
            safe,
            guardian,
            operator,
            freezer,
            activator,
            deployer,
            1,
            1,
            treasury,
            address(0),
            0,
            5_000,
            5_000
        );
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        r.setFactory(address(factory));
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        r.setFactory(address(0));
    }

    // ------------------------------------------------------------ Safe transfer: two-step, 7 days, no renounce
    function test_safeTransfer_twoStepSevenDays() public {
        vm.prank(safe);
        registry.proposeSafe(newSafe);
        assertEq(registry.safe(), safe);

        vm.prank(newSafe);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        registry.acceptSafe();

        skip(7 days - 1);
        vm.prank(newSafe);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        registry.acceptSafe();

        skip(1);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotPendingSafe.selector);
        registry.acceptSafe();

        vm.prank(newSafe);
        registry.acceptSafe();
        assertEq(registry.safe(), newSafe);
        assertEq(registry.pendingSafe(), address(0));

        // the old Safe has no power left
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.pause();
    }

    function test_safeTransfer_cancel() public {
        vm.startPrank(safe);
        registry.proposeSafe(newSafe);
        registry.cancelSafeProposal();
        vm.stopPrank();
        skip(8 days);
        vm.prank(newSafe);
        vm.expectRevert(WhiteBeardRegistry.NotPendingSafe.selector);
        registry.acceptSafe();
    }

    function test_safeTransfer_neverToZero() public {
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        registry.proposeSafe(address(0));
    }

    function test_safeTransfer_onlySafeProposes() public {
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeSafe(newSafe);
    }

    // ------------------------------------------------------------ roles: install 48 h, remove now
    function test_operator_install48h_activatorActivates() public {
        bytes32 role = registry.ROLE_OPERATOR();
        vm.prank(safe);
        registry.proposeRole(role, newOperator);
        assertEq(registry.operator(), operator, "old operator stays until activation");

        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateRole(role);

        skip(48 hours);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
        registry.activateRole(role);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
        registry.activateRole(role);
        vm.prank(activator);
        registry.activateRole(role);
        assertEq(registry.operator(), newOperator);

        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateRole(role);
    }

    function test_operator_removeImmediately() public {
        bytes32 role = registry.ROLE_OPERATOR();
        vm.prank(safe);
        registry.removeRole(role);
        assertEq(registry.operator(), address(0));
    }

    function test_roles_onlySafeProposesOrRemoves() public {
        bytes32 role = registry.ROLE_OPERATOR();
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeRole(role, newOperator);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.removeRole(role);
    }

    function test_roles_cancelProposal() public {
        bytes32 role = registry.ROLE_FREEZER();
        vm.startPrank(safe);
        registry.proposeRole(role, stranger);
        registry.cancelRoleProposal(role);
        vm.stopPrank();
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateRole(role);
    }

    function test_roles_unknownRoleRejected() public {
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.proposeRole(keccak256("ADMIN"), stranger);
    }

    function test_guardian_replacedNeverRemoved() public {
        bytes32 role = registry.ROLE_GUARDIAN();
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        registry.removeRole(role);

        vm.prank(safe);
        registry.proposeRole(role, stranger);
        skip(48 hours);
        vm.prank(activator);
        registry.activateRole(role);
        assertEq(registry.guardian(), stranger);
    }

    function test_freezerAndVault_roles() public {
        vm.startPrank(safe);
        registry.proposeRole(registry.ROLE_FREEZER(), stranger);
        registry.removeRole(registry.ROLE_VAULT());
        vm.stopPrank();
        assertEq(registry.vault(), address(0));
        skip(48 hours);
        bytes32 fRole = registry.ROLE_FREEZER(); // read before the prank, so the view call does not consume it
        vm.prank(activator);
        registry.activateRole(fRole);
        assertEq(registry.freezer(), stranger);
        (address s, address g, address o, address f, address a, address d, address v) = registry.roles();
        assertEq(s, safe);
        assertEq(g, guardian);
        assertEq(o, operator);
        assertEq(f, stranger);
        assertEq(a, activator);
        assertEq(d, deployer);
        assertEq(v, address(0));
    }

    // ------------------------------------------------------------ activation: the activator or the guardian, never the Safe
    /// Applying any matured proposal needs a key the admin Safe does not hold: the activator (a back-office key)
    /// or the guardian. A stolen Safe can propose but cannot apply; a stolen activator can apply only what the
    /// Safe proposed, on or after the date. Every one of the seven activations obeys the same rule.
    function test_activation_activatorOrGuardian_neverSafe() public {
        FactoryV2Mock f2 = new FactoryV2Mock(address(registry));
        address lp = makeAddr("lp4");
        address p2 = makeAddr("shareholder3");
        bytes32 role = registry.ROLE_FREEZER();
        vm.startPrank(safe);
        registry.proposeFactory(address(f2));
        registry.proposeRole(role, stranger);
        registry.proposeSettlement(lp);
        registry.proposePayee(p2);
        registry.proposeCaps(DAILY_WITHDRAWAL_CAP * 2, OPERATOR_DAILY_SWEEP_CAP * 2);
        registry.proposeBillingCap(DAILY_BILLING_CAP * 2);
        registry.proposeDividendBps(1_000);
        registry.proposeMinBackingBps(4_000);
        vm.stopPrank();
        skip(7 days);

        address[4] memory refused = [safe, operator, freezer, stranger];
        for (uint256 i = 0; i < refused.length; i++) {
            vm.startPrank(refused[i]);
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activateFactory();
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activateRole(role);
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activateSettlement(lp);
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activatePayee(p2);
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activateCaps();
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activateBillingCap();
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activateDividendBps();
            vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
            registry.activateMinBackingBps();
            vm.stopPrank();
        }
        assertFalse(registry.isFactory(address(f2)), "nothing applied by a refused caller");
        assertEq(registry.freezer(), freezer);

        // the guardian applies some, the activator the rest
        vm.startPrank(guardian);
        registry.activateFactory();
        registry.activateRole(role);
        registry.activateSettlement(lp);
        vm.stopPrank();
        vm.startPrank(activator);
        registry.activatePayee(p2);
        registry.activateCaps();
        registry.activateBillingCap();
        registry.activateDividendBps();
        registry.activateMinBackingBps();
        vm.stopPrank();
        assertEq(registry.dailyBillingCap(), DAILY_BILLING_CAP * 2);
        assertTrue(registry.isFactory(address(f2)));
        assertEq(registry.freezer(), stranger);
        assertTrue(registry.isSettlement(lp));
        assertTrue(registry.isPayee(p2));
        assertEq(registry.dailyWithdrawalCap(), DAILY_WITHDRAWAL_CAP * 2);
        assertEq(registry.dividendBps(), 1_000);
        assertEq(registry.minBackingBps(), 4_000);
    }

    /// The activator is a role like any other: installed after 48 hours, removed at once, replaced by the Safe
    /// when stolen. It can never deadlock the system, because the guardian activates in its place, including the
    /// proposal that installs the replacement, and a removed activator has no power at all.
    function test_activator_role_lostKeyRecoveredThroughGuardian() public {
        bytes32 role = registry.ROLE_ACTIVATOR();
        address newActivator = makeAddr("newActivator");
        address lp = makeAddr("lp5");
        assertEq(registry.activator(), activator);

        vm.prank(safe);
        registry.removeRole(role); // the key is lost or stolen
        assertEq(registry.activator(), address(0));
        vm.prank(safe);
        registry.proposeRole(role, newActivator);
        skip(48 hours);
        vm.prank(activator);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector); // the removed key has no power
        registry.activateRole(role);
        vm.prank(guardian);
        registry.activateRole(role);
        assertEq(registry.activator(), newActivator);

        // the new key works, the old one does not
        vm.prank(safe);
        registry.proposeSettlement(lp);
        skip(48 hours);
        vm.prank(activator);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
        registry.activateSettlement(lp);
        vm.prank(newActivator);
        registry.activateSettlement(lp);
        assertTrue(registry.isSettlement(lp));

        // the guardian may veto the activator's installation like any other role proposal
        vm.prank(safe);
        registry.proposeRole(role, stranger);
        vm.prank(guardian);
        registry.cancelRoleProposal(role);
        skip(48 hours);
        vm.prank(newActivator);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.activateRole(role);
        assertEq(registry.activator(), newActivator, "vetoed");
    }

    // ------------------------------------------------------------ settlement destinations
    function test_settlement_add48h_removeNow() public {
        address lp = makeAddr("lp2");
        vm.prank(safe);
        registry.proposeSettlement(lp);
        assertFalse(registry.isSettlement(lp));
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateSettlement(lp);
        skip(48 hours);
        vm.prank(activator);
        registry.activateSettlement(lp);
        assertTrue(registry.isSettlement(lp));

        vm.prank(safe);
        registry.removeSettlement(lp);
        assertFalse(registry.isSettlement(lp));
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateSettlement(lp);
    }

    function test_settlement_onlySafe_noZero_noDuplicate() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeSettlement(stranger);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        registry.proposeSettlement(address(0));
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.AlreadySet.selector);
        registry.proposeSettlement(settlement);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.removeSettlement(settlement);
    }

    function test_settlement_removeWhilePendingDropsIt() public {
        address lp = makeAddr("lp3");
        vm.startPrank(safe);
        registry.proposeSettlement(lp);
        registry.removeSettlement(lp);
        vm.stopPrank();
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateSettlement(lp);
    }

    // ------------------------------------------------------------ caps: raise 48 h, lower now
    function test_caps_raiseNeeds48h() public {
        vm.prank(safe);
        registry.proposeCaps(DAILY_WITHDRAWAL_CAP * 2, OPERATOR_DAILY_SWEEP_CAP * 2);
        assertEq(registry.dailyWithdrawalCap(), DAILY_WITHDRAWAL_CAP);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateCaps();
        skip(48 hours);
        vm.prank(activator);
        registry.activateCaps();
        assertEq(registry.dailyWithdrawalCap(), DAILY_WITHDRAWAL_CAP * 2);
        assertEq(registry.operatorDailySweepCap(), OPERATOR_DAILY_SWEEP_CAP * 2);
        assertEq(registry.pendingDailyWithdrawalCap(), 0, "pending values cleared on activation");
        assertEq(registry.pendingOperatorDailySweepCap(), 0);
        assertEq(registry.capsActiveFrom(), 0);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateCaps();
    }

    function test_caps_lowerIsImmediate_raiseViaLowerRefused() public {
        vm.prank(safe);
        registry.lowerCaps(1, 2);
        assertEq(registry.dailyWithdrawalCap(), 1);
        assertEq(registry.operatorDailySweepCap(), 2);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.RaiseNeedsDelay.selector);
        registry.lowerCaps(3, 2);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.lowerCaps(0, 0);
    }

    // ------------------------------------------------------------ billing cap: raise 12 h, lower now (F41)
    /// F41 (2026-11-20): the billing cap is zero at deployment, raised after 12 hours (invoices settle
    /// once a day, so a day's volume that will exceed the cap is seen in time to raise it before the next
    /// settlement) under the guardian's veto, lowered at once.
    function test_billingCap_zeroAtDeployment_raise12h_lowerNow_veto() public {
        WhiteBeardRegistry fresh = new WhiteBeardRegistry(
            address(usdc),
            address(verifier),
            RP_ID_HASH,
            safe,
            guardian,
            operator,
            freezer,
            activator,
            deployer,
            DAILY_WITHDRAWAL_CAP,
            OPERATOR_DAILY_SWEEP_CAP,
            treasury,
            address(0),
            0,
            MIN_BACKING_BPS,
            BACKING_BPS
        );
        assertEq(fresh.dailyBillingCap(), 0, "no invoice can settle until the Safe has set a cap");
        assertEq(fresh.BILLING_CAP_RAISE_DELAY(), 12 hours);

        // raise: Safe proposes, nobody but the activator or the guardian applies, and only after 12 hours
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeBillingCap(DAILY_BILLING_CAP * 2);
        vm.prank(safe);
        vm.expectEmit(address(registry));
        emit WhiteBeardRegistry.BillingCapProposed(DAILY_BILLING_CAP * 2, uint64(block.timestamp + 12 hours));
        registry.proposeBillingCap(DAILY_BILLING_CAP * 2);
        assertEq(registry.dailyBillingCap(), DAILY_BILLING_CAP, "unchanged until activation");
        assertEq(registry.pendingDailyBillingCap(), DAILY_BILLING_CAP * 2);
        skip(12 hours - 1);
        vm.prank(activator);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        registry.activateBillingCap();
        skip(1);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NotActivator.selector);
        registry.activateBillingCap(); // the Safe never applies its own proposal
        vm.prank(activator);
        vm.expectEmit(address(registry));
        emit WhiteBeardRegistry.BillingCapChanged(DAILY_BILLING_CAP * 2);
        registry.activateBillingCap();
        assertEq(registry.dailyBillingCap(), DAILY_BILLING_CAP * 2);
        assertEq(registry.pendingDailyBillingCap(), 0);
        assertEq(registry.billingCapActiveFrom(), 0);
        vm.prank(activator);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.activateBillingCap();

        // lower: at once, Safe only, never a raise, and it drops a pending raise (an emergency is not undone)
        vm.prank(safe);
        registry.proposeBillingCap(DAILY_BILLING_CAP * 10);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.lowerBillingCap(1);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.RaiseNeedsDelay.selector);
        registry.lowerBillingCap(DAILY_BILLING_CAP * 2 + 1);
        vm.prank(safe);
        vm.expectEmit(address(registry));
        emit WhiteBeardRegistry.BillingCapProposalCancelled();
        registry.lowerBillingCap(DAILY_BILLING_CAP / 2);
        assertEq(registry.dailyBillingCap(), DAILY_BILLING_CAP / 2);
        skip(12 hours);
        vm.prank(activator);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.activateBillingCap();

        // veto: the guardian cancels a pending raise; the Safe may withdraw its own; nobody else
        vm.prank(safe);
        registry.proposeBillingCap(DAILY_BILLING_CAP * 10);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.cancelBillingCapProposal();
        vm.prank(guardian);
        registry.cancelBillingCapProposal();
        assertEq(registry.billingCapActiveFrom(), 0);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.cancelBillingCapProposal();
        vm.prank(safe);
        registry.proposeBillingCap(DAILY_BILLING_CAP * 10);
        vm.prank(safe);
        registry.cancelBillingCapProposal();
        skip(12 hours);
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.activateBillingCap();
        assertEq(registry.dailyBillingCap(), DAILY_BILLING_CAP / 2, "the vetoed raises never landed");

        // the window is charged by client contracts only
        vm.prank(billing);
        vm.expectRevert(WhiteBeardRegistry.NotClient.selector);
        registry.consumeBillingAllowance(1);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NotClient.selector);
        registry.consumeBillingAllowance(1);
        assertEq(registry.billedInWindow(address(quant)), 0);
    }

    // ------------------------------------------------------------ pause
    function test_pause_safeOrGuardian_unpauseSafeOnly() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.pause();

        vm.prank(guardian);
        registry.pause();
        assertTrue(registry.paused());

        vm.prank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.unpause();

        vm.prank(safe);
        registry.unpause();
        assertFalse(registry.paused());

        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NotPaused.selector);
        registry.unpause();

        vm.prank(safe);
        registry.pause();
        assertTrue(registry.paused());
    }

    // ------------------------------------------------------------ operator sweep allowance
    function test_consumeAllowance_onlyClientContracts() public {
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotClient.selector);
        registry.consumeOperatorSweepAllowance(1);
    }

    function test_consumeAllowance_rollingWindow() public {
        vm.startPrank(address(quant));
        registry.consumeOperatorSweepAllowance(OPERATOR_DAILY_SWEEP_CAP);
        vm.expectRevert(WhiteBeardRegistry.OperatorSweepCapExceeded.selector);
        registry.consumeOperatorSweepAllowance(1);
        skip(24 hours - 1);
        vm.expectRevert(WhiteBeardRegistry.OperatorSweepCapExceeded.selector);
        registry.consumeOperatorSweepAllowance(1);
        skip(1);
        registry.consumeOperatorSweepAllowance(OPERATOR_DAILY_SWEEP_CAP);
        vm.stopPrank();
        assertEq(registry.sweptInWindow(), OPERATOR_DAILY_SWEEP_CAP);
    }

    // ------------------------------------------------------------ sweepMany
    /// F4 (2026-10-10): an emergency lowering is not undone by a raise proposed before the emergency.
    function test_caps_lowerDropsPendingRaise() public {
        vm.prank(safe);
        registry.proposeCaps(50_000e6, 500_000e6);
        vm.prank(safe);
        registry.lowerCaps(1_000e6, 10_000e6);
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateCaps();
        assertEq(registry.dailyWithdrawalCap(), 1_000e6, "the lowered cap stands");
        assertEq(registry.capsActiveFrom(), 0);
    }

    function test_caps_cancelProposal_safeOnly() public {
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.cancelCapsProposal();
        vm.prank(safe);
        registry.proposeCaps(50_000e6, 500_000e6);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.cancelCapsProposal();
        vm.prank(safe);
        registry.cancelCapsProposal();
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateCaps();
        assertEq(registry.dailyWithdrawalCap(), DAILY_WITHDRAWAL_CAP, "unchanged");
    }

    /// F4: removing the operator in an incident also drops a key proposed before it (5b).
    function test_roles_removeDropsPendingProposal() public {
        bytes32 role = registry.ROLE_OPERATOR();
        vm.prank(safe);
        registry.proposeRole(role, stranger);
        vm.prank(safe);
        registry.removeRole(role);
        assertEq(registry.operator(), address(0));
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateRole(role);
        assertEq(registry.operator(), address(0), "the pre-incident key never installs itself");
    }

    /// F7: a typo in the batch fails before anything is called.
    function test_sweepMany_rejectsNonClientEntries() public {
        address[] memory qs = new address[](1);
        uint256[] memory as_ = new uint256[](1);
        qs[0] = stranger;
        as_[0] = 1;
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotClient.selector);
        registry.sweepMany(qs, as_, settlement);
    }

    // ------------------------------------------------------------ the guardian's veto (P2, P3; 2026-10-15)
    /// A compromised admin Safe proposes everything it would need to steal; the guardian cancels each
    /// one before it activates, including the Safe's own replacement and the guardian's own replacement.
    function test_guardian_vetoesEveryPendingProposal() public {
        FactoryV2Mock f2 = new FactoryV2Mock(address(registry));
        bytes32 opRole = registry.ROLE_OPERATOR();
        bytes32 gRole = registry.ROLE_GUARDIAN();
        vm.startPrank(safe);
        registry.proposeSafe(stranger);
        registry.proposeRole(opRole, stranger);
        registry.proposeRole(gRole, stranger);
        registry.proposeSettlement(stranger);
        registry.proposeCaps(1_000_000e6, 10_000_000e6);
        registry.proposeFactory(address(f2));
        registry.proposeMinBackingBps(0);
        vm.stopPrank();

        vm.startPrank(guardian);
        registry.cancelSafeProposal();
        registry.cancelRoleProposal(opRole);
        registry.cancelRoleProposal(gRole);
        registry.cancelSettlementProposal(stranger);
        registry.cancelCapsProposal();
        registry.cancelFactoryProposal();
        registry.cancelMinBackingBpsProposal();
        vm.stopPrank();

        skip(8 days);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotPendingSafe.selector);
        registry.acceptSafe();
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateRole(opRole);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateRole(gRole);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateSettlement(stranger);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateCaps();
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateFactory();
        assertEq(registry.safe(), safe);
        assertEq(registry.operator(), operator);
        assertEq(registry.guardian(), guardian, "the guardian vetoed its own replacement");
        assertFalse(registry.isSettlement(stranger));
        assertEq(registry.dailyWithdrawalCap(), DAILY_WITHDRAWAL_CAP);
        assertFalse(registry.isFactory(address(f2)));
        assertEq(registry.minBackingBps(), 5_000, "a hostile Safe cannot lower the promised floor");
        assertEq(registry.backingBps(), 5_000);
    }

    /// The veto is stop-only: the guardian can neither propose, activate, remove nor touch active settings.
    function test_guardian_cannotProposeActivateOrRemove() public {
        bytes32 opRole = registry.ROLE_OPERATOR();
        vm.startPrank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeSafe(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeRole(opRole, stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.removeRole(opRole);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeSettlement(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.removeSettlement(settlement);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeCaps(1, 1);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.lowerCaps(1, 1);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeFactory(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.unpause();
        // nothing pending: the cancels report so rather than silently succeeding
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.cancelSafeProposal();
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        registry.cancelSettlementProposal(settlement);
        vm.stopPrank();
        assertTrue(registry.isSettlement(settlement), "an active destination is not a proposal");
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.cancelCapsProposal();
    }

    // ------------------------------------------------------------ fee roles, split and payees
    function test_constructor_feeArguments() public {
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        this.deployRegistryFee(address(0), address(0), 0);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector); // the admin Safe never receives funds (F37)
        this.deployRegistryFee(safe, address(0), 0);
        vm.expectRevert(WhiteBeardRegistry.BpsTooHigh.selector);
        this.deployRegistryFee(treasury, address(1), 10_001);
        vm.expectRevert(WhiteBeardRegistry.DividendUnset.selector);
        this.deployRegistryFee(treasury, address(0), 1);
        WhiteBeardRegistry r = this.deployRegistryFee(treasury, address(1), 2_500);
        (address b, address t, address d, address ds, uint256 bps) = r.feeRoles();
        assertEq(b, address(0));
        assertEq(t, treasury);
        assertEq(d, address(1));
        assertEq(ds, address(0));
        assertEq(bps, 2_500);
    }

    function test_feeRoles_install48h_veto_removeNow_treasuryNeverZeroNorSafe() public {
        bytes32 bRole = registry.ROLE_BILLING();
        bytes32 tRole = registry.ROLE_TREASURY();
        bytes32 dRole = registry.ROLE_DISTRIBUTOR();
        address newBilling = makeAddr("newBilling");
        vm.prank(safe);
        registry.proposeRole(bRole, newBilling);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateRole(bRole);
        skip(48 hours);
        vm.prank(activator);
        registry.activateRole(bRole);
        assertEq(registry.billing(), newBilling);
        // the guardian vetoes a treasury change
        vm.prank(safe);
        registry.proposeRole(tRole, stranger);
        vm.prank(guardian);
        registry.cancelRoleProposal(tRole);
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateRole(tRole);
        assertEq(registry.treasury(), treasury);
        // the treasury is replaced, never removed, never the admin Safe
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        registry.removeRole(tRole);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector); // refused at the proposal since F37
        registry.proposeRole(tRole, safe);
        // billing and distributor removed at once
        vm.startPrank(safe);
        registry.removeRole(bRole);
        registry.removeRole(dRole);
        vm.stopPrank();
        assertEq(registry.billing(), address(0));
        assertEq(registry.distributor(), address(0));
    }

    function test_dividendBps_48h_veto_bounded() public {
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposeDividendBps(1);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.BpsTooHigh.selector);
        registry.proposeDividendBps(10_001);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateDividendBps();
        vm.prank(safe);
        registry.proposeDividendBps(1_000);
        skip(48 hours - 1);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateDividendBps();
        skip(1);
        vm.prank(activator);
        registry.activateDividendBps();
        assertEq(registry.dividendBps(), 1_000);
        vm.prank(safe);
        registry.proposeDividendBps(10_000);
        vm.prank(guardian);
        registry.cancelDividendBpsProposal();
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateDividendBps();
        assertEq(registry.dividendBps(), 1_000, "vetoed");
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.cancelDividendBpsProposal();
    }

    function test_payees_add48h_veto_removeNow() public {
        address p2 = makeAddr("shareholder2");
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.proposePayee(p2);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.ZeroAddress.selector);
        registry.proposePayee(address(0));
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.AlreadySet.selector);
        registry.proposePayee(payee);
        vm.prank(safe);
        registry.proposePayee(p2);
        skip(48 hours - 1);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activatePayee(p2);
        skip(1);
        vm.prank(activator);
        registry.activatePayee(p2);
        assertTrue(registry.isPayee(p2));
        vm.prank(safe);
        registry.proposePayee(stranger);
        vm.prank(guardian);
        registry.cancelPayeeProposal(stranger);
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activatePayee(stranger);
        assertFalse(registry.isPayee(stranger));
        vm.prank(guardian);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.removePayee(p2);
        vm.prank(safe);
        registry.removePayee(p2);
        assertFalse(registry.isPayee(p2));
    }

    // ------------------------------------------------------------ backing: the floor (48 h, veto) and the dial (now)
    /// F31 (2026-11-12): a per-client dial, by client id; the floor stays global and overrules it from below.
    function test_backing_perClientDial_floorStaysGlobal() public {
        bytes32 a = keccak256("client-a");
        bytes32 b = keccak256("client-b");
        assertEq(registry.backingBpsOf(a), 5_000, "no override: the global dial");
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.setClientBackingBps(a, 10_000);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.BpsTooHigh.selector);
        registry.setClientBackingBps(a, 10_001);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.BelowFloor.selector);
        registry.setClientBackingBps(a, 4_999);
        vm.expectEmit(true, true, true, true);
        emit WhiteBeardRegistry.ClientBackingBpsChanged(a, 6_000);
        vm.prank(safe);
        registry.setClientBackingBps(a, 6_000);
        assertEq(registry.clientBackingBps(a), 6_000);
        assertEq(registry.backingBpsOf(a), 6_000, "the client's own dial");
        assertEq(registry.backingBpsOf(b), 5_000, "another client still follows the global dial");
        // the global dial moves the default client, never the override client
        vm.prank(safe);
        registry.setBackingBps(8_000);
        assertEq(registry.backingBpsOf(b), 8_000);
        assertEq(registry.backingBpsOf(a), 6_000);
        // a higher floor overrules the stored value from below, without touching it
        vm.prank(safe);
        registry.raiseMinBackingBps(7_000);
        assertEq(registry.clientBackingBps(a), 6_000, "stored value remembered");
        assertEq(registry.backingBpsOf(a), 7_000, "the floor in force");
        assertEq(registry.backingBpsOf(b), 8_000, "the global dial was already above");
        // the floor comes back down: the agreed value returns on its own
        vm.prank(safe);
        registry.proposeMinBackingBps(5_000);
        skip(48 hours);
        vm.prank(activator);
        registry.activateMinBackingBps();
        assertEq(registry.backingBpsOf(a), 6_000);
        // 100 percent for a client who asks for it; zero clears the override
        vm.prank(safe);
        registry.setClientBackingBps(a, 10_000);
        assertEq(registry.backingBpsOf(a), 10_000);
        vm.expectEmit(true, true, true, true);
        emit WhiteBeardRegistry.ClientBackingBpsChanged(a, 0);
        vm.prank(safe);
        registry.setClientBackingBps(a, 0);
        assertEq(registry.clientBackingBps(a), 0);
        assertEq(registry.backingBpsOf(a), 8_000, "back on the global dial");
    }

    function test_backing_floorWaitsAndIsVetoable_dialMovesNowWithinFloor() public {
        assertEq(registry.minBackingBps(), 5_000, "launch floor");
        assertEq(registry.backingBps(), 5_000, "launch dial");
        // the dial: the Safe moves it at once, anywhere at or above the floor
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.NotSafe.selector);
        registry.setBackingBps(6_000);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.BpsTooHigh.selector);
        registry.setBackingBps(10_001);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.BelowFloor.selector);
        registry.setBackingBps(4_999);
        vm.prank(safe);
        registry.setBackingBps(6_000);
        assertEq(registry.backingBps(), 6_000);
        vm.prank(safe);
        registry.setBackingBps(5_000); // back down to the floor, still at once
        assertEq(registry.backingBps(), 5_000);
        // the floor: lowering waits 48 hours
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.BpsTooHigh.selector);
        registry.proposeMinBackingBps(10_001);
        vm.prank(safe);
        registry.proposeMinBackingBps(3_000);
        assertEq(registry.minBackingBps(), 5_000, "unchanged until activated");
        skip(48 hours - 1);
        vm.expectRevert(WhiteBeardRegistry.TooEarly.selector);
        vm.prank(activator);
        registry.activateMinBackingBps();
        skip(1);
        vm.prank(activator);
        registry.activateMinBackingBps();
        assertEq(registry.minBackingBps(), 3_000);
        assertEq(registry.backingBps(), 5_000, "the dial does not move when the floor drops");
        vm.prank(safe);
        registry.setBackingBps(3_000); // now allowed
        // raising the floor is immediate and lifts the dial onto it
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.LowerNeedsDelay.selector);
        registry.raiseMinBackingBps(2_000);
        vm.prank(safe);
        registry.raiseMinBackingBps(7_000);
        assertEq(registry.minBackingBps(), 7_000);
        assertEq(registry.backingBps(), 7_000, "a floor above the dial lifts the dial");
        // the guardian vetoes a lowering; a raise drops a pending lowering
        vm.prank(safe);
        registry.proposeMinBackingBps(1_000);
        vm.prank(guardian);
        registry.cancelMinBackingBpsProposal();
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateMinBackingBps();
        assertEq(registry.minBackingBps(), 7_000, "vetoed");
        vm.prank(safe);
        registry.proposeMinBackingBps(1_000);
        vm.prank(safe);
        registry.raiseMinBackingBps(8_000);
        skip(48 hours);
        vm.expectRevert(WhiteBeardRegistry.NothingPending.selector);
        vm.prank(activator);
        registry.activateMinBackingBps();
        assertEq(registry.minBackingBps(), 8_000, "the raise dropped the pending lowering");
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSafeOrGuardian.selector);
        registry.cancelMinBackingBpsProposal();
        // an activated lower floor never lowers the dial; an activated higher floor lifts it
        vm.prank(safe);
        registry.proposeMinBackingBps(9_000);
        skip(48 hours);
        vm.prank(activator);
        registry.activateMinBackingBps();
        assertEq(registry.backingBps(), 9_000, "lifted onto the new floor");
    }

    function test_constructor_backingArguments() public {
        vm.expectRevert(WhiteBeardRegistry.BpsTooHigh.selector);
        this.deployRegistryBacking(5_000, 10_001);
        vm.expectRevert(WhiteBeardRegistry.BelowFloor.selector);
        this.deployRegistryBacking(6_000, 5_000);
        WhiteBeardRegistry r = this.deployRegistryBacking(10_000, 10_000);
        assertEq(r.minBackingBps(), 10_000);
        assertEq(r.backingBps(), 10_000);
    }

    function deployRegistryBacking(uint256 min_, uint256 dial_) external returns (WhiteBeardRegistry) {
        return new WhiteBeardRegistry(
            address(usdc),
            address(verifier),
            RP_ID_HASH,
            safe,
            guardian,
            operator,
            freezer,
            activator,
            deployer,
            1,
            1,
            treasury,
            address(0),
            0,
            min_,
            dial_
        );
    }

    function test_sweepMany_onlySafeOrOperator_lengths() public {
        address[] memory qs = new address[](1);
        uint256[] memory as_ = new uint256[](2);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotSweeper.selector);
        registry.sweepMany(qs, as_, settlement);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardRegistry.LengthMismatch.selector);
        registry.sweepMany(qs, as_, settlement);
    }

    function test_currentSweeper_zeroOutsideBatch() public view {
        assertEq(registry.currentSweeper(), address(0));
    }

    // ------------------------------------------------------------ F37: the Safe holds no other role

    function deployRegistryRoles(address guardian_, address activator_, address deployer_)
        external
        returns (WhiteBeardRegistry)
    {
        return new WhiteBeardRegistry(
            address(usdc),
            address(verifier),
            RP_ID_HASH,
            safe,
            guardian_,
            operator,
            freezer,
            activator_,
            deployer_,
            1,
            1,
            treasury,
            address(0),
            0,
            5_000,
            5_000
        );
    }

    /// F37. The two-key rule (the Safe proposes, the activator or the guardian applies, the guardian vetoes) held
    /// only as long as nobody made the Safe its own activator or guardian; nothing refused it, and the treasury was
    /// the one role that did. Now the Safe can be given no role, no settlement slot and no payee slot, at the
    /// proposal and again at the activation (the Safe may have changed in between), and an address that holds any
    /// of those cannot become the Safe, at the proposal and again at acceptance.
    function test_F37_safeHoldsNoOtherRole_neverDestination_proposedSafeHoldsNone() public {
        // constructor
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
        this.deployRegistryRoles(safe, activator, deployer);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
        this.deployRegistryRoles(guardian, safe, deployer);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
        this.deployRegistryRoles(guardian, activator, safe);
        // proposals of the Safe's own address
        bytes32[4] memory roles_ =
            [registry.ROLE_ACTIVATOR(), registry.ROLE_GUARDIAN(), registry.ROLE_OPERATOR(), registry.ROLE_DEPLOYER()];
        for (uint256 i = 0; i < roles_.length; i++) {
            vm.prank(safe);
            vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
            registry.proposeRole(roles_[i], safe);
        }
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
        registry.proposeSettlement(safe);
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
        registry.proposePayee(safe);
        // a proposed Safe that already holds something is refused
        address[4] memory holders = [guardian, activator, treasury, settlement];
        for (uint256 i = 0; i < holders.length; i++) {
            vm.prank(safe);
            vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
            registry.proposeSafe(holders[i]);
        }
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
        registry.proposeSafe(payee);
        // the slow route: propose an address as the next Safe, then give it a role before it accepts
        address next = makeAddr("nextSafe");
        bytes32 fRole = registry.ROLE_FREEZER();
        vm.prank(safe);
        registry.proposeSafe(next);
        vm.prank(safe);
        registry.proposeRole(fRole, next);
        skip(48 hours);
        vm.prank(activator);
        registry.activateRole(fRole);
        skip(5 days);
        vm.prank(next);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector); // it became the freezer meanwhile
        registry.acceptSafe();
        // the other order: a pending role whose holder becomes the Safe before activation
        address next2 = makeAddr("nextSafe2");
        bytes32 aRole = registry.ROLE_ACTIVATOR();
        vm.prank(safe);
        registry.proposeRole(aRole, next2);
        vm.prank(safe);
        registry.proposeSafe(next2); // allowed: a pending role is not held yet
        skip(7 days);
        vm.prank(next2);
        registry.acceptSafe();
        assertEq(registry.safe(), next2);
        vm.prank(activator);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector); // it is the Safe now; the matured proposal cannot land
        registry.activateRole(aRole);
        // the pending settlement route, same rule
        address lp = makeAddr("lp-f37");
        vm.prank(next2);
        registry.proposeSettlement(lp);
        vm.prank(next2);
        registry.proposeSafe(lp);
        skip(7 days);
        vm.prank(lp);
        registry.acceptSafe();
        vm.prank(activator);
        vm.expectRevert(WhiteBeardRegistry.IsSafe.selector);
        registry.activateSettlement(lp);
    }
}

