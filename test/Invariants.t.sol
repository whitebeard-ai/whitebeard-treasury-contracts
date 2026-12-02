// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";
import {Test} from "forge-std/Test.sol";
import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {WhiteBeard} from "../src/WhiteBeard.sol";
import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";
import {WhiteBeardPayoutVault} from "../src/WhiteBeardPayoutVault.sol";
import {WhiteBeardDividend} from "../src/WhiteBeardDividend.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";

/// @dev Drives one client contract with every party acting at random, then checks the properties
///      of SPEC.md section 1: USDC leaves only to the registered address or a settlement address,
///      WhiteBeard never takes more than the client deposited, the client never takes backing.
contract ClientHandler is Test {
    BaseTestExposed internal t;
    WhiteBeard internal q;
    MockUSDC internal usdc;

    uint256 public ghostMinted;
    uint256 public ghostToClient;
    uint256 public ghostToSettlement;
    uint256 public ghostToTreasury;
    uint256 public ghostToDividend;
    uint256 public ghostTopUps;
    uint256 public ghostDepositedTotal;
    uint256 public ghostSweptTotal;
    uint256 public ghostInstructions;

    constructor(BaseTestExposed t_) {
        t = t_;
        q = t_.quantX();
        usdc = t_.usdcX();
    }

    function fund(uint256 amount) external {
        amount = bound(amount, 0, 1_000_000e6);
        usdc.mint(address(q), amount);
        ghostMinted += amount;
    }

    function recordDeposit(uint256 amount) external {
        amount = bound(amount, 1, 1_000_000e6);
        uint256 n = q.nonce();
        uint256 e = block.timestamp + 1 hours;
        WebAuthn.WebAuthnAuth memory a =
            t.assertX(q.hashTypedData(keccak256(abi.encode(q.RECORD_DEPOSIT_TYPEHASH(), amount, n, e))));
        try q.recordDeposit(amount, n, e, a) {
            ghostDepositedTotal += amount;
            ghostInstructions++;
        } catch {}
    }

    function recordWithdrawal(uint256 amount) external {
        amount = bound(amount, 1, 1_000_000e6);
        uint256 n = q.nonce();
        uint256 e = block.timestamp + 1 hours;
        bytes32 d = q.hashTypedData(keccak256(abi.encode(q.RECORD_WITHDRAWAL_TYPEHASH(), amount, bytes32(0), n, e)));
        WebAuthn.WebAuthnAuth memory a = t.assertX(d);
        bytes memory c = t.coSignX(d);
        try q.recordWithdrawalToWallet(amount, bytes32(0), n, e, a, c) {
            ghostInstructions++;
        } catch {}
    }

    function exit(uint256 amount, bool bySafe) external {
        amount = bound(amount, 1, 1_000_000e6);
        uint256 n = q.nonce();
        uint256 e = block.timestamp + 1 hours;
        bytes32 d = q.hashTypedData(keccak256(abi.encode(q.EXIT_TYPEHASH(), amount, n, e)));
        WebAuthn.WebAuthnAuth memory a = t.assertX(d);
        bytes memory c = bySafe ? bytes("") : t.coSignX(d);
        if (bySafe) vm.prank(t.safeX());
        try q.exit(amount, n, e, a, c) {
            ghostToClient += amount;
            ghostInstructions++;
        } catch {}
    }

    function sweep(uint256 amount, bool bySafe) external {
        amount = bound(amount, 1, 1_000_000e6);
        vm.prank(bySafe ? t.safeX() : t.operatorX());
        try q.sweep(amount, t.settlementX()) {
            ghostToSettlement += amount;
            ghostSweptTotal += amount;
        } catch {}
    }

    function vaultTopUp(uint256 amount) external {
        amount = bound(amount, 1, 100_000e6);
        usdc.mint(address(t.vaultX()), amount);
        uint256 depositedBefore = q.deposited();
        vm.prank(t.operatorX());
        try t.vaultX().topUp(address(q), amount) {
            ghostTopUps += amount;
            ghostDepositedTotal += q.deposited() - depositedBefore; // WhiteBeard's money becomes backing
        } catch {}
    }

    function vaultTopUpMany(uint256 amount) external {
        amount = bound(amount, 1, 100_000e6);
        usdc.mint(address(t.vaultX()), amount);
        address[] memory cs = new address[](1);
        uint256[] memory as_ = new uint256[](1);
        cs[0] = address(q);
        as_[0] = amount;
        uint256 depositedBefore = q.deposited();
        vm.prank(t.operatorX());
        try t.vaultX().topUpMany(cs, as_) {
            ghostTopUps += amount;
            ghostDepositedTotal += q.deposited() - depositedBefore;
        } catch {}
    }

    function reverseDeposit(uint256 amount, bool bySafe) external {
        amount = bound(amount, 1, 1_000_000e6);
        vm.prank(bySafe ? t.safeX() : t.operatorX()); // the operator's attempt must always fail (F6)
        try q.reverseDeposit(amount) {} catch {}
    }

    function registerAddress() external {
        uint256 n = q.nonce();
        uint256 e = block.timestamp + 1 hours;
        address to = t.clientWalletX();
        WebAuthn.WebAuthnAuth memory a =
            t.assertX(q.hashTypedData(keccak256(abi.encode(q.CHANGE_ADDRESS_TYPEHASH(), to, n, e))));
        try q.changeWithdrawalAddress(to, n, e, a) {
            ghostInstructions++;
        } catch {}
    }

    function toggleFreezes(uint8 which) external {
        which = uint8(bound(which, 0, 5));
        if (which == 0) {
            vm.prank(t.operatorX());
            q.clientFreeze();
        } else if (which == 1) {
            vm.prank(t.safeX());
            q.clearClientFreeze();
        } else if (which == 2) {
            vm.prank(t.guardianX());
            q.adminFreeze();
        } else if (which == 3) {
            vm.prank(t.safeX());
            q.clearAdminFreeze();
        } else if (which == 4) {
            vm.prank(t.guardianX());
            t.registryX().pause();
        } else {
            vm.prank(t.safeX());
            try t.registryX().unpause() {} catch {}
        }
    }

    function warp(uint256 secs) external {
        secs = bound(secs, 1, 3 days);
        vm.warp(block.timestamp + secs);
    }

    function settleInvoice(uint256 amount) external {
        amount = bound(amount, 1, 1_000_000e6);
        uint256 bps = t.registryX().dividendBps();
        uint256 toDividend = (amount * bps) / 10_000;
        vm.prank(t.billingX());
        try q.settleInvoice("INV", 0, 0, amount) {
            ghostToDividend += toDividend;
            ghostToTreasury += amount - toDividend;
        } catch {}
    }

    function requestForcedExit() external {
        uint256 n = q.nonce();
        uint256 e = block.timestamp + 1 hours;
        WebAuthn.WebAuthnAuth memory a =
            t.assertX(q.hashTypedData(keccak256(abi.encode(q.REQUEST_FORCED_EXIT_TYPEHASH(), n, e))));
        try q.requestForcedExit(n, e, a) {
            ghostInstructions++;
        } catch {}
    }

    function executeForcedExit(uint256 secs) external {
        secs = bound(secs, 0, 31 days);
        vm.warp(block.timestamp + secs);
        uint256 before = usdc.balanceOf(address(q));
        vm.prank(t.strangerX());
        try q.executeForcedExit() {
            ghostToClient += before;
        } catch {}
    }

    /// @dev A stranger tries everything that takes USDC out.
    function strangerTries(uint256 amount) external {
        amount = bound(amount, 1, 1_000_000e6);
        address s = t.strangerX();
        vm.startPrank(s);
        try q.sweep(amount, s) {} catch {}
        try q.sweep(amount, t.settlementX()) {} catch {}
        try q.reverseDeposit(amount) {} catch {}
        try q.rescueToken(address(usdc)) {} catch {}
        try q.clearClientFreeze() {} catch {}
        try q.clearAdminFreeze() {} catch {}
        try q.recoverClientKey(1, 1) {} catch {}
        try q.migrate(s) {} catch {}
        try q.receiveMigration(1, 1, address(1)) {} catch {}
        try t.vaultX().withdraw(amount, s) {} catch {}
        try t.vaultX().topUp(address(q), amount) {} catch {}
        try q.settleInvoice("X", 0, 0, amount) {} catch {}
        try t.dividendPoolX().disburse(s, amount) {} catch {}
        try t.dividendPoolX().withdraw(amount) {} catch {}
        vm.stopPrank();
    }
}

/// @dev Exposes the fixture's helpers to the handler.
contract BaseTestExposed is BaseTest {
    function quantX() external view returns (WhiteBeard) {
        return quant;
    }

    function billingX() external view returns (address) {
        return billing;
    }

    function treasuryX() external view returns (address) {
        return treasury;
    }

    function dividendPoolX() external view returns (WhiteBeardDividend) {
        return dividendPool;
    }

    function usdcX() external view returns (MockUSDC) {
        return usdc;
    }

    function vaultX() external view returns (WhiteBeardPayoutVault) {
        return vault;
    }

    function registryX() external view returns (WhiteBeardRegistry) {
        return registry;
    }

    function safeX() external view returns (address) {
        return safe;
    }

    function operatorX() external view returns (address) {
        return operator;
    }

    function guardianX() external view returns (address) {
        return guardian;
    }

    function settlementX() external view returns (address) {
        return settlement;
    }

    function strangerX() external view returns (address) {
        return stranger;
    }

    function clientWalletX() external view returns (address) {
        return clientWallet;
    }

    function assertX(bytes32 digest) external view returns (WebAuthn.WebAuthnAuth memory) {
        return _assert(clientKey, digest);
    }

    function coSignX(bytes32 digest) external view returns (bytes memory) {
        return _coSign(digest);
    }
}

contract ClientInvariants is BaseTestExposed {
    ClientHandler internal h;

    function setUp() public override {
        super.setUp();
        h = new ClientHandler(this);
        targetContract(address(h));
    }

    /// Every unit of USDC that left the contract went to the registered address, a settlement address, the
    /// treasury Safe or the dividend pool. Never to a stranger, never to the admin Safe.
    function invariant_usdcOnlyLeavesToAllowedDestinations() public view {
        assertEq(usdc.balanceOf(stranger), 0);
        assertEq(usdc.balanceOf(safe), 0);
        assertEq(
            usdc.balanceOf(address(quant)),
            h.ghostMinted() + h.ghostTopUps() - h.ghostToClient() - h.ghostToSettlement() - h.ghostToTreasury()
                - h.ghostToDividend()
        );
        assertEq(usdc.balanceOf(clientWallet), h.ghostToClient());
        assertEq(usdc.balanceOf(settlement), h.ghostToSettlement());
        assertEq(usdc.balanceOf(treasury), h.ghostToTreasury());
        assertEq(usdc.balanceOf(address(dividendPool)), h.ghostToDividend());
    }

    /// WhiteBeard never took more than the client ever deposited.
    function invariant_sweptNeverExceedsDeposited() public view {
        assertLe(h.ghostSweptTotal(), h.ghostDepositedTotal());
        assertLe(quant.swept(), quant.deposited() + quant.owed());
    }

    /// The derived figures agree.
    function invariant_accountingIdentities() public view {
        uint256 b = quant.balance();
        uint256 bk = quant.backing();
        assertEq(quant.free(), b > bk ? b - bk : 0);
        assertEq(bk, quant.deposited() > quant.swept() ? quant.deposited() - quant.swept() : 0);
        assertEq(quant.owed(), quant.swept() > quant.deposited() ? quant.swept() - quant.deposited() : 0);
        assertTrue(bk == 0 || quant.owed() == 0);
    }

    /// One nonce per accepted client instruction.
    function invariant_nonceCountsInstructions() public view {
        assertEq(quant.nonce(), h.ghostInstructions());
    }

    /// The automated keys stay inside their windows.
    function invariant_capsHold() public view {
        assertLe(registry.sweptInWindow(), registry.operatorDailySweepCap());
        assertLe(quant.withdrawnInWindow(), registry.dailyWithdrawalCap());
        assertLe(registry.billedInWindow(address(quant)), registry.dailyBillingCap());
    }

    /// The settings that decide where money can go never changed: nobody but the Safe can, and it never acted.
    function invariant_registryUntouched() public view {
        assertEq(registry.safe(), safe);
        assertEq(registry.operator(), operator);
        assertTrue(registry.isSettlement(settlement));
        assertFalse(registry.isSettlement(stranger));
        assertEq(quant.clientKeyX(), clientKeyX);
    }
}
