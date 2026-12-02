// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {ISafe, ISafeProxyFactory} from "./SafeFork.t.sol";
import {WhiteBeardWallet} from "../../legacy/WhiteBeardWallet.sol";

/// @dev The live `WhiteBeardOwner` on Base (Ownable2Step + AccessControl), the surface the hand-over touches.
interface ILegacyOwner {
    function owner() external view returns (address);
    function pendingOwner() external view returns (address);
    function transferOwnership(address newOwner) external;
    function acceptOwnership() external;
    function grantBillingRole(address account) external;
    function revokeBillingRole(address account) external;
    function hasRole(bytes32 role, address account) external view returns (bool);
    function grantRole(bytes32 role, address account) external;
    function renounceRole(bytes32 role, address account) external;
    function BILLING_ROLE() external view returns (bytes32);
    function DEFAULT_ADMIN_ROLE() external view returns (bytes32);
    function whiteBeardDividendAddress() external view returns (address);
    function whiteBeardDividendBps() external view returns (uint256);
}

/// @title Rehearsal of the legacy ownership hand-over ("Phase 3" of the deployment plan)
/// @dev Before the contracts in `src/` are deployed, the three Safes (admin, guardian, treasury) are created and
///      the ownership of the legacy `WhiteBeardOwner` on Base moves from its EOA to the admin Safe, together with
///      the billing role. This test runs those transactions in their order on the pinned Base mainnet fork, with
///      the real Safe v1.5.0 proxy factory and the live `WhiteBeardOwner`, and checks every postcondition.
///      Nothing from the new stack is deployed: the registry and the factory come in a later phase. Test signer
///      keys stand in for the Safe owners' devices and a test address for each server-side signing key; the
///      calldata is what the hand-over sends.
///      Needs BASE_RPC_URL; skipped otherwise:
///        BASE_RPC_URL=<Base RPC> forge test --match-path test/fork/Phase3Rehearsal.t.sol -vv
///      Optional: LEGACY_BILLING_KEY=<the invoice service's current address> to rehearse its revocation.
contract Phase3RehearsalTest is Test {
    uint256 internal constant PINNED_BLOCK = 52_269_000;
    address internal constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    address internal constant SAFE_PROXY_FACTORY = 0x14F2982D601c9458F93bd70B218933A6f8165e7b;
    address internal constant SAFE_L2_SINGLETON = 0xEdd160fEBBD92E350D4D398fb636302fccd67C7e;
    address internal constant SAFE_FALLBACK_HANDLER = 0x3EfCBb83A4A7AfcB4F68D501E2c2203a38be77f4;
    address internal constant WHITEBEARD_OWNER = 0xa8C6A0983A5d9Cf1909BfA8134db1e3E210aFe41;
    address internal constant WHITEBEARD_OWNER_EOA = 0xB59008F5bEA46D798032976B19250A54AE20621D;

    // Test fixtures: an admin Safe 3-of-5, a guardian Safe 2-of-3 and a treasury Safe 2-of-3. The production Safes'
    // compositions are not part of this repository. The test relies only on two properties of the fixtures: every
    // signer key is a different address, so the three owner sets are pairwise disjoint, and the admin Safe's quorum
    // takes more than two signatures, so the two-signature checks below are refused.
    uint256[5] internal adminKeys = [uint256(0xA1), 0xA2, 0xA3, 0xA4, 0xA5];
    uint256[3] internal guardianKeys = [uint256(0x61), 0x62, 0x63];
    uint256[3] internal treasuryKeys = [uint256(0x71), 0x72, 0x73];
    uint256 internal constant ADMIN_THRESHOLD = 3;
    uint256 internal constant GUARDIAN_THRESHOLD = 2;
    uint256 internal constant TREASURY_THRESHOLD = 2;

    // Stand-ins for the server-side signing keys (created in this phase; only the billing key acts before the
    // new stack is deployed).
    address internal newBilling = makeAddr("new-billing");
    address internal newDistributor = makeAddr("new-distributor");

    ILegacyOwner internal legacy = ILegacyOwner(WHITEBEARD_OWNER);
    IERC20 internal usdc = IERC20(BASE_USDC);
    ISafe internal adminSafe;
    ISafe internal guardianSafe;
    ISafe internal treasurySafe;
    bool internal forked;

    function setUp() public {
        string memory url = vm.envOr("BASE_RPC_URL", string(""));
        if (bytes(url).length == 0) return;
        vm.createSelectFork(url, PINNED_BLOCK);
        forked = true;
    }

    modifier onFork() {
        vm.skip(!forked);
        _;
    }

    // ------------------------------------------------------------ the rehearsal, in the hand-over's order
    function test_phase3_rehearsal() public onFork {
        // ---- Step 2: the three Safes, through the real proxy factory, Safe v1.5.0 L2 singleton
        adminSafe = _createSafe(_addrs(adminKeys), ADMIN_THRESHOLD, 1);
        guardianSafe = _createSafe(_addrs(guardianKeys), GUARDIAN_THRESHOLD, 2);
        treasurySafe = _createSafe(_addrs(treasuryKeys), TREASURY_THRESHOLD, 3);
        assertEq(adminSafe.getThreshold(), ADMIN_THRESHOLD);
        assertEq(adminSafe.getOwners().length, 5);
        assertEq(guardianSafe.getThreshold(), GUARDIAN_THRESHOLD);
        assertEq(guardianSafe.getOwners().length, 3);
        assertEq(treasurySafe.getThreshold(), TREASURY_THRESHOLD);
        assertEq(treasurySafe.getOwners().length, 3);
        assertTrue(
            address(adminSafe) != address(guardianSafe) && address(adminSafe) != address(treasurySafe)
                && address(guardianSafe) != address(treasurySafe),
            "three distinct Safes"
        );
        _assertDisjointOwners(adminSafe, treasurySafe); // the treasury's signers are never the admin Safe's
        _assertDisjointOwners(adminSafe, guardianSafe); // no address sits on two Safes
        _assertDisjointOwners(guardianSafe, treasurySafe);
        emit log_named_address("admin Safe", address(adminSafe));
        emit log_named_address("guardian Safe", address(guardianSafe));
        emit log_named_address("treasury Safe", address(treasurySafe));

        // ---- Step 4a: the legacy owner's state before anything moves
        bytes32 BILLING = legacy.BILLING_ROLE();
        bytes32 ADMIN = legacy.DEFAULT_ADMIN_ROLE();
        assertEq(legacy.owner(), WHITEBEARD_OWNER_EOA, "the live owner is the EOA");
        assertEq(legacy.pendingOwner(), address(0));
        assertTrue(legacy.hasRole(ADMIN, WHITEBEARD_OWNER_EOA), "the EOA also holds the AccessControl admin");
        assertFalse(legacy.hasRole(ADMIN, address(adminSafe)));

        // ---- Step 4b: from the EOA: hand the AccessControl admin to the Safe, then propose the ownership
        //      (two calls, each simulated by eth_call before it is sent)
        vm.startPrank(WHITEBEARD_OWNER_EOA);
        legacy.grantRole(ADMIN, address(adminSafe));
        legacy.transferOwnership(address(adminSafe));
        vm.stopPrank();
        assertEq(legacy.owner(), WHITEBEARD_OWNER_EOA, "nothing changed yet: two-step");
        assertEq(legacy.pendingOwner(), address(adminSafe));
        assertTrue(legacy.hasRole(ADMIN, address(adminSafe)));

        // ---- Step 4c: the admin Safe accepts. Two signatures are refused by the Safe itself; three execute.
        bytes memory accept = abi.encodeCall(ILegacyOwner.acceptOwnership, ());
        _execExpectRevert(adminSafe, _keys(adminKeys), 2, WHITEBEARD_OWNER, accept, "GS020");
        assertEq(legacy.owner(), WHITEBEARD_OWNER_EOA);
        assertTrue(_exec(adminSafe, _keys(adminKeys), 3, WHITEBEARD_OWNER, accept));
        assertEq(legacy.owner(), address(adminSafe), "owner() is the admin Safe");
        assertEq(legacy.pendingOwner(), address(0));

        // ---- Step 4d: from the EOA: give up the AccessControl admin. After this the EOA holds nothing.
        vm.prank(WHITEBEARD_OWNER_EOA);
        legacy.renounceRole(ADMIN, WHITEBEARD_OWNER_EOA);
        assertFalse(legacy.hasRole(ADMIN, WHITEBEARD_OWNER_EOA));
        vm.startPrank(WHITEBEARD_OWNER_EOA);
        vm.expectRevert(); // OwnableUnauthorizedAccount
        legacy.grantBillingRole(WHITEBEARD_OWNER_EOA);
        vm.expectRevert(); // AccessControlUnauthorizedAccount: the back door the Ownable transfer alone leaves
        legacy.grantRole(BILLING, WHITEBEARD_OWNER_EOA);
        vm.expectRevert(); // OwnableUnauthorizedAccount
        legacy.transferOwnership(WHITEBEARD_OWNER_EOA);
        vm.stopPrank();

        // ---- Step 5a: the admin Safe installs the new (server-side) billing key on the legacy owner
        assertTrue(
            _exec(
                adminSafe,
                _keys(adminKeys),
                3,
                WHITEBEARD_OWNER,
                abi.encodeCall(ILegacyOwner.grantBillingRole, (newBilling))
            )
        );
        assertTrue(legacy.hasRole(BILLING, newBilling));
        // neither the guardian nor the treasury Safe can touch billing: not the owner. Safe v1.5.0 bubbles the
        // inner revert (OwnableUnauthorizedAccount(safe)) where v1.4.1 answered GS013.
        _execExpectRevertData(
            guardianSafe,
            _keys(guardianKeys),
            2,
            WHITEBEARD_OWNER,
            abi.encodeCall(ILegacyOwner.grantBillingRole, (address(guardianSafe))),
            abi.encodeWithSignature("OwnableUnauthorizedAccount(address)", address(guardianSafe))
        );
        _execExpectRevertData(
            treasurySafe,
            _keys(treasuryKeys),
            2,
            WHITEBEARD_OWNER,
            abi.encodeCall(ILegacyOwner.grantBillingRole, (address(treasurySafe))),
            abi.encodeWithSignature("OwnableUnauthorizedAccount(address)", address(treasurySafe))
        );

        // ---- Step 5b: the invoice service settles on a broker wallet with the new key. A fresh legacy
        //      wallet bound to the live owner stands in for a broker's (same code, same owner).
        WhiteBeardWallet broker = new WhiteBeardWallet("Rehearsal Broker", WHITEBEARD_OWNER, BASE_USDC);
        deal(BASE_USDC, address(broker), 1_000e6, true);
        uint256 bps = legacy.whiteBeardDividendBps();
        address dividend = legacy.whiteBeardDividendAddress();
        uint256 toDividend = (100e6 * bps) / 10_000;
        uint256 safeBefore = usdc.balanceOf(address(adminSafe));
        uint256 dividendBefore = usdc.balanceOf(dividend);
        vm.prank(newBilling);
        broker.settleInvoice("PHASE3-REHEARSAL", 20_000_000e6, 100e6, 100e6);
        assertEq(usdc.balanceOf(address(broker)), 900e6);
        assertEq(usdc.balanceOf(dividend) - dividendBefore, toDividend);
        // KNOWN LEGACY RESIDUAL: the legacy wallet pays its treasury share to
        // `owner()`, which is now the admin Safe. The new stack never pays the admin Safe; for the legacy
        // brokers the admin Safe forwards what it receives to the treasury Safe until they are moved.
        assertEq(usdc.balanceOf(address(adminSafe)) - safeBefore, 100e6 - toDividend);
        emit log_named_uint("legacy treasury share received by the admin Safe (USDC, 6 dp)", 100e6 - toDividend);
        emit log_named_uint("legacy dividend share (USDC, 6 dp)", toDividend);

        // ---- Step 5c: the admin Safe forwards the legacy fees to the treasury Safe (a plain transfer)
        assertTrue(
            _exec(
                adminSafe,
                _keys(adminKeys),
                3,
                BASE_USDC,
                abi.encodeCall(IERC20.transfer, (address(treasurySafe), 100e6 - toDividend))
            )
        );
        assertEq(usdc.balanceOf(address(adminSafe)), safeBefore, "the admin Safe keeps nothing");
        assertEq(usdc.balanceOf(address(treasurySafe)), 100e6 - toDividend);

        // ---- Step 5d: the old billing key is revoked once the new one has settled; it can no longer bill
        address oldBilling = vm.envOr("LEGACY_BILLING_KEY", address(0));
        if (oldBilling == address(0)) {
            // the live key's address is not in this repository: rehearse the revocation on a stand-in
            oldBilling = makeAddr("old-billing-stand-in");
            assertTrue(
                _exec(
                    adminSafe,
                    _keys(adminKeys),
                    3,
                    WHITEBEARD_OWNER,
                    abi.encodeCall(ILegacyOwner.grantBillingRole, (oldBilling))
                )
            );
        }
        assertTrue(legacy.hasRole(BILLING, oldBilling), "the old key holds billing before the revocation");
        assertTrue(
            _exec(
                adminSafe,
                _keys(adminKeys),
                3,
                WHITEBEARD_OWNER,
                abi.encodeCall(ILegacyOwner.revokeBillingRole, (oldBilling))
            )
        );
        assertFalse(legacy.hasRole(BILLING, oldBilling));
        vm.prank(oldBilling);
        vm.expectRevert(); // Unauthorized: the old key is powerless
        broker.settleInvoice("OLD-KEY", 0, 0, 1e6);
        vm.prank(newBilling);
        broker.settleInvoice("NEW-KEY", 0, 0, 1e6); // the new key still bills
        uint256 awaitingForwarding = 1e6 - (1e6 * bps) / 10_000; // its treasury share, in the admin Safe until 5c runs again

        // ---- The legacy emergency power now belongs to the admin Safe and to nobody else
        assertTrue(
            _exec(
                adminSafe,
                _keys(adminKeys),
                3,
                address(broker),
                abi.encodeCall(WhiteBeardWallet.emergencyWithdrawToken, (BASE_USDC, address(treasurySafe), 1e6))
            )
        );
        vm.prank(WHITEBEARD_OWNER_EOA);
        vm.expectRevert();
        broker.emergencyWithdrawToken(BASE_USDC, WHITEBEARD_OWNER_EOA, 1e6);

        // ---- Postconditions of the hand-over
        assertEq(legacy.owner(), address(adminSafe));
        assertEq(legacy.pendingOwner(), address(0));
        assertTrue(legacy.hasRole(ADMIN, address(adminSafe)));
        assertFalse(legacy.hasRole(ADMIN, WHITEBEARD_OWNER_EOA));
        assertTrue(legacy.hasRole(BILLING, newBilling));
        assertFalse(legacy.hasRole(BILLING, oldBilling));
        assertFalse(legacy.hasRole(BILLING, newDistributor), "the distributor key never holds billing");
        assertEq(
            usdc.balanceOf(address(adminSafe)),
            safeBefore + awaitingForwarding,
            "the admin Safe holds nothing but legacy receipts awaiting their forwarding"
        );
        emit log_string("hand-over postconditions hold");
    }

    // ------------------------------------------------------------ Safe helpers (as in SafeFork.t.sol)
    function _createSafe(address[] memory owners, uint256 threshold, uint256 saltNonce) internal returns (ISafe) {
        bytes memory init = abi.encodeCall(
            ISafe.setup, (owners, threshold, address(0), "", SAFE_FALLBACK_HANDLER, address(0), 0, payable(address(0)))
        );
        return ISafe(ISafeProxyFactory(SAFE_PROXY_FACTORY).createProxyWithNonce(SAFE_L2_SINGLETON, init, saltNonce));
    }

    function _addrs(uint256[5] memory ks) internal pure returns (address[] memory a) {
        a = new address[](5);
        for (uint256 i = 0; i < 5; i++) {
            a[i] = vm.addr(ks[i]);
        }
    }

    function _addrs(uint256[3] memory ks) internal pure returns (address[] memory a) {
        a = new address[](3);
        for (uint256 i = 0; i < 3; i++) {
            a[i] = vm.addr(ks[i]);
        }
    }

    function _keys(uint256[5] memory ks) internal pure returns (uint256[] memory k) {
        k = new uint256[](5);
        for (uint256 i = 0; i < 5; i++) {
            k[i] = ks[i];
        }
    }

    function _keys(uint256[3] memory ks) internal pure returns (uint256[] memory k) {
        k = new uint256[](3);
        for (uint256 i = 0; i < 3; i++) {
            k[i] = ks[i];
        }
    }

    function _assertDisjointOwners(ISafe a, ISafe b) internal view {
        address[] memory oa = a.getOwners();
        address[] memory ob = b.getOwners();
        for (uint256 i = 0; i < oa.length; i++) {
            for (uint256 j = 0; j < ob.length; j++) {
                assertTrue(oa[i] != ob[j], "a signer sits on both Safes");
            }
        }
    }

    /// @dev Signs with the first `count` keys, ordered by signer address as the Safe requires.
    function _sign(ISafe s, uint256[] memory keys, uint256 count, address to, bytes memory data)
        internal
        view
        returns (bytes memory sigs)
    {
        bytes32 h = s.getTransactionHash(to, 0, data, 0, 0, 0, 0, address(0), address(0), s.nonce());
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

    /// @dev GS020: too few signatures (the Safe refuses). An inner revert is bubbled by Safe v1.5.0 as the
    ///      target's own error (v1.4.1 answered GS013).
    function _execExpectRevert(
        ISafe s,
        uint256[] memory keys,
        uint256 count,
        address to,
        bytes memory data,
        string memory reason
    ) internal {
        _execExpectRevertData(s, keys, count, to, data, bytes(reason));
    }

    function _execExpectRevertData(
        ISafe s,
        uint256[] memory keys,
        uint256 count,
        address to,
        bytes memory data,
        bytes memory revertData
    ) internal {
        bytes memory sigs = _sign(s, keys, count, to, data);
        vm.expectRevert(revertData);
        s.execTransaction(to, 0, data, 0, 0, 0, 0, address(0), payable(address(0)), sigs);
    }
}
