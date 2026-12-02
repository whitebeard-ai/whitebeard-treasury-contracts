// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {Test} from "forge-std/Test.sol";
import {Base64} from "@openzeppelin/contracts/utils/Base64.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {FCL_Elliptic_ZZ} from "FreshCryptoLib/FCL_elliptic.sol";

import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";
import {WhiteBeardFactory} from "../src/WhiteBeardFactory.sol";
import {WhiteBeard} from "../src/WhiteBeard.sol";
import {WhiteBeardPayoutVault} from "../src/WhiteBeardPayoutVault.sol";
import {WhiteBeardDividend} from "../src/WhiteBeardDividend.sol";
import {WhiteBeardWebAuthnVerifier} from "../src/WhiteBeardWebAuthnVerifier.sol";
import {MockUSDC} from "./mocks/MockUSDC.sol";

/// @dev Shared fixture: the whole stack deployed with a mock USDC, one client contract, and helpers
///      that produce real P-256 WebAuthn assertions (vm.signP256) and operator ECDSA co-signatures.
abstract contract BaseTest is Test {
    uint256 internal constant USDC_UNIT = 1e6;
    bytes32 internal constant RP_ID_HASH = sha256("whitebeard.ai");

    // parties
    address internal safe = makeAddr("adminSafe");
    address internal guardian = makeAddr("guardianSafe");
    address internal freezer = makeAddr("backOfficeFreezer");
    address internal activator = makeAddr("backOfficeActivator");
    address internal deployer = makeAddr("backOfficeDeployer"); // the back-office key that deploys first contracts (F32)
    uint256 internal operatorKey = 0xA11CE;
    address internal operator = vm.addr(operatorKey);
    address internal relayer = makeAddr("relayer");
    address internal settlement = makeAddr("settlementLP");
    address internal stranger = makeAddr("stranger");
    address internal clientWallet = makeAddr("clientWallet");
    address internal treasury = makeAddr("treasurySafe");
    address internal billing = makeAddr("invoiceService");
    address internal distributor = makeAddr("dividendDistributor");
    address internal payee = makeAddr("shareholder");
    uint256 internal constant DIVIDEND_BPS = 4_500;
    uint256 internal constant MIN_BACKING_BPS = 5_000; // launch floor: half of every balance on-chain, promised
    uint256 internal constant BACKING_BPS = 5_000; // launch dial

    // caps (6 decimals)
    uint256 internal constant DAILY_WITHDRAWAL_CAP = 10_000 * USDC_UNIT;
    uint256 internal constant OPERATOR_DAILY_SWEEP_CAP = 1_000_000 * USDC_UNIT; // launch value, raised by proposal as the book grows
    uint256 internal constant DAILY_BILLING_CAP = 10_000 * USDC_UNIT; // F41: per client per day; $5 per million of volume, so 2 billion of daily volume
    uint256 internal constant VAULT_CLIENT_CAP = 50_000 * USDC_UNIT;
    uint256 internal constant VAULT_TOTAL_CAP = 200_000 * USDC_UNIT;

    // client passkey
    uint256 internal clientKey = 0xC11E27;
    uint256 internal clientKeyX;
    uint256 internal clientKeyY;
    bytes32 internal clientId = keccak256("company-1");

    MockUSDC internal usdc;
    WhiteBeardWebAuthnVerifier internal verifier;
    WhiteBeardRegistry internal registry;
    WhiteBeardFactory internal factory;
    WhiteBeardPayoutVault internal vault;
    WhiteBeardDividend internal dividendPool;
    WhiteBeard internal quant;

    function setUp() public virtual {
        vm.warp(1_800_000_000);
        usdc = new MockUSDC();
        _deployStack(address(usdc));
        (clientKeyX, clientKeyY) = vm.publicKeyP256(clientKey);
        vm.prank(deployer);
        quant = WhiteBeard(factory.deploy(clientId, clientKeyX, clientKeyY));
    }

    function _deployStack(address usdc_) internal {
        verifier = new WhiteBeardWebAuthnVerifier();
        registry = new WhiteBeardRegistry(
            usdc_,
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
            address(0), // the dividend pool does not exist yet: it needs the registry's address
            0,
            MIN_BACKING_BPS,
            BACKING_BPS
        );
        factory = new WhiteBeardFactory(address(registry));
        vault = new WhiteBeardPayoutVault(address(registry), VAULT_CLIENT_CAP, VAULT_TOTAL_CAP);
        dividendPool = new WhiteBeardDividend(address(registry));
        vm.startPrank(safe);
        registry.setFactory(address(factory));
        registry.proposeRole(registry.ROLE_VAULT(), address(vault));
        registry.proposeRole(registry.ROLE_BILLING(), billing);
        registry.proposeRole(registry.ROLE_DIVIDEND(), address(dividendPool));
        registry.proposeRole(registry.ROLE_DISTRIBUTOR(), distributor);
        registry.proposeDividendBps(DIVIDEND_BPS);
        registry.proposePayee(payee);
        registry.proposeSettlement(settlement); // the admin Safe is never a settlement destination (P1)
        registry.proposeBillingCap(DAILY_BILLING_CAP); // zero at deployment: no invoice settles until this matures (F41)
        vm.stopPrank();
        skip(48 hours);
        vm.startPrank(activator); // every activation is the activator's (or the guardian's), never the Safe's
        registry.activateRole(registry.ROLE_VAULT());
        registry.activateRole(registry.ROLE_BILLING());
        registry.activateRole(registry.ROLE_DIVIDEND());
        registry.activateRole(registry.ROLE_DISTRIBUTOR());
        registry.activateDividendBps();
        registry.activatePayee(payee);
        registry.activateSettlement(settlement);
        registry.activateBillingCap();
        vm.stopPrank();
    }

    // ------------------------------------------------------------ money helpers
    function _fund(address to, uint256 amount) internal {
        usdc.mint(to, amount);
    }

    function _fundQuant(uint256 amount) internal {
        usdc.mint(address(quant), amount);
    }

    // ------------------------------------------------------------ passkey helpers
    /// @dev A real WebAuthn assertion over `digest` by P-256 key `privKey`, user present + verified.
    function _assert(uint256 privKey, bytes32 digest) internal pure returns (WebAuthn.WebAuthnAuth memory auth) {
        return _assertWith(privKey, digest, RP_ID_HASH, 0x05);
    }

    function _assertWith(uint256 privKey, bytes32 digest, bytes32 rpIdHash, bytes1 flags)
        internal
        pure
        returns (WebAuthn.WebAuthnAuth memory auth)
    {
        auth.authenticatorData = abi.encodePacked(rpIdHash, flags, uint32(1));
        string memory challenge = Base64.encodeURL(abi.encodePacked(digest));
        auth.clientDataJSON = string.concat(
            '{"type":"webauthn.get","challenge":"', challenge, '","origin":"https://whitebeard.ai","crossOrigin":false}'
        );
        auth.typeIndex = 1;
        auth.challengeIndex = 23;
        bytes32 messageHash = sha256(abi.encodePacked(auth.authenticatorData, sha256(bytes(auth.clientDataJSON))));
        (bytes32 r, bytes32 s) = vm.signP256(privKey, messageHash);
        uint256 sU = uint256(s);
        if (sU > FCL_Elliptic_ZZ.n / 2) sU = FCL_Elliptic_ZZ.n - sU;
        auth.r = uint256(r);
        auth.s = sU;
    }

    function _coSign(bytes32 digest) internal view returns (bytes memory) {
        return _coSignWith(operatorKey, digest);
    }

    function _coSignWith(uint256 key, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, digest);
        return abi.encodePacked(r, s, v);
    }

    function _exp() internal view returns (uint256) {
        return block.timestamp + 10 minutes;
    }

    // ------------------------------------------------------------ digests
    function _depositDigest(WhiteBeard q, uint256 amount, uint256 nonce, uint256 expiresAt)
        internal
        view
        returns (bytes32)
    {
        return q.hashTypedData(keccak256(abi.encode(q.RECORD_DEPOSIT_TYPEHASH(), amount, nonce, expiresAt)));
    }

    function _withdrawalDigest(WhiteBeard q, uint256 amount, bytes32 ref, uint256 nonce, uint256 expiresAt)
        internal
        view
        returns (bytes32)
    {
        return q.hashTypedData(keccak256(abi.encode(q.RECORD_WITHDRAWAL_TYPEHASH(), amount, ref, nonce, expiresAt)));
    }

    function _exitDigest(WhiteBeard q, uint256 amount, uint256 nonce, uint256 expiresAt)
        internal
        view
        returns (bytes32)
    {
        return q.hashTypedData(keccak256(abi.encode(q.EXIT_TYPEHASH(), amount, nonce, expiresAt)));
    }

    function _changeAddressDigest(WhiteBeard q, address to, uint256 nonce, uint256 expiresAt)
        internal
        view
        returns (bytes32)
    {
        return q.hashTypedData(keccak256(abi.encode(q.CHANGE_ADDRESS_TYPEHASH(), to, nonce, expiresAt)));
    }

    function _simpleDigest(WhiteBeard q, bytes32 typehash, uint256 nonce, uint256 expiresAt)
        internal
        view
        returns (bytes32)
    {
        return q.hashTypedData(keccak256(abi.encode(typehash, nonce, expiresAt)));
    }

    function _acceptDigest(WhiteBeard q, address successor, uint256 nonce, uint256 expiresAt)
        internal
        view
        returns (bytes32)
    {
        return q.hashTypedData(keccak256(abi.encode(q.ACCEPT_MIGRATION_TYPEHASH(), successor, nonce, expiresAt)));
    }

    function _rotateDigest(WhiteBeard q, uint256 x, uint256 y, uint256 nonce, uint256 expiresAt)
        internal
        view
        returns (bytes32)
    {
        return q.hashTypedData(keccak256(abi.encode(q.ROTATE_KEY_TYPEHASH(), x, y, nonce, expiresAt)));
    }

    // ------------------------------------------------------------ one-call flows (happy paths, relayer submits)
    function _recordDeposit(uint256 amount) internal {
        _recordDepositAs(quant, clientKey, amount);
    }

    /// @dev F27: recordDeposit needs a payout address on file (pending is enough). Tests that only need a
    ///      deposit get the client wallet proposed here, with the key in force, when nothing is on file yet.
    function _ensureAddressOnFile(WhiteBeard q, uint256 key) internal {
        if (q.withdrawalAddress() != address(0) || q.pendingWithdrawalAddress() != address(0)) return;
        uint256 n = q.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(key, _changeAddressDigest(q, clientWallet, n, e));
        vm.prank(relayer);
        q.changeWithdrawalAddress(clientWallet, n, e, a);
    }

    function _recordDepositAs(WhiteBeard q, uint256 key, uint256 amount) internal {
        _ensureAddressOnFile(q, key);
        uint256 n = q.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(key, _depositDigest(q, amount, n, e));
        vm.prank(relayer);
        q.recordDeposit(amount, n, e, a);
    }

    function _recordWithdrawal(uint256 amount, bytes32 ref) internal {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _withdrawalDigest(quant, amount, ref, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.prank(relayer);
        quant.recordWithdrawalToWallet(amount, ref, n, e, a, c);
    }

    function _exit(uint256 amount) internal {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, amount, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        vm.prank(relayer);
        quant.exit(amount, n, e, a, c);
    }

    function _exitBySafe(uint256 amount) internal {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, amount, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        vm.prank(safe);
        quant.exit(amount, n, e, a, "");
    }

    /// @dev A trading-account withdrawal is two instructions: the debit is recorded, then the free funds leave.
    function _withdrawToWalletAndExit(uint256 amount, bytes32 ref) internal {
        _recordWithdrawal(amount, ref);
        _exit(amount);
    }

    function _proposeAddress(address to) internal {
        uint256 n = quant.nonce();
        uint256 e = _exp();
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, _changeAddressDigest(quant, to, n, e));
        vm.prank(relayer);
        quant.changeWithdrawalAddress(to, n, e, a);
    }

    /// @dev Registers the client wallet and lets the 24 h pass. Tolerates the wallet already pending from
    ///      _ensureAddressOnFile (F27), or already in force.
    function _registerWallet() internal {
        if (quant.withdrawalAddress() == clientWallet && quant.pendingWithdrawalAddress() == address(0)) return;
        if (quant.pendingWithdrawalAddress() == address(0)) _proposeAddress(clientWallet);
        skip(24 hours);
        quant.syncWithdrawalAddress();
    }

    function _sweepAs(address who, uint256 amount, address to) internal {
        vm.prank(who);
        quant.sweep(amount, to);
    }

    function _vaultTopUp(uint256 amount) internal {
        vm.prank(operator);
        vault.topUp(address(quant), amount);
    }
}
