// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "../Base.t.sol";
import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {WhiteBeard} from "../../src/WhiteBeard.sol";
import {MockUSDC} from "../mocks/MockUSDC.sol";

interface IWhiteBeardOwnerView {
    function owner() external view returns (address);
}

/// @dev The whole stack on a pinned Base mainnet fork with the real USDC (a pinned mainnet fork, never a testnet).
///      Needs BASE_RPC_URL; skipped otherwise. Run: BASE_RPC_URL=... forge test --match-path 'test/fork/*'
contract BaseForkTest is BaseTest {
    uint256 internal constant PINNED_BLOCK = 52_269_000;
    address internal constant BASE_USDC = 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913;
    address internal constant WHITEBEARD_OWNER = 0xa8C6A0983A5d9Cf1909BfA8134db1e3E210aFe41;
    address internal constant WHITEBEARD_OWNER_EOA = 0xB59008F5bEA46D798032976B19250A54AE20621D;
    address internal constant P256_PRECOMPILE = address(0x100);

    IERC20 internal realUsdc = IERC20(BASE_USDC);
    bool internal forked;

    function setUp() public override {
        string memory url = vm.envOr("BASE_RPC_URL", string(""));
        if (bytes(url).length == 0) return;
        vm.createSelectFork(url, PINNED_BLOCK);
        forked = true;
        _deployStack(BASE_USDC);
        (clientKeyX, clientKeyY) = vm.publicKeyP256(clientKey);
        vm.prank(deployer);
        quant = WhiteBeard(factory.deploy(clientId, clientKeyX, clientKeyY));
        usdc = MockUSDC(BASE_USDC); // only the IERC20 surface is used below
    }

    modifier onFork() {
        vm.skip(!forked);
        _;
    }

    function _give(address to, uint256 amount) internal {
        deal(BASE_USDC, to, amount, true);
    }

    function test_fork_isRealBase() public onFork {
        assertEq(block.chainid, 8453);
        assertEq(block.number, PINNED_BLOCK);
        assertEq(
            IWhiteBeardOwnerView(WHITEBEARD_OWNER).owner(), WHITEBEARD_OWNER_EOA, "the live WhiteBeardOwner is there"
        );
        assertGt(BASE_USDC.code.length, 0);
    }

    function test_fork_p256PrecompilePresence() public onFork {
        // RIP-7212 vector (valid signature). On Base mainnet the precompile answers 1; a local EVM
        // without it answers nothing and the verifier falls back to FreshCryptoLib. Both paths are
        // exercised across this suite and the unit suites; this test records which one the fork took.
        bytes memory args =
            hex"bb5a52f42f9c9261ed4361f59422a1e30036e7c32b270c8807a419feca6050232ba3a8be6b94d5ec80a6d9d1190a436effe50d85a1eee859b8cc6af9bd5c2e184cd60b855d442f5b3c7b11eb6c4e0ae7525fe710fab9aa7c77a67f79e6fadd762927b10512bae3eddcfe467828128bad2903269919f7086069c8c4df6c732838c7787964eaac00e5921fb1498a60f4606766b3d9685001558d1a974e7341513e";
        (bool ok, bytes memory ret) = P256_PRECOMPILE.staticcall(args);
        bool present = ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
        emit log_named_string(
            "RIP-7212 precompile on this fork", present ? "present" : "absent (FreshCryptoLib fallback used)"
        );
    }

    function test_fork_fullLifecycleWithRealUsdc() public onFork {
        uint256 K = 1_000 * USDC_UNIT;
        _give(address(quant), 10 * K);
        assertEq(realUsdc.balanceOf(address(quant)), 10 * K);
        assertEq(quant.free(), 10 * K);

        // deposit, sweep, top-up, withdraw to the wallet, exit to the registered address
        _recordDeposit(10 * K);
        _sweepAs(operator, 4 * K, settlement);
        assertEq(realUsdc.balanceOf(settlement), 4 * K);
        assertEq(quant.backing(), 6 * K);

        _give(address(vault), 100 * K);
        _vaultTopUp(5 * K); // repays the 4k swept, 1k raises deposited: all of it backing
        assertEq(quant.swept(), 0);
        assertEq(quant.deposited(), 11 * K);
        assertEq(quant.backing(), 11 * K, "backing equals the trading-account balance after the top-up");
        assertEq(quant.free(), 0, "WhiteBeard's money is never the client's free funds");
        assertEq(realUsdc.balanceOf(address(quant)), 11 * K);

        _registerWallet();
        _withdrawToWalletAndExit(7 * K, keccak256("WB-WDR-fork")); // operator co-signs both, within the 10k cap
        assertEq(realUsdc.balanceOf(clientWallet), 7 * K);
        assertEq(quant.deposited(), 4 * K);
        assertEq(quant.backing(), 4 * K);

        _recordWithdrawal(4 * K, keccak256("WB-WDR-fork-2")); // the rest: recorded, then above the cap, the Safe
        _exitBySafe(4 * K);
        assertEq(realUsdc.balanceOf(clientWallet), 11 * K);
        assertEq(quant.deposited(), 0);
        assertEq(realUsdc.balanceOf(address(quant)), 0);
    }

    function test_fork_realUsdcBlacklistBehavior() public onFork {
        // Circle's FiatToken reverts transfers involving a blacklisted account; our contract leaves
        // the nonce untouched on a reverted transfer, so the same instruction can be relayed later.
        uint256 K = 1_000 * USDC_UNIT;
        _give(address(quant), K);
        _registerWallet();
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = _exitDigest(quant, K, n, e);
        WebAuthn.WebAuthnAuth memory a = _assert(clientKey, d);
        bytes memory c = _coSign(d);
        // simulate the blacklist by draining the contract's balance in storage instead: FiatToken's
        // blacklister is a Circle key we do not impersonate here; the revert path is covered by MockUSDC.
        deal(BASE_USDC, address(quant), 0, true);
        vm.expectRevert(WhiteBeard.ExceedsFree.selector);
        quant.exit(K, n, e, a, c);
        assertEq(quant.nonce(), n);
    }

    function test_fork_sweepManyGas() public onFork {
        // 50 clients in one batch: the number the nightly job will use is a few hundred.
        uint256 K = 1_000 * USDC_UNIT;
        address[] memory qs = new address[](50);
        uint256[] memory amts = new uint256[](50);
        for (uint256 i = 0; i < 50; i++) {
            vm.prank(deployer);
            WhiteBeard q = WhiteBeard(factory.deploy(keccak256(abi.encode("batch", i)), clientKeyX, clientKeyY));
            _give(address(q), K);
            _recordDepositAs(q, clientKey, K);
            qs[i] = address(q);
            amts[i] = K;
        }
        uint256 gasBefore = gasleft();
        vm.prank(operator);
        registry.sweepMany(qs, amts, settlement);
        uint256 used = gasBefore - gasleft();
        emit log_named_uint("sweepMany(50) gas", used);
        emit log_named_uint("sweep gas per client", used / 50);
        assertEq(realUsdc.balanceOf(settlement), 50 * K);
    }

    /// The nightly settlement's gains leg on the real token: per-client gas of a batched top-up.
    function test_fork_topUpManyGas() public onFork {
        uint256 K = 1_000 * USDC_UNIT;
        address[] memory cs = new address[](50);
        uint256[] memory amts = new uint256[](50);
        for (uint256 i = 0; i < 50; i++) {
            vm.prank(deployer);
            cs[i] = factory.deploy(keccak256(abi.encode("gain", i)), clientKeyX, clientKeyY);
            amts[i] = K;
        }
        _give(address(vault), 50 * K);
        uint256 gasBefore = gasleft();
        vm.prank(operator);
        vault.topUpMany(cs, amts);
        uint256 used = gasBefore - gasleft();
        emit log_named_uint("topUpMany(50) gas", used);
        emit log_named_uint("top-up gas per client", used / 50);
        assertEq(WhiteBeard(cs[0]).backing(), K);
        assertEq(realUsdc.balanceOf(address(vault)), 0);
    }
}
