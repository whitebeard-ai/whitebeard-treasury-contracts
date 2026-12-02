// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {WhiteBeardRegistry} from "./WhiteBeardRegistry.sol";

/// @title WhiteBeardDividend
/// @author WhiteBeard
/// @notice The dividend pool of the WhiteBeard client-contract system. When a client contract settles an
///         invoice, the dividend share of the fee is transferred here. From here, USDC can leave in exactly
///         two ways and to no other destination:
///         1. `disburse` / `disburseMany`, called by the registry's distributor, paying only addresses the
///            registry lists as payees (the shareholders);
///         2. `withdraw`, called by the registry's admin Safe, paying only the registry's treasury Safe.
///         There is no owner, no emergency withdrawal, no arbitrary transfer and no way to receive ETH.
/// @dev Every authority is read from the `WhiteBeardRegistry` at call time; this contract stores none of
///      its own. Installing or changing the distributor, a payee or the treasury is a timelocked registry
///      action that the guardian may veto; removing the distributor or a payee is immediate, and the treasury
///      is replaced, never removed. Consequently a stolen distributor key can, at worst, pay shareholders early
///      from this pool, and a stolen admin Safe can, at worst, move the pool to the treasury Safe: neither can
///      send a single unit of USDC to an address WhiteBeard did not choose in advance. The registry pause
///      stops disbursements; it does not stop the Safe's withdrawal to the treasury, which is itself a stop.
///      The `Disbursed` event, `disburse`, `disburseMany` and `getUsdcBalance` keep the signatures of
///      WhiteBeard's previous dividend contract so the distribution service that calls them is unchanged.
/// @custom:security-contact info@whitebeard.ai
contract WhiteBeardDividend {
    using SafeERC20 for IERC20;

    // ---------------------------------------------------------------- errors

    /// @notice The caller is not the registry's admin Safe.
    error NotSafe();
    /// @notice The caller is not the registry's distributor, or no distributor is installed.
    error NotDistributor();
    /// @notice The destination is not an active payee in the registry.
    error NotPayee();
    /// @notice The registry is paused; disbursements are refused until the admin Safe unpauses.
    error IsPaused();
    /// @notice The amount is zero.
    error InvalidAmount();
    /// @notice The pool holds less USDC than the amount requested.
    error InsufficientBalance();
    /// @notice `to` and `amounts` have different lengths.
    error LengthMismatch();
    /// @notice The registry has no treasury address set.
    error NoTreasury();

    // ---------------------------------------------------------------- events

    /// @notice USDC was paid to a shareholder.
    /// @param to     the payee that received the USDC
    /// @param amount the amount paid, in USDC units (6 decimals)
    /// @param caller the distributor that made the payment
    event Disbursed(address indexed to, uint256 amount, address indexed caller);

    /// @notice The admin Safe moved USDC from the pool to the treasury Safe.
    /// @param to     the treasury Safe, read from the registry at the time of the call
    /// @param amount the amount moved, in USDC units (6 decimals)
    event Withdrawn(address indexed to, uint256 amount);

    // ---------------------------------------------------------------- immutables

    /// @notice The registry that holds every authority this contract obeys: the admin Safe, the
    ///         distributor, the payee list, the treasury and the pause.
    WhiteBeardRegistry public immutable registry;

    /// @notice The USDC token, read once from the registry at deployment.
    IERC20 public immutable usdc;

    // ---------------------------------------------------------------- constructor

    /// @notice Binds the pool to its registry and reads the USDC token from it. The pool starts empty and is
    ///         funded by plain USDC transfers, the dividend share of each invoice a client contract settles;
    ///         nothing here receives ETH.
    /// @param registry_ the address of the deployed `WhiteBeardRegistry`
    constructor(address registry_) {
        registry = WhiteBeardRegistry(registry_);
        usdc = IERC20(registry.usdc());
    }

    // ---------------------------------------------------------------- disbursements (distributor)

    /// @notice Pays `amount` of USDC to one shareholder.
    /// @dev Order of checks: the caller is the distributor, the registry is not paused, the destination
    ///      is an active payee, the amount is non-zero and covered by the pool's balance.
    /// @param to     the shareholder to pay; must be an active payee in the registry
    /// @param amount the amount to pay, in USDC units (6 decimals); must be greater than zero
    function disburse(address to, uint256 amount) external {
        _requireDistributor();
        _requireNotPaused();
        _pay(to, amount);
    }

    /// @notice Pays several shareholders in one transaction.
    /// @dev Atomic: if any entry fails (not a payee, zero amount, insufficient balance), the whole batch
    ///      reverts and nothing is paid. The two arrays are matched by index.
    /// @param to      the shareholders to pay; each must be an active payee in the registry
    /// @param amounts the amount for each shareholder, in USDC units (6 decimals); same length as `to`
    function disburseMany(address[] calldata to, uint256[] calldata amounts) external {
        _requireDistributor();
        _requireNotPaused();
        if (to.length != amounts.length) revert LengthMismatch();
        for (uint256 i = 0; i < to.length; i++) {
            _pay(to[i], amounts[i]);
        }
    }

    // ---------------------------------------------------------------- withdrawal (admin Safe)

    /// @notice Moves `amount` of USDC from the pool to the treasury Safe.
    /// @dev Only the admin Safe may call this, and the destination is always the registry's current
    ///      treasury: there is no `to` parameter. Order of checks: the caller is the admin Safe, the
    ///      amount is non-zero, the registry has a treasury, the pool's balance covers the amount.
    ///      Intended for winding the pool down or correcting a split. Not gated by the registry pause,
    ///      because the admin Safe can unpause anyway and moving the pool to the treasury is a stop,
    ///      not a leak.
    /// @param amount the amount to move, in USDC units (6 decimals); must be greater than zero and at
    ///               most the pool's balance
    function withdraw(uint256 amount) external {
        if (msg.sender != registry.safe()) revert NotSafe();
        if (amount == 0) revert InvalidAmount();
        address treasury_ = registry.treasury();
        if (treasury_ == address(0)) revert NoTreasury();
        if (usdc.balanceOf(address(this)) < amount) revert InsufficientBalance();
        usdc.safeTransfer(treasury_, amount);
        emit Withdrawn(treasury_, amount);
    }

    // ---------------------------------------------------------------- views

    /// @notice The USDC currently held by the pool.
    /// @return the balance in USDC units (6 decimals)
    function getUsdcBalance() external view returns (uint256) {
        return usdc.balanceOf(address(this));
    }

    /// @notice Whether `account` is the registry's current distributor.
    /// @param account the address to check
    /// @return true if `account` is the installed distributor; false if it is not or if none is installed
    function isDistributor(address account) external view returns (bool) {
        address d = registry.distributor();
        return d != address(0) && account == d;
    }

    // ---------------------------------------------------------------- internals

    /// @dev Reverts unless the caller is the registry's distributor and one is installed. A removed
    ///      distributor (zero address) has no power.
    function _requireDistributor() private view {
        address d = registry.distributor();
        if (msg.sender != d || d == address(0)) revert NotDistributor();
    }

    /// @dev Reverts while the registry is paused. The pause is set by the admin Safe or the guardian and
    ///      cleared by the admin Safe only; it stops the automated flows across the system (here the
    ///      disbursements), not the admin Safe's withdrawal to the treasury.
    function _requireNotPaused() private view {
        if (registry.paused()) revert IsPaused();
    }

    /// @dev Transfers `amount` to `to` after checking that `to` is an active payee, the amount is
    ///      non-zero and the pool can cover it. Emits `Disbursed`.
    /// @param to     the payee
    /// @param amount the amount, in USDC units (6 decimals)
    function _pay(address to, uint256 amount) private {
        if (!registry.isPayee(to)) revert NotPayee();
        if (amount == 0) revert InvalidAmount();
        if (usdc.balanceOf(address(this)) < amount) revert InsufficientBalance();
        usdc.safeTransfer(to, amount);
        emit Disbursed(to, amount, msg.sender);
    }
}
