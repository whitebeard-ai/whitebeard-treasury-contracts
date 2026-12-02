// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice Minimal interface of WhiteBeardOwner that this contract depends on.
/// @dev owner() and the BILLING_ROLE holder are read at call time, so any
///      rotation on the WhiteBeardOwner contract is honored automatically here.
interface IWhiteBeardOwner {
    function owner() external view returns (address);
    function hasRole(bytes32 role, address account) external view returns (bool);
    function BILLING_ROLE() external view returns (bytes32);
}

/**
 * ____________________________________________________________________
 * WhiteBeardDividend
 *
 * Dividend vault that accumulates the WhiteBeard revenue share.
 *
 * Wiring:
 * - On WhiteBeardOwner, set whiteBeardDividendAddress = address(this) and
 *   whiteBeardDividendBps = 4500 (45%). Each WhiteBeardWallet.settleInvoice
 *   then routes 45% of every invoice here and 55% to owner() (treasury).
 * - This contract holds no split logic of its own; it is the recipient of the
 *   dividend leg and a controlled outflow point for those funds.
 *
 * Authority (all read live from WhiteBeardOwner, never stored here):
 * - owner()        -> the treasury / cold control wallet. Can emergency-sweep.
 * - BILLING_ROLE   -> ops wallet. Can disburse USDC to a chosen address.
 *
 * Because both authorities are resolved from WhiteBeardOwner on every call,
 * rotating the owner or the billing wallet on WhiteBeardOwner updates the
 * permissions here with no redeploy.
 * ____________________________________________________________________
 */
contract WhiteBeardDividend {
    using SafeERC20 for IERC20;

    // =======================
    // ======= ERRORS ========
    // =======================

    error InvalidAddress();
    error NotOwner();
    error NotBilling();
    error InvalidAmount();
    error InsufficientBalance();
    error NothingToWithdraw();
    error LengthMismatch();
    error EmptyBatch();

    // =======================
    // ======= EVENTS ========
    // =======================

    /// @notice Emitted when billing disburses USDC out of the dividend vault.
    event Disbursed(address indexed to, uint256 amount, address indexed caller);

    /// @notice Emitted when the owner emergency-sweeps a token to the treasury.
    event EmergencyWithdrawal(
        address indexed token,
        uint256 amount,
        address indexed to
    );

    // ============================
    // ===== PUBLIC STATE =========
    // ============================

    /// @notice Global authority contract for owner + billing role.
    IWhiteBeardOwner public immutable whiteBeardOwner;
    /// @notice USDC token this vault holds and pays out.
    IERC20 public immutable usdcToken;

    // ============================
    // ======== MODIFIERS =========
    // ============================

    /// @notice Restricts to the current WhiteBeard owner wallet (cold control).
    modifier onlyOwner() {
        if (msg.sender != whiteBeardOwner.owner()) {
            revert NotOwner();
        }
        _;
    }

    /// @notice Restricts to the current BILLING_ROLE holder (ops wallet).
    modifier onlyBilling() {
        if (
            !whiteBeardOwner.hasRole(
                whiteBeardOwner.BILLING_ROLE(),
                msg.sender
            )
        ) {
            revert NotBilling();
        }
        _;
    }

    // ============================
    // ======== CONSTRUCTOR =======
    // ============================

    /// @param _whiteBeardOwnerAddress Deployed WhiteBeardOwner contract address.
    /// @param _usdcTokenAddress       USDC token used for the dividend leg.
    constructor(address _whiteBeardOwnerAddress, address _usdcTokenAddress) {
        if (
            _whiteBeardOwnerAddress == address(0) ||
            _usdcTokenAddress == address(0)
        ) {
            revert InvalidAddress();
        }

        whiteBeardOwner = IWhiteBeardOwner(_whiteBeardOwnerAddress);
        usdcToken = IERC20(_usdcTokenAddress);
    }

    // ============================
    // ======== DISBURSE ==========
    // ============================

    /**
     * @notice Send USDC out of the dividend vault to a chosen address.
     *
     * @dev Requirements:
     * - Caller must hold BILLING_ROLE in WhiteBeardOwner.
     * - Vault must hold at least `amount` USDC (no partials).
     * - USDC uses 6 decimals, so `amount` must already be 1e6-scaled.
     *
     * @param to     Recipient of the USDC.
     * @param amount Amount to send, in 6-decimal USDC units.
     */
    function disburse(address to, uint256 amount) external onlyBilling {
        if (to == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();

        uint256 balance = usdcToken.balanceOf(address(this));
        if (balance < amount) revert InsufficientBalance();

        usdcToken.safeTransfer(to, amount);

        emit Disbursed(to, amount, msg.sender);
    }

    /**
     * @notice Send USDC to many recipients in a single transaction.
     *
     * @dev Requirements:
     * - Caller must hold BILLING_ROLE in WhiteBeardOwner.
     * - `tos` and `amounts` must be the same non-zero length.
     * - Every recipient must be non-zero and every amount must be non-zero.
     * - Vault must hold at least the SUM of `amounts` (checked up front so the
     *   whole batch is all-or-nothing; a shortfall reverts before any transfer).
     *
     * @param tos     Recipients of the USDC.
     * @param amounts Amounts to send, index-aligned with `tos` (6-decimal USDC).
     */
    function disburseMany(
        address[] calldata tos,
        uint256[] calldata amounts
    ) external onlyBilling {
        uint256 len = tos.length;
        if (len != amounts.length) revert LengthMismatch();
        if (len == 0) revert EmptyBatch();

        // Validate inputs and total up front so the batch is all-or-nothing.
        uint256 total;
        for (uint256 i; i < len; ++i) {
            if (tos[i] == address(0)) revert InvalidAddress();
            if (amounts[i] == 0) revert InvalidAmount();
            total += amounts[i];
        }

        if (usdcToken.balanceOf(address(this)) < total) {
            revert InsufficientBalance();
        }

        for (uint256 i; i < len; ++i) {
            usdcToken.safeTransfer(tos[i], amounts[i]);
            emit Disbursed(tos[i], amounts[i], msg.sender);
        }
    }

    // ============================
    // ====== EMERGENCY DRAIN =====
    // ============================

    /**
     * @notice Emergency button: sweep the entire USDC balance to the treasury
     *         (the current WhiteBeardOwner.owner()).
     *
     * @dev Destination is always owner() — it cannot be chosen by the caller.
     *      Restricted to onlyOwner().
     */
    function emergencyWithdraw() external onlyOwner {
        address dest = whiteBeardOwner.owner();
        uint256 balance = usdcToken.balanceOf(address(this));
        if (balance == 0) revert NothingToWithdraw();

        usdcToken.safeTransfer(dest, balance);

        emit EmergencyWithdrawal(address(usdcToken), balance, dest);
    }

    /**
     * @notice Rescue the entire balance of an arbitrary ERC20 to the treasury
     *         (the current WhiteBeardOwner.owner()), e.g. a token sent here by
     *         mistake. Destination is always owner().
     *
     * @param token ERC20 token to sweep in full.
     */
    function emergencyWithdrawToken(address token) external onlyOwner {
        if (token == address(0)) revert InvalidAddress();

        address dest = whiteBeardOwner.owner();
        uint256 balance = IERC20(token).balanceOf(address(this));
        if (balance == 0) revert NothingToWithdraw();

        IERC20(token).safeTransfer(dest, balance);

        emit EmergencyWithdrawal(token, balance, dest);
    }

    // ============================
    // ===== VIEW / GETTERS =======
    // ============================

    /// @notice Current USDC balance held by the vault (6 decimals).
    function getUsdcBalance() external view returns (uint256) {
        return usdcToken.balanceOf(address(this));
    }

    /// @notice Current treasury address (live WhiteBeardOwner.owner()).
    function treasury() external view returns (address) {
        return whiteBeardOwner.owner();
    }

    /// @notice Whether `account` currently holds BILLING_ROLE.
    function isBilling(address account) external view returns (bool) {
        return
            whiteBeardOwner.hasRole(
                whiteBeardOwner.BILLING_ROLE(),
                account
            );
    }
}
