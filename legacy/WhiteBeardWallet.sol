// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

/// @notice Minimal interface of WhiteBeardOwner that this wallet depends on.
interface IWhiteBeardOwner {
    function owner() external view returns (address);
    function hasRole(bytes32 role, address account) external view returns (bool);
    function BILLING_ROLE() external view returns (bytes32);
    function whiteBeardDividendAddress() external view returns (address);
    function whiteBeardDividendBps() external view returns (uint256);
}

contract WhiteBeardWallet {
    using SafeERC20 for IERC20;

    // =======================
    // ======= ERRORS ========
    // =======================

    error InvalidAddress();
    error NotOwner();
    error NotBilling();
    error InvalidAmount();
    error InsufficientBalance();
    error TransferFailed(); // In case something super weird happens
    error ZeroInvoice();    // Invoice amount zero is suspicious

    // =======================
    // ======= EVENTS ========
    // =======================

    /// @notice Emitted when an invoice is successfully settled.
    /// amountTotal is the amountUsd passed in, in 6-decimal USDC units.
    /// amountToTreasury and amountToDividend are post-split actual transfers.
    event InvoiceSettled(
        string invoiceId,
        uint256 volumeUsd,
        uint256 feeUsd,
        uint256 amountTotal,
        uint256 amountToTreasury,
        uint256 amountToDividend,
        address treasury,
        address dividend
    );

    /// @notice Emitted when owner forcibly withdraws tokens.
    event EmergencyWithdrawal(
        address indexed token,
        uint256 amount,
        address indexed to
    );

    // ============================
    // ===== PUBLIC STATE =========
    // ============================

    /// @notice Company Name 
    string public companyName;
    /// @notice Global authority contract for roles and payout config.
    IWhiteBeardOwner public immutable whiteBeardOwner;
    /// @notice USDC token this wallet holds for billing.
    IERC20 public immutable usdcToken;

    // ============================
    // ======== MODIFIERS =========
    // ============================

    /// @notice Restricts to the WhiteBeard owner wallet (cold control wallet).
    modifier onlyOwner() {
        if (msg.sender != whiteBeardOwner.owner()) {
            revert NotOwner();
        }
        _;
    }

    /// @notice Restricts to billing role (ops wallet).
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

    /// @param _companyName Name of the company
    /// @param _whiteBeardOwnerAddress Deployed WhiteBeardOwner contract address
    /// @param _usdcTokenAddress Address of USDC token for settlement
    constructor(
        string memory _companyName,
        address _whiteBeardOwnerAddress,
        address _usdcTokenAddress
    ) {
        if (
            _whiteBeardOwnerAddress == address(0) ||
            _usdcTokenAddress == address(0)
        ) {
            revert InvalidAddress();
        }

        companyName = _companyName;
        whiteBeardOwner = IWhiteBeardOwner(_whiteBeardOwnerAddress);
        usdcToken = IERC20(_usdcTokenAddress);
    }

    // ============================
    // ==== BILLING / INVOICING ===
    // ============================

    /**
     * @notice Called by billing (ops) to settle a daily invoice.
     *
     * @dev Requirements:
     * - Caller must have BILLING_ROLE in WhiteBeardOwner.
     * - This wallet must have enough USDC to cover `amountUsd` (no partials).
     * - USDC uses 6 decimals, so all USD-like values should already be 1e6-scaled.
     *
     * @param invoiceId        Off-chain invoice identifier (for audit/tracking).
     * @param volumeUsd        Trade volume in USD terms (6 decimals).
     * @param feeUsd           Fee in USD terms (6 decimals).
     * @param amountUsd        Amount to actually transfer out (6 decimals).
     */
    function settleInvoice(
        string calldata invoiceId,
        uint256 volumeUsd,
        uint256 feeUsd,
        uint256 amountUsd
    ) external onlyBilling {
        if (amountUsd == 0) revert ZeroInvoice();

        uint256 balance = usdcToken.balanceOf(address(this));
        if (balance < amountUsd) revert InsufficientBalance();

        // Read payout config from WhiteBeardOwner at execution time.
        address treasury = whiteBeardOwner.owner();
        address dividend = whiteBeardOwner.whiteBeardDividendAddress();
        uint256 bps = whiteBeardOwner.whiteBeardDividendBps();

        // Calculate the split.
        // divAmount = amountUsd * bps / 10000
        uint256 amountToDividend = 0;
        uint256 amountToTreasury = amountUsd;

        if (bps != 0) {
            // multiply before divide, standard bps math
            uint256 rawDividend = (amountUsd * bps) / 10000;

            // Just in case of rounding: treasury gets the remainder
            amountToDividend = rawDividend;
            amountToTreasury = amountUsd - rawDividend;

            // tiny sanity: if dividend address is zero but bps > 0, that's misconfig
            if (dividend == address(0)) {
                // safer to block than to burn user funds
                revert InvalidAddress();
            }
        }

        // Transfer to dividend first (if any)
        if (amountToDividend > 0) {
            usdcToken.safeTransfer(dividend, amountToDividend);
        }

        // Transfer remainder to treasury (required, cannot be zero if amountUsd > 0)
        if (amountToTreasury > 0) {
            usdcToken.safeTransfer(treasury, amountToTreasury);
        } else {
            // If somehow 100% bps (10000) and we miscalc remainder negative (can't in uint),
            // but we guard logical impossible fallback anyway.
            revert TransferFailed();
        }

        emit InvoiceSettled(
            invoiceId,
            volumeUsd,
            feeUsd,
            amountUsd,
            amountToTreasury,
            amountToDividend,
            treasury,
            dividend
        );
    }

    // ============================
    // ====== EMERGENCY DRAIN =====
    // ============================

    /**
     * @notice Emergency withdrawal of any ERC20 by the WhiteBeard owner wallet.
     *
     * Security:
     * - restricted to onlyOwner() (the owner() defined in WhiteBeardOwner).
     *
     * @param token Address of ERC20 token to transfer (e.g. USDC)
     * @param to Recipient of the funds (usually treasury, can be arbitrary)
     * @param amount Amount of tokens to withdraw, full ERC20 decimals
     */
    function emergencyWithdrawToken(
        address token,
        address to,
        uint256 amount
    ) external onlyOwner {
        if (token == address(0) || to == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();

        IERC20(token).safeTransfer(to, amount);

        emit EmergencyWithdrawal(token, amount, to);
    }

    // ============================
    // ===== VIEW / GETTERS =======
    // ============================

    /**
     * @notice Return current USDC balance in this wallet.
     * @dev 6 decimals (USDC).
     */
    function getUsdcBalance() external view returns (uint256) {
        return usdcToken.balanceOf(address(this));
    }
}