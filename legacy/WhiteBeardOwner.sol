// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import {Ownable2Step} from "openzeppelin-contracts/contracts/access/Ownable2Step.sol";
import {Ownable} from "openzeppelin-contracts/contracts/access/Ownable.sol";
import {AccessControl} from "openzeppelin-contracts/contracts/access/AccessControl.sol";

/**
 * ____________________________
 * Description:
 * WhiteBeard Owner Contract - Centralized control for WhiteBeard wallets
 * - `BILLING_ROLE` is a role for ops / finance to invoice clients.
 * - Only the owner can grant or revoke BILLING_ROLE.
 * - `DEFAULT_ADMIN_ROLE` is held by the owner
 * __________________________________
 */
contract WhiteBeardOwner is Ownable2Step, AccessControl {
    
    // =================================
    // ========== CONSTANTS ============
    // =================================

    // Role that allows billing actions in child contracts
    bytes32 public constant BILLING_ROLE = keccak256("BILLING_ROLE");

    // =================================
    // =========== EVENTS ==============
    // =================================

    event DividendConfigUpdated(address dividendAddress, uint256 dividendBps);
    event BillingRoleGranted(address indexed account);
    event BillingRoleRevoked(address indexed account);

    // =================================
    // ===== PUBLIC STATE VARIABLES ====
    // =================================

    // WhiteBeard Dividend Contract Address
    address public whiteBeardDividendAddress;
    // WhiteBeard Dividend Percent Share (in basis points, e.g., 1000 = 10%)
    uint256 public whiteBeardDividendBps;

    // ============================
    // ======== CONSTRUCTOR =======
    // ============================

    constructor(address _ownerWallet, address _billingWallet) Ownable(_ownerWallet) {
        require(_ownerWallet != address(0), "owner addr zero");
        require(_billingWallet != address(0), "billing addr zero");

        // Initially set the dividend address to owner wallet
        whiteBeardDividendAddress = _ownerWallet;
        // Initially set the dividend bps to 0
        whiteBeardDividendBps = 0;

        emit DividendConfigUpdated(_ownerWallet, 0);

        // Give DEFAULT_ADMIN_ROLE to the owner only
        _grantRole(DEFAULT_ADMIN_ROLE, _ownerWallet);

        // Set up role admin relationships:
        //
        // BILLING_ROLE's admin is DEFAULT_ADMIN_ROLE.
        // Only addresses with DEFAULT_ADMIN_ROLE can grant/revoke BILLING_ROLE.
        //
        // Since ONLY the owner has DEFAULT_ADMIN_ROLE, ONLY the owner can rotate billing.
        _setRoleAdmin(BILLING_ROLE, DEFAULT_ADMIN_ROLE);

        // grant billing to the initial billing wallet
        _grantRole(BILLING_ROLE, _billingWallet);
    }

    // ============================
    // ========= SETTERS ==========
    // ============================

    /**
     * @notice Set the WhiteBeard Dividend Contract Address
     *
     * @param _address The address of the WhiteBeard Dividend Contract
     */
    function setWhiteBeardDividendAddress(address _address) external onlyOwner {
        require(_address != address(0), "Invalid address");
        whiteBeardDividendAddress = _address;
        emit DividendConfigUpdated(_address, whiteBeardDividendBps);
    }

    /**
     * @notice Set the WhiteBeard Dividend Basis Points
     *
     * @param _bps The basis points to set for the WhiteBeard Dividend
     */
    function setWhiteBeardDividendBps(uint256 _bps) external onlyOwner {
        require(_bps <= 10000, "Invalid basis points");
        whiteBeardDividendBps = _bps;
        emit DividendConfigUpdated(whiteBeardDividendAddress, _bps);
    }

    /**
     * @notice Grant billing role to a new ops wallet.
     * Only callable by the owner.
     */
    function grantBillingRole(address account) external onlyOwner {
        _grantRole(BILLING_ROLE, account);
        emit BillingRoleGranted(account);
    }

    /**
     * @notice Revoke billing role from an ops wallet.
     * Only callable by the owner.
     */
    function revokeBillingRole(address account) external onlyOwner {
        _revokeRole(BILLING_ROLE, account);
        emit BillingRoleRevoked(account);
    }

    // ============================
    // ======= ETH GUARD ==========
    // ============================

    /**
     * @dev Fallback function to ensure ETH is never accepted.
     */
    receive() external payable {
        revert("ETH not accepted");
    }

    /**
     * @dev Fallback function to ensure ETH with data is never accepted.
     */
    fallback() external payable {
        revert("ETH not accepted");
    }
}