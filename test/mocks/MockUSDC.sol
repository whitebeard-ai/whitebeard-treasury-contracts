// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/// @dev Six-decimal USDC stand-in for unit tests, with Circle-style blacklisting for the W17/W18 rows.
contract MockUSDC is ERC20 {
    mapping(address => bool) public blacklisted;

    constructor() ERC20("USD Coin", "USDC") {}

    function decimals() public pure override returns (uint8) {
        return 6;
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function setBlacklisted(address account, bool value) external {
        blacklisted[account] = value;
    }

    function _update(address from, address to, uint256 value) internal override {
        require(!blacklisted[from] && !blacklisted[to], "Blacklistable: account is blacklisted");
        super._update(from, to, value);
    }
}

/// @dev Any other ERC-20, for the rescue rows.
contract MockToken is ERC20 {
    constructor() ERC20("Other", "OTH") {}

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
