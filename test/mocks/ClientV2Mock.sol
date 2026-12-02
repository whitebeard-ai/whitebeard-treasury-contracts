// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {WhiteBeardRegistry} from "../../src/WhiteBeardRegistry.sol";

/// @dev Stands in for a future, different version of the client contract: different code, the same
///      interface a predecessor reads during `migrate` and calls during `_executeMigration`.
contract ClientV2Mock {
    WhiteBeardRegistry public immutable registry;
    bytes32 public immutable clientId;
    uint256 public clientKeyX;
    uint256 public clientKeyY;
    bool public retired;
    address public migratedFrom;
    uint256 public deposited;
    uint256 public swept;
    uint256 public v2Marker = 2;
    address public withdrawalAddress;

    constructor(address registry_, bytes32 clientId_, uint256 x, uint256 y) {
        registry = WhiteBeardRegistry(registry_);
        clientId = clientId_;
        clientKeyX = x;
        clientKeyY = y;
    }

    function receiveMigration(uint256 deposited_, uint256 swept_, address withdrawalAddress_) external {
        require(registry.isClient(msg.sender), "not quant");
        require(migratedFrom == address(0), "already");
        migratedFrom = msg.sender;
        deposited += deposited_;
        swept += swept_;
        if (withdrawalAddress == address(0)) withdrawalAddress = withdrawalAddress_;
    }

    function balance() external view returns (uint256) {
        return IERC20(registry.usdc()).balanceOf(address(this));
    }
}

/// @dev A second factory, as a future audited release would be. Test-only: anyone may deploy.
contract FactoryV2Mock {
    WhiteBeardRegistry public immutable registry;

    constructor(address registry_) {
        registry = WhiteBeardRegistry(registry_);
    }

    function deploy(bytes32 clientId, uint256 x, uint256 y) external returns (address q) {
        q = address(new ClientV2Mock(address(registry), clientId, x, y));
        registry.registerClient(q);
    }
}
