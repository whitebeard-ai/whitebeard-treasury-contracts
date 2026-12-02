// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";

contract SmokeTest is BaseTest {
    function test_stackDeployed() public view {
        assertEq(registry.factory(), address(factory));
        assertEq(registry.vault(), address(vault));
        assertTrue(registry.isSettlement(settlement));
        assertTrue(registry.isClient(address(quant)));
        assertEq(registry.currentOf(clientId), address(quant));
        assertEq(quant.clientKeyX(), clientKeyX);
    }

    function test_clientSignatureVerifies() public {
        _fundQuant(1_000 * USDC_UNIT);
        _recordDeposit(400 * USDC_UNIT);
        assertEq(quant.deposited(), 400 * USDC_UNIT);
        assertEq(quant.free(), 600 * USDC_UNIT);
        assertEq(quant.nonce(), 2); // the address proposal (F27) and the deposit
    }
}
