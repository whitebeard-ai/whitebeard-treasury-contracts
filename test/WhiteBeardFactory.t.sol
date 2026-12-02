// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {BaseTest} from "./Base.t.sol";
import {WhiteBeardFactory} from "../src/WhiteBeardFactory.sol";
import {WhiteBeard} from "../src/WhiteBeard.sol";
import {WhiteBeardRegistry} from "../src/WhiteBeardRegistry.sol";
import {WhiteBeardPayoutVault} from "../src/WhiteBeardPayoutVault.sol";

/// @dev SPEC.md section 3.2: deployed at onboarding by the deployer key or the Safe, key in the constructor, CREATE2.
contract WhiteBeardFactoryTest is BaseTest {
    uint256 internal constant D = 1_000 * USDC_UNIT;

    function test_deploy_onlyDeployerOrSafe() public {
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardFactory.NotDeployer.selector);
        factory.deploy(keccak256("x"), clientKeyX, clientKeyY);
        // F32: the operator, the key that funds contracts from the vault, can never create one
        vm.prank(operator);
        vm.expectRevert(WhiteBeardFactory.NotDeployer.selector);
        factory.deploy(keccak256("x"), clientKeyX, clientKeyY);
        vm.prank(safe);
        address q = factory.deploy(keccak256("x"), clientKeyX, clientKeyY);
        assertTrue(registry.isClient(q));
        assertEq(registry.currentOf(keccak256("x")), q, "the first deployment is the client's current contract");
        vm.prank(deployer);
        address q2 = factory.deploy(keccak256("x2"), clientKeyX, clientKeyY);
        assertTrue(registry.isClient(q2));
        // the deployer's one power is the first contract; successors are the operator's (same key) or the Safe's
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardFactory.NotDeployer.selector);
        factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("d"));
        // a removed deployer has no power; the Safe still deploys
        bytes32 role = registry.ROLE_DEPLOYER();
        vm.prank(safe);
        registry.removeRole(role);
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardFactory.NotDeployer.selector);
        factory.deploy(keccak256("x3"), clientKeyX, clientKeyY);
        vm.prank(safe);
        factory.deploy(keccak256("x3"), clientKeyX, clientKeyY);
    }

    /// F32, the finding that created the deployer role: with deploy in the operator's hands, a stolen operator key
    /// alone could invent a "client" with its own passkey, top it up from the vault and co-sign that contract's
    /// withdrawal and exit to its own wallet. Now the operator cannot create the contract; the deployer cannot fund
    /// one; and a contract the deployer creates obeys only the key it was given.
    function test_F32_stolenOperatorCannotMintAClientToFund() public {
        (uint256 tx_, uint256 ty) = vm.publicKeyP256(0x7EEF);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardFactory.NotDeployer.selector);
        factory.deploy(keccak256("ghost"), tx_, ty);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardFactory.NoCurrentContract.selector);
        factory.deploySuccessor(keccak256("ghost"), tx_, ty, keccak256("ghost-s"));
        // the deployer's key cannot move a cent of the vault
        _fund(address(vault), D);
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardPayoutVault.NotOperator.selector);
        vault.topUp(address(quant), D);
    }

    function test_deploy_oncePerClient() public {
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardFactory.AlreadyDeployed.selector);
        factory.deploy(clientId, clientKeyX, clientKeyY);
    }

    function test_deploy_rejectsZeroKey() public {
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardFactory.ZeroKey.selector);
        factory.deploy(keccak256("y"), 0, clientKeyY);
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardFactory.ZeroKey.selector);
        factory.deploy(keccak256("y"), clientKeyX, 0);
    }

    function test_deploy_addressIsDeterministic() public {
        bytes32 id = keccak256("z");
        address predicted = factory.computeAddress(id, clientKeyX, clientKeyY, id);
        vm.prank(deployer);
        assertEq(factory.deploy(id, clientKeyX, clientKeyY), predicted);
    }

    function test_deploy_constructorState() public view {
        assertEq(address(quant.registry()), address(registry));
        assertEq(address(quant.verifier()), address(verifier));
        assertEq(address(quant.usdc()), address(usdc));
        assertEq(quant.clientId(), clientId);
        assertEq(quant.clientKeyX(), clientKeyX);
        assertEq(quant.clientKeyY(), clientKeyY);
        assertEq(quant.withdrawalAddress(), address(0));
        assertEq(quant.nonce(), 0);
        assertFalse(quant.clientFrozen());
        assertFalse(quant.adminFrozen());
    }

    function test_deploySuccessor_newKeySafeOnly_notRegisteredAsPrimary() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardFactory.KeyMismatch.selector);
        factory.deploySuccessor(clientId, nx, ny, keccak256("v2")); // a new key is the Safe's to deploy
        vm.prank(safe);
        address s = factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2"));
        assertTrue(registry.isClient(s));
        assertEq(registry.currentOf(clientId), address(quant), "a successor does not move the pointer by itself");
        assertEq(WhiteBeard(s).clientId(), clientId);
    }

    /// The pointer moves exactly when the funds do: on migration execution, not on proposal, not on cancel.
    function test_currentOf_movesOnMigration_notOnProposalOrCancel() public {
        _fundQuant(1_000 * USDC_UNIT);
        vm.prank(safe);
        address s = factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("v2"));
        vm.prank(safe);
        quant.migrate(s);
        assertEq(registry.currentOf(clientId), address(quant), "proposed is not moved");
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.cancelMigration(n, e, _assert(clientKey, _simpleDigest(quant, quant.CANCEL_MIGRATION_TYPEHASH(), n, e)));
        assertEq(registry.currentOf(clientId), address(quant), "canceled is not moved");
        vm.prank(safe);
        quant.migrate(s);
        skip(7 days);
        n = quant.nonce();
        e = _exp();
        vm.expectEmit(address(registry));
        emit WhiteBeardRegistry.CurrentContractChanged(clientId, address(quant), s);
        quant.acceptMigration(
            quant.pendingMigration(), n, e, _assert(clientKey, _acceptDigest(quant, quant.pendingMigration(), n, e))
        );
        assertEq(registry.currentOf(clientId), s, "moved with the funds");
        // a first deployment for this id is refused for ever after, by any factory
        vm.prank(deployer);
        vm.expectRevert(WhiteBeardFactory.AlreadyDeployed.selector);
        factory.deploy(clientId, clientKeyX, clientKeyY);
    }

    /// The fresh start after a compromised key (F36): the Safe deploys a contract with the client's NEW key, and
    /// the client moves the pointer to it by signing with the OLD key; the Safe alone cannot move it.
    function test_currentOf_freshStart_clientSignsSafeCannot() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(safe);
        address fresh = factory.deploySuccessor(clientId, nx, ny, keccak256("fresh"));
        // no Safe function moves the pointer: recordMigration is for the current contract only
        vm.prank(safe);
        vm.expectRevert(WhiteBeardRegistry.NotClient.selector);
        registry.recordMigration(fresh);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        bytes32 d = quant.hashTypedData(keccak256(abi.encode(quant.ACCEPT_FRESH_START_TYPEHASH(), fresh, n, e)));
        vm.prank(relayer);
        vm.expectEmit(true, true, true, true, address(registry));
        emit WhiteBeardRegistry.CurrentContractChanged(clientId, address(quant), fresh);
        quant.acceptFreshStart(fresh, n, e, _assert(clientKey, d));
        assertEq(registry.currentOf(clientId), fresh);
        assertFalse(quant.retired(), "no funds moved, nothing retired");
        // recordMigration is for client contracts only, and only the current one
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardRegistry.NotClient.selector);
        registry.recordMigration(fresh);
        vm.prank(address(quant)); // registered, but no longer current
        vm.expectRevert(WhiteBeardRegistry.NotCurrent.selector);
        registry.recordMigration(fresh);
    }

    /// A code upgrade across many clients: the operator stages same-key successors; only the Safe may name a
    /// successor with a different key (the fresh start after a compromised passkey).
    function test_deploySuccessor_operatorOnlyWithCurrentKey() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        vm.prank(stranger);
        vm.expectRevert(WhiteBeardFactory.NotDeployer.selector);
        factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("s"));
        vm.prank(operator);
        vm.expectRevert(WhiteBeardFactory.NoCurrentContract.selector);
        factory.deploySuccessor(keccak256("nobody"), clientKeyX, clientKeyY, keccak256("s"));
        vm.prank(operator);
        vm.expectRevert(WhiteBeardFactory.KeyMismatch.selector);
        factory.deploySuccessor(clientId, nx, ny, keccak256("s"));
        vm.prank(operator);
        address s = factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("s"));
        assertTrue(registry.isClient(s));
        assertEq(WhiteBeard(s).clientKeyX(), clientKeyX);
        assertEq(registry.currentOf(clientId), address(quant), "staging moves nothing");
        // the Safe may still deploy a new-key successor
        vm.prank(safe);
        address fresh = factory.deploySuccessor(clientId, nx, ny, keccak256("fresh"));
        assertEq(WhiteBeard(fresh).clientKeyX(), nx);
        // the operator's successor is a valid migration target; the Safe decides the migration
        vm.prank(safe);
        quant.migrate(s);
        assertEq(quant.pendingMigration(), s);
    }

    /// The operator tracks a key rotation: after the client's new key is active, the successor must carry it.
    function test_deploySuccessor_operatorFollowsActiveKey() public {
        (uint256 nx, uint256 ny) = vm.publicKeyP256(0x5EC0);
        uint256 n = quant.nonce();
        uint256 e = _exp();
        quant.rotateClientKey(nx, ny, n, e, _assert(clientKey, _rotateDigest(quant, nx, ny, n, e)));
        vm.prank(operator);
        address early = factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("a")); // old key still active
        assertEq(WhiteBeard(early).clientKeyX(), clientKeyX);
        skip(24 hours);
        vm.prank(operator);
        vm.expectRevert(WhiteBeardFactory.KeyMismatch.selector);
        factory.deploySuccessor(clientId, clientKeyX, clientKeyY, keccak256("b")); // the old key is dead
        vm.prank(operator);
        address late = factory.deploySuccessor(clientId, nx, ny, keccak256("b"));
        assertEq(WhiteBeard(late).clientKeyX(), nx);
    }

    function test_quant_hasNoReceiveOrFallback() public {
        vm.deal(stranger, 1 ether);
        vm.prank(stranger);
        (bool ok,) = address(quant).call{value: 1 ether}("");
        assertFalse(ok, "ETH must be refused");
        vm.prank(stranger);
        (ok,) = address(quant).call(abi.encodeWithSignature("execute(address,bytes)", stranger, ""));
        assertFalse(ok, "unknown selectors must revert");
    }
}
