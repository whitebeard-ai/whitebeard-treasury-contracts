// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {WhiteBeard} from "./WhiteBeard.sol";
import {WhiteBeardRegistry} from "./WhiteBeardRegistry.sol";

/// @title WhiteBeardFactory
/// @author WhiteBeard
/// @notice Deploys `WhiteBeard` client contracts with CREATE2 and records each deployment in the registry.
///         Every client, whatever their type, gets the same contract from this factory, and the client's
///         approval key (the public key of their passkey) is passed to the constructor, so there is never a
///         moment at which a client contract exists without its owner's key. The registry's deployer key (the
///         back office, at onboarding) or the admin Safe deploys a client's first contract; the operator never
///         does (F32): the key that funds client contracts from the vault must not be the key that can create
///         one, or a stolen operator could invent a "client" nobody enrolled and pay the vault out to itself
///         through it. A further contract for the same client (a successor) is deployed by the operator only
///         with the client's current key, so that a code upgrade across many clients can be staged
///         automatically, and by the admin Safe with any key.
/// @dev The factory holds no state of its own. After every deployment it calls `registry.registerClient`,
///      which records which factory deployed the contract (`factoryOf`, hence `isClient`) and, for a client's
///      first contract, makes it the id's current contract (`currentOf`); `deploy` consults the registry so
///      that a client id gets exactly one first deployment across every factory ever registered. This factory
///      embeds one fixed version of the `WhiteBeard` bytecode; a new version is a new factory, registered by
///      the admin Safe after a 7-day timelock, and reaches an existing client only through a migration the
///      client accepts. The deployment address depends on the client id, the key, the registry and the salt,
///      so it is computable before deployment (`computeAddress`) and recomputable afterward; only this
///      factory can ever produce a contract at that address.
/// @custom:security-contact info@whitebeard.ai
contract WhiteBeardFactory {
    // ---------------------------------------------------------------- errors

    /// @notice The caller may not deploy: a first contract needs the registry's deployer or its admin Safe, a
    ///         successor the operator or the admin Safe.
    error NotDeployer();
    /// @notice A contract already exists for this client id (in the registry, whichever factory made it).
    error AlreadyDeployed();
    /// @notice The operator may deploy a successor only for a client id that already has a current contract.
    error NoCurrentContract();
    /// @notice The operator may deploy a successor only with the client's current active key; a successor with
    ///         a different key is the admin Safe's to deploy.
    error KeyMismatch();
    /// @notice One or both coordinates of the client key are zero. A zero coordinate marks an absent key
    ///         throughout the system, so no key with one is ever accepted.
    error ZeroKey();

    // ---------------------------------------------------------------- events

    /// @notice A client contract was deployed.
    /// @param clientId the client's identifier (see `deploy`)
    /// @param client   the address of the new contract
    /// @param keyX     the x coordinate of the client's P-256 public key, as set in the constructor
    /// @param keyY     the y coordinate of the client's P-256 public key, as set in the constructor
    event ClientDeployed(bytes32 indexed clientId, address indexed client, uint256 keyX, uint256 keyY);

    // ---------------------------------------------------------------- immutables

    /// @notice The registry every deployed contract obeys, the source of the deployer roles, and the record
    ///         of every deployment.
    WhiteBeardRegistry public immutable registry;

    // ---------------------------------------------------------------- constructor

    /// @notice Binds the factory to its registry. The factory becomes able to deploy only once the admin Safe
    ///         registers it there (`setFactory` for the first factory, a 7-day proposal for any later one).
    /// @param registry_ the address of the deployed `WhiteBeardRegistry`
    constructor(address registry_) {
        registry = WhiteBeardRegistry(registry_);
    }

    // ---------------------------------------------------------------- deployment

    /// @notice Deploys a client's first contract, with the client's approval key in its constructor.
    /// @dev Callable by the registry's deployer key or admin Safe, never by the operator (F32). Refused if the
    ///      registry already has a current contract for the id, whichever factory deployed it. The id is the
    ///      CREATE2 salt. Registers the contract (`registerClient`, which also makes it the id's current
    ///      contract) and emits the key so that anyone holding the client's enrolled public key can confirm the
    ///      contract was given the right one. Order of checks: caller (an installed deployer, or the admin
    ///      Safe), no current contract for the id, non-zero key.
    /// @param clientId the client's identifier, unique per client; a 128-bit UUID is placed in the low 16
    ///                 bytes of the `bytes32` with the high 16 bytes zero
    /// @param keyX     the x coordinate of the client's P-256 public key; must be non-zero
    /// @param keyY     the y coordinate of the client's P-256 public key; must be non-zero
    /// @return client  the address of the new contract
    function deploy(bytes32 clientId, uint256 keyX, uint256 keyY) external returns (address client) {
        address deployer_ = registry.deployer();
        if ((msg.sender != deployer_ || deployer_ == address(0)) && msg.sender != registry.safe()) {
            revert NotDeployer();
        }
        if (registry.currentOf(clientId) != address(0)) revert AlreadyDeployed();
        if (keyX == 0 || keyY == 0) revert ZeroKey();
        client = address(new WhiteBeard{salt: clientId}(address(registry), clientId, keyX, keyY));
        registry.registerClient(client);
        emit ClientDeployed(clientId, client, keyX, keyY);
    }

    /// @notice Deploys an additional contract for an existing client id, with any salt.
    /// @dev Two uses. (1) The successor of a migration: the same client id and the same key as the contract
    ///      it replaces. The operator may deploy these, but only with the key the client's current contract
    ///      holds (`activeClientKey` of `registry.currentOf(clientId)`), so a code upgrade across many clients
    ///      can be staged by WhiteBeard's automated service (the Controller) while the migrations themselves
    ///      remain the admin Safe's decision; a same-key successor obeys nobody but the client, so the operator
    ///      gains no power by creating one. (2) A fresh contract with a new key for a client whose key can no
    ///      longer be trusted, after they have emptied the old one: admin Safe only, since here the key chosen
    ///      matters. Registered like any other client contract, but the id keeps pointing at its current
    ///      contract until the migration completes or the client accepts the fresh start (`acceptFreshStart`,
    ///      F36). Order of checks: the caller is the admin Safe, or else an installed operator, for whom the id
    ///      must have a current contract whose active key equals (`keyX`, `keyY`); then the non-zero key.
    /// @param clientId the client's identifier, as in `deploy`
    /// @param keyX     the x coordinate of the client's P-256 public key; must be non-zero
    /// @param keyY     the y coordinate of the client's P-256 public key; must be non-zero
    /// @param salt     the CREATE2 salt; any value not used before for the same client id and key, since the
    ///                 address is derived from all of them and CREATE2 reverts on an occupied address
    /// @return client  the address of the new contract
    function deploySuccessor(bytes32 clientId, uint256 keyX, uint256 keyY, bytes32 salt)
        external
        returns (address client)
    {
        if (msg.sender != registry.safe()) {
            address operator_ = registry.operator();
            if (msg.sender != operator_ || operator_ == address(0)) revert NotDeployer();
            address current = registry.currentOf(clientId);
            if (current == address(0)) revert NoCurrentContract();
            (uint256 x, uint256 y) = WhiteBeard(current).activeClientKey();
            if (keyX != x || keyY != y) revert KeyMismatch();
        }
        if (keyX == 0 || keyY == 0) revert ZeroKey();
        client = address(new WhiteBeard{salt: salt}(address(registry), clientId, keyX, keyY));
        registry.registerClient(client);
        emit ClientDeployed(clientId, client, keyX, keyY);
    }

    // ---------------------------------------------------------------- views

    /// @notice The address a deployment with these arguments would have, or has.
    /// @dev Standard CREATE2 derivation: `keccak256(0xff ‖ this ‖ salt ‖ keccak256(initCode))`, where the
    ///      init code is the `WhiteBeard` creation code followed by the ABI-encoded constructor arguments.
    ///      For `deploy` the salt equals the client id. Because this factory's address is part of the
    ///      formula, no other party can ever produce a contract at the returned address. Used to recompute
    ///      and reconcile addresses; a client's address is published only once their contract exists.
    /// @param clientId the client's identifier
    /// @param keyX     the x coordinate of the client's P-256 public key
    /// @param keyY     the y coordinate of the client's P-256 public key
    /// @param salt     the CREATE2 salt (`clientId` for `deploy`)
    /// @return the CREATE2 address
    function computeAddress(bytes32 clientId, uint256 keyX, uint256 keyY, bytes32 salt)
        external
        view
        returns (address)
    {
        bytes32 initHash = keccak256(
            abi.encodePacked(type(WhiteBeard).creationCode, abi.encode(address(registry), clientId, keyX, keyY))
        );
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, initHash)))));
    }
}
