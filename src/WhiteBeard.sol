// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

import {WebAuthn} from "webauthn-sol/WebAuthn.sol";
import {FCL_Elliptic_ZZ} from "FreshCryptoLib/FCL_elliptic.sol";
import {WhiteBeardWebAuthnVerifier} from "./WhiteBeardWebAuthnVerifier.sol";

import {WhiteBeardRegistry} from "./WhiteBeardRegistry.sol";

/// @title WhiteBeard
/// @author WhiteBeard
/// @notice One contract per client, holding that client's USDC. The contract, not WhiteBeard, decides where the
///         USDC may go, and the complete list is short.
///         Where USDC can go:
///           - to the client's own registered withdrawal address;
///           - to WhiteBeard's allowlisted settlement addresses, up to what the client has moved into their
///             trading account;
///           - to WhiteBeard's treasury and dividend pool, for service fees, out of the client's free funds only;
///           - to a successor contract from an audited factory, in a migration the client signs for.
///         Where USDC cannot go:
///           - anywhere else, for anyone, WhiteBeard's own administrators included.
///         What this contract does not have:
///           - no owner;
///           - no emergency withdrawal;
///           - no arbitrary transfer;
///           - no upgrade: the code is immutable.
///         Everything a client or WhiteBeard can do here is listed below, with its bounds, so that anyone, a
///         client, an auditor or an attacker, can see in advance exactly what each key can and cannot do.
/// @dev
///      THE ACCOUNTING. Two counters, and three figures derived from them.
///        - `deposited` is the client's net funding of their trading account: raised by `recordDeposit`, lowered
///          when funding is taken back out (`recordWithdrawalToWallet`, a forced exit) or
///          reversed by the admin Safe for a credit that did not happen (`reverseDeposit`).
///        - `swept` is what WhiteBeard has taken out of the contract as backing, net of what it has put back.
///        - `backing = max(0, deposited − swept)` is what WhiteBeard may still sweep; `owed = max(0, swept −
///          deposited)` is what WhiteBeard must return; `free = balance − backing` belongs to the client.
///        Money WhiteBeard puts in (`topUp`) first repays `swept`, then raises `deposited`: it is always backing
///        and never the client's free funds, so WhiteBeard cannot pay a client's gains twice.
///
///      WHO SIGNS WHAT. Every client instruction is an EIP-712 struct signed by the client's P-256 passkey, a
///      WebAuthn assertion verified on-chain against the key this contract holds, bound to WhiteBeard's relying
///      party id, carrying a sequential nonce and an expiry. An instruction that pays the client or lowers
///      `deposited` also needs WhiteBeard's co-signature: the registry's operator (an ECDSA signature over the
///      same digest) or the admin Safe as the caller. A payout co-signed by the operator counts against the
///      client's 24-hour cap; above it only the admin Safe may execute. Every payout goes to the registered
///      withdrawal address, read from storage and never an argument, and nowhere else.
///
///      WHAT THE CLIENT CAN DO, with their key alone unless stated.
///          Can:
///            - move free funds into their trading account (`recordDeposit`);
///            - take funding back out of their trading account into free funds (`recordWithdrawalToWallet`,
///              co-signed); the contract itself only lowers `deposited`, and whatever part of that funding
///              WhiteBeard had already swept shows as `owed` and is returned by a `topUp` from the payout vault in
///              the same operation, so the client's free balance rises by the full amount;
///            - be paid their free funds (`exit`, co-signed), to the registered address. This is the only way
///              USDC leaves to the client short of a forced exit: a trading-account withdrawal is always two
///              instructions, `recordWithdrawalToWallet` and then `exit`;
///            - register or change the withdrawal address, active after 24 hours;
///            - rotate their key, active after 24 hours;
///            - cancel a pending address change or key rotation at any time, frozen or not;
///            - cancel a key recovery the admin Safe started, at any time during its 72 hours, frozen or not:
///              the client's veto over WhiteBeard;
///            - cancel a migration the admin Safe proposed, at any time, frozen or not;
///            - accept a migration after its 7 days, the only way this client's funds ever move to new code;
///            - after a key compromise, point their client id at a fresh contract the admin Safe deployed with
///              their new key (`acceptFreshStart`), signed with the old key, at once, frozen or not: no funds
///              move, and the Safe cannot move the pointer without them (F36);
///            - pull the forced-exit switch (`requestForcedExit`), under pause and any freeze: if WhiteBeard acts
///              on none of their instructions for 30 days, anyone may send the entire balance to the registered
///              address with no co-signature and no cap; any co-signed payout clears it;
///            - stop everything at once if they suspect their key is compromised (`clientFreeze`): they press the
///              freeze button in the dashboard or the "this was not me" link in any security notification, and
///              WhiteBeard's operator (or the admin Safe) calls it for them immediately, with no human in the
///              loop; it blocks every payout and every address or key change signed by the client key, while
///              deposits and sweeps continue (top-ups do not); only the admin Safe lifts it, after verifying the
///              owner's identity, which is why pressing it gains an attacker nothing.
///          Cannot:
///            - take money out from under their trading-account balance: payouts of backing need a
///              trading-account debit and WhiteBeard's co-signature, and `exit` is bounded by free funds;
///            - pay any address other than their registered withdrawal address;
///            - use an address or key change before its 24 hours, or an instruction twice or after its expiry;
///            - move money or change the address or key while frozen (cancels and the forced-exit request stay
///              allowed);
///            - accept a migration while frozen;
///            - shorten any delay, or unfreeze themselves.
///
///      WHAT WHITEBEARD CAN DO, and the bound on each power.
///        - Operator (automated key).
///          Can:
///            - co-sign payouts to the registered address, up to the client's daily cap;
///            - sweep backing to allowlisted settlement addresses, within its own daily total across all clients;
///            - set the client's own freeze.
///          Cannot:
///            - pay any address other than the client's registered address;
///            - touch the client's free funds;
///            - lift a freeze;
///            - change the client's key or withdrawal address;
///            - move money to new code;
///            - create a client contract: a client's first contract is deployed by the registry's deployer key
///              or the admin Safe, never by the operator, so the key that funds contracts from the vault
///              cannot also invent one to fund (F32).
///        - Admin Safe (a multi-signature wallet).
///          Can:
///            - co-sign a payout of any amount, to the registered address only;
///            - sweep backing of any amount, to the allowlist only;
///            - lower `deposited` (`reverseDeposit`), which can only turn backing into the client's free funds;
///            - set and lift both freezes;
///            - propose a key recovery, active after 72 hours, which the client may cancel at any time;
///            - propose a migration, which the client may cancel at any time or accept after 7 days;
///              nobody but the client can complete it;
///            - move a mistakenly sent non-USDC token to itself.
///          Cannot:
///            - send USDC to any address that is not the registered address, the allowlist, the treasury, the
///              dividend pool or a registered successor;
///            - take the client's free funds;
///            - shorten any delay;
///            - install a key the client did not accept;
///            - move the client to new code without the client's signature;
///            - point the client's id at another contract without the client's signature;
///            - block the forced exit with its own freeze or the pause.
///        - Guardian Safe and freezer key (compliance).
///          Can:
///            - set the admin freeze. When one of these two keys sets it, the contract marks it a compliance
///              hold, and a compliance hold is the one freeze that also blocks the forced exit. The same freeze
///              set by the admin Safe is not a compliance hold and does not block the exit.
///          Cannot:
///            - unfreeze, pay, sweep or change anything;
///            - keep a compliance hold in place against the admin Safe: `clearAdminFreeze` lifts the freeze and
///              the hold together; and the guardian alone may release the hold (`releaseComplianceHold`, F26)
///              without lifting the freeze, so a hold set by a stolen freezer key cannot lock clients in even
///              if the admin Safe will not clear it.
///          So blocking a client's exit for good takes the admin Safe and the guardian acting together: the
///          guardian to set the hold, the admin Safe to leave it in place, and the guardian not to release it.
///        - Billing key.
///          Can:
///            - settle an invoice out of the client's free funds, paid to the treasury Safe and the dividend pool,
///              up to the client's 24-hour billing cap (registry.dailyBillingCap).
///          Cannot:
///            - reach backing;
///            - pay any other address;
///            - take more than the cap from one client in one window.
///        - Payout vault and settlement addresses.
///          Can:
///            - put USDC in as backing (`topUp`).
///          Cannot:
///            - take anything out.
///
///      IF THINGS GO WRONG. Each case is bounded by the rules above; none depends on WhiteBeard's goodwill.
///        - The client's passkey is stolen: payouts can go only to the registered address, which is the
///          owner's; a new address or key waits 24 hours, during which the owner is alerted and can freeze and
///          cancel with the same key; after identity verification the admin Safe installs the owner's new key
///          (72 hours; the stolen key may cancel, in which case the Safe clears the freeze and co-signs the owner's
///          exit to their own address instead).
///        - The client's passkey is lost: the admin Safe installs the owner's new key after 72 hours.
///        - WhiteBeard's operator key is stolen: it can only pay clients their own money, to their own
///          addresses, within the caps, and sweep backing to WhiteBeard's own addresses within its total; the
///          admin Safe removes it at once.
///        - WhiteBeard's billing key is stolen: it can only move each client's free funds, up to the billing cap
///          per client per day, into WhiteBeard's own treasury Safe and dividend pool; every settlement is an
///          event, the admin Safe removes the key at once, and what was taken is refunded.
///        - WhiteBeard's admin Safe is stolen: it can sweep backing to WhiteBeard's own addresses and freeze, and
///          nothing else on its own; every registry change it proposes waits its delay, during which the guardian
///          may veto it; it cannot install a key or move funds to new code without the client's signature; if it
///          refuses to co-sign, every client leaves with their whole balance by the forced exit after 30 days,
///          which ignores its pause and its freeze. With a colluding client it can release that client's backing
///          as free funds without a trading-account debit (`reverseDeposit`, or co-signing
///          `recordWithdrawalToWallet`) and pay it to that client's registered address above the cap: bounded by
///          the USDC in that one contract, recovered from the trading account off-chain, and never another
///          client's money.
///        - WhiteBeard disappears or stops cooperating: the same forced exit.
///        - A defect in this code: the registry is paused, which stops every outflow but not the forced exit nor
///          a migration; a fixed successor is audited, its factory registered after 7 days, and each client
///          signs to move, or stays.
///        - A compliance hold: the guardian or the freezer freezes the client's contract; USDC can still arrive;
///          the admin Safe lifts the freeze, and the guardian alone may release the hold.
///
///      DELAYS, fixed in this contract and unchangeable:
///        - withdrawal address change: 24 hours;
///        - key rotation by the client: 24 hours;
///        - key recovery by the admin Safe: 72 hours;
///        - migration: 7 days before the client may accept; no deadline after that, and nobody but the client
///          completes it;
///        - forced exit: 30 days;
///        - payout cap window: 24 hours;
///        - billing cap window: 24 hours (charged in the registry, one window per client contract).
///
///      WHAT IS READ FROM THE REGISTRY AT CALL TIME, never stored here: the role holders, the caps, the
///      settlement allowlist, the fee split and the pause. This contract stores only what belongs to one client.
///
///      WHAT CANNOT HAPPEN HERE:
///        - ETH cannot arrive: there is no `receive` or `fallback`;
///        - USDC can never be rescued by anyone; only tokens sent here by mistake can, and only to the admin Safe;
///          USDC sent to a retired contract is not stuck either: anyone may forward it to the client's current
///          contract (`forwardToCurrent`), and nowhere else;
///        - no instruction runs twice or after its expiry: one sequential nonce per contract;
///        - no key that is not a point on the P-256 curve is ever installed, by anyone.
/// @custom:security-contact info@whitebeard.ai
contract WhiteBeard is EIP712 {
    using SafeERC20 for IERC20;

    // ---------------------------------------------------------------- errors

    /// @notice The caller is not the registry's admin Safe.
    error NotSafe();
    /// @notice The caller is neither the registry's operator nor its admin Safe.
    error NotOperatorOrSafe();
    /// @notice The caller is none of the admin Safe, the guardian and the freezer.
    error NotFreezeAuthority();
    /// @notice The caller is not the guardian Safe.
    error NotGuardian();
    /// @notice A sweep was not initiated by the admin Safe or the operator (directly or through the registry's batch).
    error NotRegistryOrSweeper();
    /// @notice A top-up came from an address that is neither the payout vault nor a settlement destination.
    error NotVaultOrSettlement();
    /// @notice The address is not a client contract deployed by a registered factory, or carries another client id.
    error NotClient();
    /// @notice The WebAuthn assertion is malformed, made for another relying party, or not signed by the client's
    ///         active key over this instruction.
    error BadClientSignature();
    /// @notice The co-signature is not the operator's, or no operator is installed and the caller is not the admin
    ///         Safe.
    error BadCoSignature();
    /// @notice The instruction's nonce is not the contract's current nonce (a replay, or two instructions in flight).
    error BadNonce();
    /// @notice The instruction's expiry has passed.
    error Expired();
    /// @notice The client's own freeze is set.
    error ClientFrozen();
    /// @notice WhiteBeard's admin freeze is set on this client.
    error AdminFrozen();
    /// @notice The registry is paused.
    error IsPaused();
    /// @notice This contract has migrated to a successor and accepts only views, freezes, token rescue and
    ///         `forwardToCurrent`.
    error Retired();
    /// @notice `forwardToCurrent` is for a retired contract only; a live one pays out through its own functions.
    error NotRetired();
    /// @notice The registry names no other current contract for this client id to forward to.
    error NoCurrentContract();
    /// @notice The amount is zero.
    error AmountZero();
    /// @notice The amount exceeds `free()`, the client's unpledged funds.
    error ExceedsFree();
    /// @notice The amount exceeds `deposited`.
    error ExceedsDeposited();
    /// @notice A sweep exceeds `backing()`.
    error ExceedsBacking();
    /// @notice An operator-co-signed payout would exceed the client's 24-hour cap; the admin Safe must execute it
    ///         instead.
    error ExceedsDailyCap();
    /// @notice No withdrawal address is registered yet.
    error NoWithdrawalAddress();
    /// @notice The sweep destination is not on the registry's settlement allowlist.
    error NotSettlement();
    /// @notice The address is zero.
    error ZeroAddress();
    /// @notice One or both coordinates of the key are zero; a valid P-256 public key never is.
    error ZeroKey();
    /// @notice The key is not a point on the P-256 curve, so no signature could ever verify against it.
    error InvalidKey();
    /// @notice A change of this kind is already pending; cancel it first.
    error ChangePending();
    /// @notice There is no pending change of this kind.
    error NothingPending();
    /// @notice The delay has not yet elapsed.
    error TooEarly();
    /// @notice The proposed successor was not deployed by a registered factory, is this contract, carries another
    ///         client id, or is retired.
    error NotSuccessor();
    /// @notice The successor does not hold this contract's active client key, when proposed or when the
    ///         migration executes (the key may have changed in between).
    error KeyMismatch();
    /// @notice The successor has already received a migration.
    error AlreadyMigrated();
    /// @notice A fresh start needs a successor carrying a different key; a same-key successor is reached by a
    ///         migration.
    error SameKey();
    /// @notice USDC can never be rescued; only other tokens sent here by mistake.
    error UsdcNotRescuable();
    /// @notice A compliance hold (an admin freeze set by the guardian or the freezer) blocks the forced exit.
    error ComplianceHold();
    /// @notice The contract holds no USDC to pay out.
    error NoBalance();
    /// @notice The caller is not the registry's billing address, or none is installed.
    error NotBilling();
    /// @notice The registry has no treasury address set.
    error NoTreasury();
    /// @notice The dividend share is non-zero but the registry has no dividend pool set.
    error NoDividend();

    // ---------------------------------------------------------------- events

    /// @notice The client pledged `amount` of free funds to their trading account; `deposited` rose.
    /// @param nonce the instruction's nonce
    /// @param amount the amount pledged, in USDC units (6 decimals)
    /// @param deposited the counter after the change
    event DepositRecorded(uint256 indexed nonce, uint256 amount, uint256 deposited);

    /// @notice The admin Safe lowered `deposited` without the client, for a trading-account credit that did not happen.
    /// @param amount the amount reversed
    /// @param deposited the counter after the change
    /// @param by the caller
    event DepositReversed(uint256 amount, uint256 deposited, address indexed by);

    /// @notice The client took `amount` of funding back out of their trading account into free funds; `deposited` fell.
    ///         This call moved no USDC; any part WhiteBeard had swept comes back as a `ToppedUp` in the same operation.
    /// @param nonce the instruction's nonce
    /// @param amount the amount, in USDC units
    /// @param mt5Ref the hash of the operation reference the trading-account debit carries as its comment
    /// @param deposited the counter after the change
    event WithdrawalToWalletRecorded(uint256 indexed nonce, uint256 amount, bytes32 mt5Ref, uint256 deposited);

    /// @notice Free funds were paid to the client's registered withdrawal address.
    /// @param nonce the instruction's nonce
    /// @param amount the amount paid, in USDC units
    /// @param recipient the registered withdrawal address
    /// @param bySafe true when the admin Safe executed it, false when the operator co-signed
    event Exited(uint256 indexed nonce, uint256 amount, address indexed recipient, bool bySafe);

    /// @notice WhiteBeard moved backing to a settlement destination.
    /// @param amount the amount swept, in USDC units
    /// @param to the settlement destination
    /// @param initiator the admin Safe or the operator
    /// @param swept the counter after the change
    event Swept(uint256 amount, address indexed to, address indexed initiator, uint256 swept);

    /// @notice WhiteBeard placed USDC into the contract as backing: `swept` was repaid first, the rest raised
    ///         `deposited`.
    /// @param amount the amount received, in USDC units
    /// @param from the payout vault or a settlement address
    /// @param swept the counter after the change
    /// @param deposited the counter after the change
    event ToppedUp(uint256 amount, address indexed from, uint256 swept, uint256 deposited);

    /// @notice The client proposed a new withdrawal address; it becomes active after the delay.
    /// @param newAddress the proposed address
    /// @param activeFrom the timestamp from which it may be used
    event WithdrawalAddressProposed(address indexed newAddress, uint64 activeFrom);

    /// @notice A pending withdrawal address became the registered address.
    /// @param newAddress the address now in force
    event WithdrawalAddressActivated(address indexed newAddress);

    /// @notice A pending withdrawal address change was canceled or discarded.
    /// @param cancelledAddress the address that will not become active
    event WithdrawalAddressChangeCancelled(address indexed cancelledAddress);

    /// @notice A new client key was proposed, by the client (rotation) or by the admin Safe (recovery).
    /// @param keyX the x coordinate of the proposed P-256 public key
    /// @param keyY the y coordinate
    /// @param activeFrom the timestamp from which it may be used
    /// @param bySafe true for an admin Safe recovery, false for a client rotation
    event ClientKeyProposed(uint256 keyX, uint256 keyY, uint64 activeFrom, bool bySafe);

    /// @notice A key became the client's active key (also emitted once at deployment).
    /// @param keyX the x coordinate of the active P-256 public key
    /// @param keyY the y coordinate
    event ClientKeyActivated(uint256 keyX, uint256 keyY);

    /// @notice A pending key change was canceled or discarded.
    event ClientKeyChangeCancelled();

    /// @notice The client's own freeze was set, at the client's request (the freeze button in the dashboard or the
    ///         "this was not me" link in a security notification), by WhiteBeard's operator or by the admin Safe.
    ///         The client key itself never calls `clientFreeze`.
    /// @param by the operator or the admin Safe that set it for the client
    event ClientFrozenBy(address indexed by);

    /// @notice The admin Safe lifted the client's own freeze after verifying the owner's identity. Any pending
    ///         address change or client key rotation was discarded with it (each with its own cancel event).
    event ClientFreezeCleared();

    /// @notice WhiteBeard's admin freeze was set on this client.
    /// @param by the admin Safe, the guardian or the freezer
    /// @param complianceHold true when the freeze is a compliance hold (set by the guardian or the freezer), which also
    ///                       blocks the forced exit
    event AdminFrozenBy(address indexed by, bool complianceHold);

    /// @notice The admin Safe lifted the admin freeze and any compliance hold.
    event AdminFreezeCleared();
    /// @notice The guardian released the compliance hold; the admin freeze itself stays in place.
    event ComplianceHoldReleased();

    /// @notice The client started the forced-exit clock.
    /// @param nonce the instruction's nonce
    /// @param executableFrom the timestamp from which `executeForcedExit` may run if WhiteBeard has not acted
    event ForcedExitRequested(uint256 indexed nonce, uint64 executableFrom);

    /// @notice A pending forced-exit request was cleared.
    /// @param byWhiteBeardAction true when a co-signed payout for the client cleared it, false when the client
    ///                           canceled
    event ForcedExitCancelled(bool byWhiteBeardAction);

    /// @notice The forced exit paid the entire balance to the registered withdrawal address.
    /// @param amount the amount paid, in USDC units
    /// @param recipient the registered withdrawal address
    /// @param backingReturned the part of the amount that was backing the trading account; WhiteBeard debits the
    ///                        trading account by this figure
    /// @param deposited the counter after the change
    event ForcedExited(uint256 amount, address indexed recipient, uint256 backingReturned, uint256 deposited);

    /// @notice The admin Safe proposed a successor contract; the client may cancel during the delay.
    /// @param successor the proposed successor
    /// @param activeFrom the timestamp from which the client may accept
    event MigrationProposed(address indexed successor, uint64 activeFrom);

    /// @notice The client canceled a proposed migration.
    /// @param successor the successor that will not receive the funds
    event MigrationCancelled(address indexed successor);

    /// @notice The balance and counters moved to the successor; this contract is retired.
    /// @param successor the successor contract
    /// @param balance the USDC transferred
    /// @param deposited the `deposited` counter handed over
    /// @param swept the `swept` counter handed over
    event Migrated(address indexed successor, uint256 balance, uint256 deposited, uint256 swept);

    /// @notice The client pointed their id at a fresh contract with a new key (F36); nothing moved here, and this
    ///         contract is no longer the client's current one.
    /// @param successor the contract the client id now points to
    event FreshStartAccepted(address indexed successor);

    /// @notice This contract received a predecessor's counters (its USDC follows in the same transaction).
    /// @param predecessor the contract migrating here
    /// @param deposited the `deposited` counter received
    /// @param swept the `swept` counter received
    /// @param withdrawalAddress the payout address carried over and now in force here, zero if the
    ///        predecessor had none in force or this contract already had its own
    event MigrationReceived(address indexed predecessor, uint256 deposited, uint256 swept, address withdrawalAddress);

    /// @notice USDC that arrived on this retired contract was forwarded to the client's current contract.
    /// @param current the client's current contract, from the registry
    /// @param amount the amount forwarded, in USDC units
    event ForwardedToCurrent(address indexed current, uint256 amount);

    /// @notice A non-USDC token sent here by mistake was moved to the admin Safe.
    /// @param token the token
    /// @param amount the amount moved
    /// @param to the admin Safe
    event TokenRescued(address indexed token, uint256 amount, address indexed to);

    /// @notice An invoice was settled out of the client's free funds, split between the treasury Safe and the dividend
    ///         pool. The fields are those of WhiteBeard's earlier wallet contract, so existing indexers are unchanged.
    /// @param invoiceId        WhiteBeard's invoice reference
    /// @param volumeUsd        the traded volume the invoice covers, as the invoice service states it
    /// @param feeUsd           the fee the invoice states
    /// @param amountTotal      the amount settled, in USDC units (6 decimals)
    /// @param amountToTreasury the part paid to the treasury Safe
    /// @param amountToDividend the part paid to the dividend pool
    /// @param treasury         the treasury Safe at the time of settlement
    /// @param dividend         the dividend pool at the time of settlement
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

    // ---------------------------------------------------------------- typehashes
    //
    // The EIP-712 type of each client instruction. A client signs `hashTypedData(keccak256(abi.encode(TYPEHASH,
    // fields...)))` as the WebAuthn challenge; every type carries the nonce and the expiry.
    // One typehash per pair of lines under its one-line notice, whatever the length, so the list reads evenly.

    // forgefmt: disable-start
    /// @notice The EIP-712 typehash of the `recordDeposit` instruction.
    bytes32 public constant RECORD_DEPOSIT_TYPEHASH =
        keccak256("RecordDeposit(uint256 amount,uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `recordWithdrawalToWallet` instruction.
    bytes32 public constant RECORD_WITHDRAWAL_TYPEHASH =
        keccak256("RecordWithdrawalToWallet(uint256 amount,bytes32 mt5Ref,uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `exit` instruction.
    bytes32 public constant EXIT_TYPEHASH =
        keccak256("Exit(uint256 amount,uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `changeWithdrawalAddress` instruction.
    bytes32 public constant CHANGE_ADDRESS_TYPEHASH =
        keccak256("ChangeWithdrawalAddress(address newAddress,uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `cancelWithdrawalAddressChange` instruction.
    bytes32 public constant CANCEL_ADDRESS_TYPEHASH =
        keccak256("CancelWithdrawalAddressChange(uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `rotateClientKey` instruction.
    bytes32 public constant ROTATE_KEY_TYPEHASH =
        keccak256("RotateClientKey(uint256 keyX,uint256 keyY,uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `cancelKeyChange` instruction.
    bytes32 public constant CANCEL_KEY_TYPEHASH =
        keccak256("CancelKeyChange(uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `cancelMigration` instruction.
    bytes32 public constant CANCEL_MIGRATION_TYPEHASH =
        keccak256("CancelMigration(uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `acceptMigration` instruction.
    bytes32 public constant ACCEPT_MIGRATION_TYPEHASH =
        keccak256("AcceptMigration(address successor,uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `acceptFreshStart` instruction.
    bytes32 public constant ACCEPT_FRESH_START_TYPEHASH =
        keccak256("AcceptFreshStart(address successor,uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `requestForcedExit` instruction.
    bytes32 public constant REQUEST_FORCED_EXIT_TYPEHASH =
        keccak256("RequestForcedExit(uint256 nonce,uint256 expiresAt)");
    /// @notice The EIP-712 typehash of the `cancelForcedExit` instruction.
    bytes32 public constant CANCEL_FORCED_EXIT_TYPEHASH =
        keccak256("CancelForcedExit(uint256 nonce,uint256 expiresAt)");
    // forgefmt: disable-end

    // ---------------------------------------------------------------- constants

    /// @notice Delay before a proposed withdrawal address becomes active.
    uint64 public constant ADDRESS_CHANGE_DELAY = 24 hours;
    /// @notice Delay before a client-proposed key becomes active.
    uint64 public constant KEY_ROTATION_DELAY = 24 hours;
    /// @notice The dead man's switch: if WhiteBeard acts on none of the client's instructions for this long after
    ///         a forced-exit request, the whole balance goes to the registered address without a co-signature.
    uint64 public constant FORCED_EXIT_DELAY = 30 days;
    /// @notice Delay before an admin-Safe-proposed key (recovery) becomes active.
    uint64 public constant KEY_RECOVERY_DELAY = 72 hours;
    /// @notice Delay before the client may accept a proposed migration.
    uint64 public constant MIGRATION_DELAY = 7 days;
    /// @notice Length of the payout-cap window (`_consumeDailyCap`): operator-co-signed payouts are summed per fixed
    ///         window of this length.
    uint64 public constant WINDOW = 24 hours;

    // ---------------------------------------------------------------- immutables

    /// @notice The registry this contract obeys, read at call time: the role holders, the caps, the settlement
    ///         allowlist, the fee split and the pause. The delays in this contract are its own constants.
    WhiteBeardRegistry public immutable registry;
    /// @notice The stateless WebAuthn verifier, copied from the registry at deployment.
    WhiteBeardWebAuthnVerifier public immutable verifier;
    /// @notice The USDC token.
    IERC20 public immutable usdc;
    /// @notice The client's identifier, as given to the factory (by convention a 128-bit UUID in the low 16 bytes).
    ///         The registry maps it to the client's current contract (`currentOf`); a successor carries the same id.
    bytes32 public immutable clientId;

    // ---------------------------------------------------------------- client key

    /// @notice The x coordinate of the client's P-256 public key in storage. `activeClientKey()` is the key in force:
    ///         a matured pending key counts before it is written here.
    uint256 public clientKeyX;
    /// @notice The y coordinate of the client's P-256 public key in storage (see `clientKeyX`).
    uint256 public clientKeyY;
    /// @notice The x coordinate of a proposed key, zero when none is pending.
    uint256 public pendingKeyX;
    /// @notice The y coordinate of a proposed key.
    uint256 public pendingKeyY;
    /// @notice The timestamp from which the proposed key may be used.
    uint64 public keyActiveFrom;
    /// @notice Who proposed the pending key. True: the admin Safe (`recoverClientKey`, 72 h), which lands even
    ///         while the client is frozen, because that is exactly when a lost or stolen key must be replaced;
    ///         the current key may still cancel it at any time (the client's veto over the Safe). False: the
    ///         client (`rotateClientKey`, 24 h), held behind any freeze and discarded by `clearClientFreeze`,
    ///         because a rotation signed during a freeze is more likely a thief's than the owner's.
    bool public pendingKeyBySafe;

    // ---------------------------------------------------------------- withdrawal address

    /// @notice The registered withdrawal address in storage, zero until the client registers one: the only destination
    ///         of `exit` and the forced exit. `activeWithdrawalAddress()` is the address in force: a matured pending
    ///         address counts before it is written here.
    address public withdrawalAddress;
    /// @notice A proposed withdrawal address, zero when none is pending.
    address public pendingWithdrawalAddress;
    /// @notice The timestamp from which the proposed withdrawal address may be used.
    uint64 public withdrawalActiveFrom;

    // ---------------------------------------------------------------- counters

    /// @notice The client's net funding of their trading account, in USDC units.
    uint256 public deposited;
    /// @notice What WhiteBeard has taken out of this contract, net of top-ups, in USDC units.
    uint256 public swept;
    /// @notice The nonce the next client instruction must carry; one sequential counter per contract.
    uint256 public nonce;

    // ---------------------------------------------------------------- freezes, migration

    /// @notice The client's own freeze (`clientFreeze`): blocks everything the client key can do that moves money or
    ///         changes where it can go, and top-ups; deposits and sweeps continue. Lifted only by the admin Safe.
    bool public clientFrozen;
    /// @notice WhiteBeard's hold on this client (`adminFreeze`): blocks every money flow, sweeps, top-ups, deposits and
    ///         billing included, and holds pending client changes. The client's cancels, the forced exit (unless the
    ///         freeze is a compliance hold) and the fresh start stay open. Lifted only by the admin Safe.
    bool public adminFrozen;
    /// @notice Set when the guardian or the freezer admin-freezes this client, never by the admin Safe. The one
    ///         freeze that blocks a forced exit, since a hostile admin Safe does not hold those keys. Cleared by
    ///         the admin Safe with the freeze, or released on its own by the guardian (F26).
    bool public complianceHold;
    /// @notice True once this contract has migrated to a successor (`acceptMigration`). Set once, never cleared; from
    ///         then on only views, freezes, the sync helpers, `rescueToken` and `forwardToCurrent` work.
    bool public retired;
    /// @notice The proposed successor, zero when none is pending.
    address public pendingMigration;
    /// @notice The timestamp from which the client may accept the migration.
    uint64 public migrationActiveFrom;
    /// @notice The predecessor this contract received a migration from (`receiveMigration`), zero if none. Set once: a
    ///         contract receives at most one migration in its life.
    address public migratedFrom;

    // ---------------------------------------------------------------- forced exit

    /// @notice When the client asked for a forced exit; zero when none is pending.
    uint64 public forcedExitRequestedAt;

    // ---------------------------------------------------------------- daily cap window

    /// @notice Start of the current payout-cap window.
    uint64 public capWindowStart;
    /// @notice Operator-co-signed payouts so far in the current window, in USDC units.
    uint256 public withdrawnInWindow;

    // ---------------------------------------------------------------- constructor

    /// @notice Deployed by a registered factory with the client's approval key already in place, so there is never a
    ///         moment at which the contract exists without its owner's key. The verifier and the USDC token are read
    ///         from the registry once and fixed.
    /// @param registry_ the address of the deployed `WhiteBeardRegistry`
    /// @param clientId_ the client's identifier (by convention a 128-bit UUID in the low 16 bytes)
    /// @param keyX      the x coordinate of the client's P-256 public key; must be non-zero
    /// @param keyY      the y coordinate of the client's P-256 public key; must be non-zero
    constructor(address registry_, bytes32 clientId_, uint256 keyX, uint256 keyY) EIP712("WhiteBeard", "1") {
        _requireValidKey(keyX, keyY);
        registry = WhiteBeardRegistry(registry_);
        verifier = WhiteBeardWebAuthnVerifier(registry.verifier());
        usdc = IERC20(registry.usdc());
        clientId = clientId_;
        clientKeyX = keyX;
        clientKeyY = keyY;
        emit ClientKeyActivated(keyX, keyY);
    }

    // ================================================================ views

    /// @notice USDC physically held by this contract. A chain fact; the only figure here that is not a counter.
    /// @return the USDC balance of this contract, in USDC units (6 decimals)
    function balance() public view returns (uint256) {
        return usdc.balanceOf(address(this));
    }

    /// @notice What WhiteBeard may still sweep: the part of the client's trading-account funding that is still in
    ///         this contract. deposited − swept, floored at zero. Falls when WhiteBeard sweeps and
    ///         when the client takes funding back out of their trading account.
    /// @return max(0, deposited − swept), in USDC units
    function backing() public view returns (uint256) {
        return deposited > swept ? deposited - swept : 0;
    }

    /// @notice What WhiteBeard must return to this contract: swept − deposited, floored at zero. Arises
    ///         when the client withdraws funding from their trading account after WhiteBeard swept it (the sweep was
    ///         legitimate at the time; the client has since reclaimed the money). Settled by topUp
    ///         from the vault, which WhiteBeard's off-chain service calls before completing such a withdrawal. Only
    ///         one of backing() and owed() is ever non-zero. The client's true available figure is
    ///         free() + owed().
    /// @return max(0, swept − deposited), in USDC units
    function owed() public view returns (uint256) {
        return swept > deposited ? swept - deposited : 0;
    }

    /// @notice What belongs to the client right now and is physically present: balance − backing,
    ///         floored at zero. The bound on recordDeposit and exit.
    /// @return max(0, balance − backing), in USDC units
    function free() public view returns (uint256) {
        uint256 b = balance();
        uint256 bk = backing();
        return b > bk ? b - bk : 0;
    }

    /// @notice The withdrawal address in force. A pending change that has waited its 24 hours and is
    ///         not held behind a freeze counts as active even before storage is rewritten (lazy
    ///         promotion, see _syncWithdrawalAddress). Zero until the client registers one.
    /// @return the address every payout goes to, or zero
    function activeWithdrawalAddress() public view returns (address) {
        if (_pendingAddressMatured()) {
            return pendingWithdrawalAddress;
        }
        return withdrawalAddress;
    }

    /// @notice The P-256 public key every client instruction is verified against: the two 256-bit
    ///         coordinates of the owner's passkey. A pending rotation or recovery that has matured counts
    ///         from the first second, before storage is rewritten, so the old key is dead the moment the
    ///         new one is due.
    /// @return x the x coordinate of the key in force
    /// @return y the y coordinate of the key in force
    function activeClientKey() public view returns (uint256 x, uint256 y) {
        if (_pendingKeyMatured()) return (pendingKeyX, pendingKeyY);
        return (clientKeyX, clientKeyY);
    }

    /// @notice The EIP-712 domain separator: name "WhiteBeard", version "1", this chain, this
    ///         contract. Every client has their own, so a signature for one client's contract is
    ///         meaningless on another's or on another chain.
    /// @return the EIP-712 domain separator of this contract
    function domainSeparator() external view returns (bytes32) {
        return _domainSeparatorV4();
    }

    // ================================================================ digests (what the client signs)

    /// @notice The EIP-712 digest for a struct hash built with one of the public typehashes:
    ///         keccak256("\x19\x01" ‖ domainSeparator ‖ structHash). This digest is what the client's
    ///         passkey signs as the WebAuthn challenge and what the operator co-signs with ECDSA. The
    ///         dashboard calls this to show the client exactly what they are about to approve.
    /// @param structHash keccak256 of the ABI-encoded typehash and fields of one instruction
    /// @return the EIP-712 digest the client signs and the operator co-signs
    function hashTypedData(bytes32 structHash) public view returns (bytes32) {
        return _hashTypedDataV4(structHash);
    }

    // ================================================================ client money instructions
    //
    // Every function in this block takes (nonce_, expiresAt, auth): the client's EIP-712 instruction
    // and the WebAuthn assertion over its digest. Order of checks, the same in every client instruction:
    // liveness and freezes, then nonce and expiry (_consume), then the preconditions of state and the
    // amount bounds, then the signature(s). The one check ahead of the nonce is recordDeposit's requirement
    // of a registered or pending payout address. So a replay fails as BadNonce and a stale signature as
    // Expired before the amount or the signature is looked at. A revert leaves the nonce untouched, so an
    // instruction whose transfer failed can be relayed again with the same signature.

    /// @notice The client moves `amount` of their free funds into their trading account. USDC does not move:
    ///         `deposited` rises, so `backing` rises and `free` falls by the same amount. WhiteBeard's off-chain
    ///         service credits the trading account only after this event is confirmed. Allowed under the client's own
    ///         freeze (deposits are harmless to the owner), refused under pause and admin freeze. Refused until a
    ///         payout address is registered or at least pending (F27): money in the trading account can only ever
    ///         come back through that address, and the forced exit needs it, so no client holds a balance with no
    ///         way out. Bound: amount ≤ free(), so the client can never pledge money that is not in the contract or
    ///         that WhiteBeard may already sweep.
    /// @param amount    the amount pledged, in USDC units (6 decimals); greater than zero and at most `free()`
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function recordDeposit(uint256 amount, uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth)
        external
    {
        _live();
        if (registry.paused()) revert IsPaused();
        if (adminFrozen) revert AdminFrozen();
        if (withdrawalAddress == address(0) && pendingWithdrawalAddress == address(0)) revert NoWithdrawalAddress();
        _consume(nonce_, expiresAt);
        if (amount == 0) revert AmountZero();
        if (amount > free()) revert ExceedsFree();
        _requireClient(hashTypedData(keccak256(abi.encode(RECORD_DEPOSIT_TYPEHASH, amount, nonce_, expiresAt))), auth);
        deposited += amount;
        emit DepositRecorded(nonce_, amount, deposited);
    }

    /// @notice The client takes `amount` back out of their trading account into their own free funds. This
    ///         function moves no USDC: it lowers `deposited`, so `backing` falls and `free` rises. The part of that
    ///         funding still in the contract becomes free at once; any part WhiteBeard had already swept shows as
    ///         `owed()` (swept > deposited) and WhiteBeard's off-chain service returns it with `topUp` from the
    ///         payout vault in the same operation, so the client's free balance rises by the full `amount`. Needs
    ///         the client's signature AND a co-signature (operator ECDSA over the same digest, or the Safe as
    ///         msg.sender), because WhiteBeard must first have debited the trading account. `mt5Ref` is the hash
    ///         of the operation reference that the debit carries as its comment, so the client signs it before the
    ///         debit exists and the debit is tied to this instruction and no other. Bound: amount ≤ deposited, so
    ///         profit above the funding is topped up by WhiteBeard before it can be recorded as the client's
    ///         (WhiteBeard's automated service, the Controller, tops up `owed + max(0, amount − backing)` before the
    ///         debit). The funds then leave only through `exit`. Refused under any freeze or pause.
    /// @param amount    the amount taken back out of the trading account, in USDC units; greater than zero and at
    ///                  most `deposited`
    /// @param mt5Ref    the hash of the operation reference the trading-account debit carries as its comment
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    /// @param coSignature the operator's ECDSA signature over the same digest; ignored when the admin Safe calls
    function recordWithdrawalToWallet(
        uint256 amount,
        bytes32 mt5Ref,
        uint256 nonce_,
        uint256 expiresAt,
        WebAuthn.WebAuthnAuth calldata auth,
        bytes calldata coSignature
    ) external {
        _liveForClientOutflow();
        _consume(nonce_, expiresAt);
        if (amount == 0) revert AmountZero();
        if (amount > deposited) revert ExceedsDeposited();
        bytes32 digest =
            hashTypedData(keccak256(abi.encode(RECORD_WITHDRAWAL_TYPEHASH, amount, mt5Ref, nonce_, expiresAt)));
        _requireClient(digest, auth);
        _requireCoSigner(digest, coSignature);
        deposited -= amount;
        _clearForcedExit(true);
        emit WithdrawalToWalletRecorded(nonce_, amount, mt5Ref, deposited);
    }

    /// @notice Pays `amount` of the client's free funds (never deposited, or already withdrawn from the trading
    ///         account) to the registered withdrawal address. The only payout to the client short of a forced exit:
    ///         funds withdrawn from the trading account pass through `recordWithdrawalToWallet` first and leave here.
    ///         No trading-account involvement, but still co-signed: WhiteBeard's off-chain service co-signs only up
    ///         to the cleared amount, so an unscreened inflow cannot be laundered through the registered wallet. The
    ///         destination is not an argument: it is the registered address in force, which only the client sets
    ///         and only 24 hours ahead (a matured pending change is promoted first), exactly as the forced exit pays
    ///         it. With the operator's co-signature the amount counts against the per-client 24-hour cap
    ///         (registry.dailyWithdrawalCap); the Safe as msg.sender may execute any amount and does not consume the
    ///         window. Bound: amount ≤ free(), so backing can never leave this way. `deposited` is untouched.
    ///         Refused under any freeze or pause.
    /// @param amount    the amount paid, in USDC units; greater than zero and at most `free()`
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    /// @param coSignature the operator's ECDSA signature over the same digest; ignored when the admin Safe calls
    function exit(
        uint256 amount,
        uint256 nonce_,
        uint256 expiresAt,
        WebAuthn.WebAuthnAuth calldata auth,
        bytes calldata coSignature
    ) external {
        _liveForClientOutflow();
        _consume(nonce_, expiresAt);
        if (amount == 0) revert AmountZero();
        if (amount > free()) revert ExceedsFree();
        address to = _registeredRecipient();
        bytes32 digest = hashTypedData(keccak256(abi.encode(EXIT_TYPEHASH, amount, nonce_, expiresAt)));
        _requireClient(digest, auth);
        bool bySafe = _requireCoSigner(digest, coSignature);
        if (!bySafe) _consumeDailyCap(amount);
        usdc.safeTransfer(to, amount);
        _clearForcedExit(true);
        emit Exited(nonce_, amount, to, bySafe);
    }

    // ================================================================ WhiteBeard money actions

    /// @notice The admin Safe lowers the counter without the client: a trading-account credit that was refused,
    ///         or timed out and was found absent, after `recordDeposit` had already raised the counter. The bound
    ///         is the counter as it stands, net of everything since; the figure itself comes from the automated
    ///         service's record of the failed credit. It turns backing into free funds, so it is a Safe action,
    ///         never the operator's: with the automated key alone, a thief who is also a client could exit
    ///         trading-account-backed money within the cap, or zero every client's backing at once with no way
    ///         back. WhiteBeard's off-chain service prepares the exact transaction for the Safe's signers to
    ///         approve. Refused on a retired contract: its counters are the record of what was migrated and must
    ///         stay as they were.
    /// @param amount the amount to take off `deposited`, in USDC units; greater than zero and at most `deposited`
    function reverseDeposit(uint256 amount) external {
        _live();
        if (msg.sender != registry.safe()) revert NotSafe();
        if (amount == 0) revert AmountZero();
        if (amount > deposited) revert ExceedsDeposited();
        deposited -= amount;
        emit DepositReversed(amount, deposited, msg.sender);
    }

    /// @notice WhiteBeard takes `amount` of backing (money the client has moved into their trading account) out of this
    ///         contract into one of its own addresses. The destination must be on the registry's
    ///         settlement allowlist (proposed by the admin Safe, active after 48 hours); nothing else is accepted. The
    ///         amount is bounded by backing(), so money the client never deposited cannot be touched.
    ///         Callers: the admin Safe for any amount; the operator within the registry's rolling
    ///         daily total (consumeOperatorSweepAllowance reverts above it); or the registry's
    ///         sweepMany batch on behalf of either, in which case the initiator is read from
    ///         registry.currentSweeper(). Refused under pause and admin freeze; continues under the
    ///         client's own freeze (a client's stop must not hold WhiteBeard's money hostage). `swept`
    ///         rises. The nightly loss sweep (max(0, backing − trading-account balance)) is what marks trading
    ///         losses into the contract: by moving money, never by editing a counter.
    /// @param amount the amount swept, in USDC units; greater than zero and at most `backing()`
    /// @param to     the destination; must be on the registry's settlement allowlist
    function sweep(uint256 amount, address to) external {
        _live();
        if (registry.paused()) revert IsPaused();
        if (adminFrozen) revert AdminFrozen();
        address initiator = msg.sender;
        if (msg.sender == address(registry)) initiator = registry.currentSweeper();
        address safe_ = registry.safe();
        address operator_ = registry.operator();
        if (initiator != safe_ && (initiator != operator_ || operator_ == address(0))) revert NotRegistryOrSweeper();
        if (amount == 0) revert AmountZero();
        if (!registry.isSettlement(to)) revert NotSettlement();
        if (amount > backing()) revert ExceedsBacking();
        if (initiator == operator_) registry.consumeOperatorSweepAllowance(amount);
        swept += amount;
        usdc.safeTransfer(to, amount);
        emit Swept(amount, to, initiator, swept);
    }

    /// @notice WhiteBeard puts USDC into this contract. Who: the payout vault (the automated service's path,
    ///         within the vault's caps) or a settlement address acting by hand; checked on `msg.sender`,
    ///         the immediate caller, so for the vault the operator's authority was already checked there.
    ///         How: pulls `amount` with `transferFrom`, so the caller approved it first.
    ///
    ///         What it does to the counters. Money WhiteBeard puts in is backing, never the client's free
    ///         funds: the amount first repays `swept` (what WhiteBeard had taken out), and whatever remains
    ///         raises `deposited`. Either way `backing` rises by the full amount and `free` does not move.
    ///         A top-up alone never raises `free`: profit becomes the client's only through
    ///         `recordWithdrawalToWallet` after the trading-account debit, and leaves only through `exit`.
    ///
    ///         When it is used: the nightly settlement (gains topped up here, losses swept out), settling
    ///         `owed()`, and the "top up first" step before a withdrawal from the trading account.
    ///
    ///         Refused under pause and under either freeze (F24): a frozen contract is under a hold or has a
    ///         key in doubt, so WhiteBeard places nothing into it and its counters stand still until the admin
    ///         Safe clears the freeze. A plain USDC transfer from anyone still lands and is new free money,
    ///         screened by the application like any inflow.
    /// @param amount the amount to pull from the caller, in USDC units (6 decimals); must be greater than zero
    function topUp(uint256 amount) external {
        _live();
        if (registry.paused()) revert IsPaused();
        if (adminFrozen) revert AdminFrozen();
        if (clientFrozen) revert ClientFrozen();
        if (msg.sender != registry.vault() && !registry.isSettlement(msg.sender)) revert NotVaultOrSettlement();
        if (amount == 0) revert AmountZero();
        usdc.safeTransferFrom(msg.sender, address(this), amount);
        uint256 repay = amount < swept ? amount : swept;
        swept -= repay;
        uint256 funded = amount - repay;
        if (funded > 0) deposited += funded;
        emit ToppedUp(amount, msg.sender, swept, deposited);
    }

    // ================================================================ withdrawal address (client, 24 h)

    /// @notice The client registers, or replaces, the one address every payout goes to. Signed by the
    ///         client key; the application screens the address with the wallet-screening provider
    ///         before offering it for signature. The new address sits as pendingWithdrawalAddress for
    ///         24 hours and becomes active only then (a replacement only while neither freeze is set, a
    ///         first address under anything but a compliance hold, see _pendingAddressMatured). One pending
    ///         change at a time; replace it by canceling first.
    ///         Refused under any freeze or pause: during a freeze the key is exactly what is no longer
    ///         trusted, and a thief is the one who wants a new address. The 24 hours are an alarm window:
    ///         the owner is notified of the change and can cancel it with the same key.
    /// @param newAddress the proposed withdrawal address; never zero
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function changeWithdrawalAddress(
        address newAddress,
        uint256 nonce_,
        uint256 expiresAt,
        WebAuthn.WebAuthnAuth calldata auth
    ) external {
        _liveForClientOutflow();
        _consume(nonce_, expiresAt);
        if (newAddress == address(0)) revert ZeroAddress();
        _syncWithdrawalAddress();
        if (pendingWithdrawalAddress != address(0)) revert ChangePending();
        _requireClient(
            hashTypedData(keccak256(abi.encode(CHANGE_ADDRESS_TYPEHASH, newAddress, nonce_, expiresAt))), auth
        );
        pendingWithdrawalAddress = newAddress;
        withdrawalActiveFrom = uint64(block.timestamp) + ADDRESS_CHANGE_DELAY;
        emit WithdrawalAddressProposed(newAddress, withdrawalActiveFrom);
    }

    /// @notice The client cancels a pending address change with the current key. Allowed while
    ///         frozen: canceling is defensive and is how the owner answers a thief's change. A matured
    ///         change is promoted first (_syncWithdrawalAddress), so an address already in force cannot
    ///         be "canceled" back.
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function cancelWithdrawalAddressChange(uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth)
        external
    {
        _live();
        _consume(nonce_, expiresAt);
        _syncWithdrawalAddress();
        if (pendingWithdrawalAddress == address(0)) revert NothingPending();
        _requireClient(hashTypedData(keccak256(abi.encode(CANCEL_ADDRESS_TYPEHASH, nonce_, expiresAt))), auth);
        address cancelled = pendingWithdrawalAddress;
        pendingWithdrawalAddress = address(0);
        withdrawalActiveFrom = 0;
        emit WithdrawalAddressChangeCancelled(cancelled);
    }

    /// @notice Anyone may write a matured pending address into storage. Purely housekeeping: the
    ///         withdrawals do the same lazily, and activeWithdrawalAddress() already answers correctly.
    function syncWithdrawalAddress() external {
        _syncWithdrawalAddress();
    }

    // ================================================================ client key (rotate 24 h, recover 72 h)

    /// @notice The client replaces their approval passkey with a new one (new device, planned
    ///         rotation). Signed by the CURRENT key; the new key waits 24 hours as pendingKey and is
    ///         then used by every instruction (lazy promotion via activeClientKey). Held behind any
    ///         freeze and discarded by clearClientFreeze: a rotation signed during a freeze is a
    ///         thief's most valuable move, since it would lock the owner out. One pending key at a
    ///         time; a key not on the curve is refused. Refused under any freeze or pause.
    /// @param keyX      the x coordinate of the new P-256 public key; non-zero, a point on the curve with keyY
    /// @param keyY      the y coordinate of the new P-256 public key
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function rotateClientKey(
        uint256 keyX,
        uint256 keyY,
        uint256 nonce_,
        uint256 expiresAt,
        WebAuthn.WebAuthnAuth calldata auth
    ) external {
        _liveForClientOutflow();
        _consume(nonce_, expiresAt);
        _requireValidKey(keyX, keyY);
        _syncClientKey();
        if (pendingKeyX != 0) revert ChangePending();
        _requireClient(hashTypedData(keccak256(abi.encode(ROTATE_KEY_TYPEHASH, keyX, keyY, nonce_, expiresAt))), auth);
        pendingKeyX = keyX;
        pendingKeyY = keyY;
        pendingKeyBySafe = false;
        keyActiveFrom = uint64(block.timestamp) + KEY_ROTATION_DELAY;
        emit ClientKeyProposed(keyX, keyY, keyActiveFrom, false);
    }

    /// @notice Lost passkey. After identity verification the admin Safe proposes the
    ///         owner's NEW passkey public key (read from their fresh enrollment; the Safe never holds a
    ///         key that can sign for the client). It waits 72 hours and then lands even while the
    ///         client is frozen, because a lost or stolen key must be replaceable without first
    ///         lifting the freeze that guards against it. Throughout the 72 hours the CURRENT key may
    ///         cancel (cancelKeyChange): that veto is what stops a compromised admin Safe from
    ///         installing its own key, and it is never weakened. Starting a recovery discards any
    ///         pending address change, since the old key may be in the wrong hands, and any pending
    ///         client rotation, each with its cancel event. A change that has already matured is
    ///         promoted first and kept (F33): a recovery replaces the key, it never reverses an address
    ///         or a key already in force.
    /// @param keyX the x coordinate of the owner's new P-256 public key; non-zero, a point on the curve with keyY
    /// @param keyY the y coordinate of the owner's new P-256 public key
    function recoverClientKey(uint256 keyX, uint256 keyY) external {
        _live();
        if (msg.sender != registry.safe()) revert NotSafe();
        _requireValidKey(keyX, keyY);
        _syncClientKey();
        _syncWithdrawalAddress(); // a matured address is in force and stays (F33)
        _dropPendingWithdrawalAddress(); // the old key may be in the wrong hands
        _dropPendingClientRotation(); // replaced, with its cancel event (F25)
        pendingKeyX = keyX;
        pendingKeyY = keyY;
        pendingKeyBySafe = true;
        keyActiveFrom = uint64(block.timestamp) + KEY_RECOVERY_DELAY;
        emit ClientKeyProposed(keyX, keyY, keyActiveFrom, true);
    }

    /// @notice Cancel a pending rotation or recovery with the current key. Always allowed, frozen or
    ///         not: the client key's veto over a Safe recovery is what keeps a compromised admin Safe
    ///         from taking over a client. A thief sharing the key can veto too; that
    ///         stalemate is resolved off-chain by exiting to the registered wallet,
    ///         never by weakening the veto.
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function cancelKeyChange(uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth) external {
        _live();
        _consume(nonce_, expiresAt);
        _syncClientKey();
        if (pendingKeyX == 0) revert NothingPending();
        _requireClient(hashTypedData(keccak256(abi.encode(CANCEL_KEY_TYPEHASH, nonce_, expiresAt))), auth);
        pendingKeyX = 0;
        pendingKeyY = 0;
        pendingKeyBySafe = false;
        keyActiveFrom = 0;
        emit ClientKeyChangeCancelled();
    }

    /// @notice Anyone may write a matured pending key into storage. Housekeeping only; activeClientKey()
    ///         already answers correctly and every instruction promotes lazily.
    function syncClientKey() external {
        _syncClientKey();
    }

    // ================================================================ freezes

    /// @notice The client's own emergency stop, set by the operator on the client's request (the
    ///         "this was not me" link, the dashboard button, a phone call) or by the Safe. Immediate.
    ///         Blocks everything a thief holding the client's key could do (payouts, own-wallet
    ///         withdrawals, address change, key rotation) and holds pending client changes behind it;
    ///         deposits and sweeps continue, top-ups do not (F24). Pressing it gains an attacker nothing, so it
    ///         needs no human in the loop. There is no unfreeze for the client key: see clearClientFreeze.
    ///         Promotes any change that has already matured before the freeze takes hold (F25): a freeze holds
    ///         a change that is still waiting and never reverses one that is already in force, so the key or
    ///         address the client was using up to this moment is the one the freeze and its clear act on.
    function clientFreeze() external {
        _requireOperatorOrSafe();
        _syncClientKey();
        _syncWithdrawalAddress();
        clientFrozen = true;
        emit ClientFrozenBy(msg.sender);
    }

    /// @notice Only the admin Safe lifts the client's freeze, after identity verification or as part of
    ///         a key recovery; never the client key, which may be in a thief's hands. Discards any
    ///         pending address change and any pending client rotation, so an attacker's change
    ///         "expires behind the freeze" without the owner having to race it. A pending Safe
    ///         recovery is kept. Reverts when the client is not frozen, so the call can never be used
    ///         to drop a client's pending changes outside a freeze; and anything that matured before the
    ///         freeze is promoted first, not dropped (F33), as the freeze functions themselves do (F25).
    function clearClientFreeze() external {
        if (msg.sender != registry.safe()) revert NotSafe();
        if (!clientFrozen) revert NothingPending();
        _syncClientKey(); // a matured Safe recovery lands; a client change held behind the freeze does not
        _syncWithdrawalAddress(); // no-op under the freeze, by construction (_pendingAddressMatured)
        _dropPendingWithdrawalAddress();
        _dropPendingClientRotation();
        clientFrozen = false;
        emit ClientFreezeCleared();
    }

    /// @notice WhiteBeard's own hold on this client (compliance, incident), set by the admin Safe, the
    ///         guardian Safe or the compliance freezer key. Immediate. Blocks every money flow, sweeps, top-ups,
    ///         deposits and billing included, and holds pending client changes; the client's cancels and the
    ///         forced exit (unless this is a compliance hold) stay open. Distinct from the client's freeze
    ///         because it exists for a different reason and is lifted on different grounds. Promotes any
    ///         change that has already matured before the freeze takes hold (F25, as clientFreeze).
    function adminFreeze() external {
        address guardian_ = registry.guardian();
        address freezer_ = registry.freezer();
        bool byCompliance = msg.sender == guardian_ || (msg.sender == freezer_ && freezer_ != address(0));
        if (msg.sender != registry.safe() && !byCompliance) revert NotFreezeAuthority();
        _syncClientKey();
        _syncWithdrawalAddress();
        adminFrozen = true;
        if (byCompliance) complianceHold = true; // never downgraded by a later Safe call
        emit AdminFrozenBy(msg.sender, complianceHold);
    }

    /// @notice Only the admin Safe lifts WhiteBeard's hold. Discards nothing: the client's key was never
    ///         in doubt, so their pending changes merely paused and resume.
    function clearAdminFreeze() external {
        if (msg.sender != registry.safe()) revert NotSafe();
        adminFrozen = false;
        complianceHold = false;
        emit AdminFreezeCleared();
    }

    /// @notice The guardian releases the compliance hold and nothing else (F26): the admin freeze stays, every
    ///         normal flow stays stopped, only the forced-exit path reopens. Exists for the one case the Safe's
    ///         clear does not cover: a hold set by a stolen freezer key while the admin Safe is also in the wrong
    ///         hands and will not clear it. The guardian Safe is kept apart from daily operation for exactly that
    ///         day. A hold the guardian itself set, it may release too. Reverts when there is no hold, so the call
    ///         is never mistaken for a clear.
    function releaseComplianceHold() external {
        if (msg.sender != registry.guardian()) revert NotGuardian();
        if (!complianceHold) revert NothingPending();
        complianceHold = false;
        emit ComplianceHoldReleased();
    }

    // ================================================================ forced exit: the dead man's switch (30 days)
    //
    // The dead man's switch. Every payout needs WhiteBeard's co-signature, so whoever holds
    // WhiteBeard's top key could trap every client's money by refusing to co-sign (a hacked admin Safe
    // removes the operator and does nothing). No key may be given the power to break that trap without
    // becoming a new single point of failure, so the remedy is time: the client asks; if WhiteBeard acts
    // on none of their instructions for 30 days, the whole balance goes to the registered address with
    // no co-signature. In normal life WhiteBeard's off-chain service processes the request as an ordinary withdrawal
    // within seconds, which clears it, and the switch never fires. Ignores pause, the client's own
    // freeze and a Safe-set admin freeze (a hostile Safe holds all three); respects a compliance hold
    // set by the guardian or the freezer. After the nightly loss sweep, backing never exceeds the trading-account
    // balance, so the client can never receive more than they are entitled to; WhiteBeard's off-chain service debits
    // the trading account by `backingReturned` from the event.

    /// @notice The client starts the 30-day clock. Signed by the client key; allowed under pause and
    ///         any freeze (it is only a timestamp). A second request restarts nothing: the first stands.
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function requestForcedExit(uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth) external {
        _live();
        _consume(nonce_, expiresAt);
        if (forcedExitRequestedAt != 0) revert ChangePending();
        _requireClient(hashTypedData(keccak256(abi.encode(REQUEST_FORCED_EXIT_TYPEHASH, nonce_, expiresAt))), auth);
        forcedExitRequestedAt = uint64(block.timestamp);
        emit ForcedExitRequested(nonce_, forcedExitRequestedAt + FORCED_EXIT_DELAY);
    }

    /// @notice The client withdraws the request with their key. Any co-signed payout WhiteBeard
    ///         completes for the client clears it too (WhiteBeard is evidently cooperating).
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function cancelForcedExit(uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth) external {
        _live();
        _consume(nonce_, expiresAt);
        if (forcedExitRequestedAt == 0) revert NothingPending();
        _requireClient(hashTypedData(keccak256(abi.encode(CANCEL_FORCED_EXIT_TYPEHASH, nonce_, expiresAt))), auth);
        _clearForcedExit(false);
    }

    /// @notice After 30 days with no WhiteBeard action: anyone (the client from their own wallet, or
    ///         WhiteBeard's relayer) sends the ENTIRE balance to the registered address. No co-signature, no
    ///         daily cap. `deposited` falls by the backing returned, so what WhiteBeard still holds as
    ///         `swept` keeps backing the client's remaining trading-account balance and `owed` stays visible.
    ///         Refused only by a compliance hold (guardian or freezer freeze) and by a missing address; a first
    ///         address that waited its 24 hours counts even under a Safe or operator freeze (F34).
    function executeForcedExit() external {
        _live();
        if (forcedExitRequestedAt == 0) revert NothingPending();
        if (block.timestamp < forcedExitRequestedAt + FORCED_EXIT_DELAY) revert TooEarly();
        if (complianceHold) revert ComplianceHold();
        address to = _registeredRecipient();
        uint256 amount = balance();
        if (amount == 0) revert NoBalance();
        uint256 bk = backing();
        uint256 backingReturned = bk < amount ? bk : amount;
        deposited -= backingReturned;
        forcedExitRequestedAt = 0;
        usdc.safeTransfer(to, amount);
        emit ForcedExited(amount, to, backingReturned, deposited);
    }

    // ================================================================ migration (7 days, cancelable)
    //
    // The only path by which USDC leaves this contract other than to the registered address, a
    // settlement address, the treasury or the dividend pool, and it exists for one reason: a defect in
    // this code, or a change to USDC, that would otherwise leave funds stuck. It is slow, visible and
    // cancelable, and it works under pause, which is what makes it usable in a real incident: pause
    // everything, audit the fix, register a new factory (7 days), propose migrations, clients accept,
    // unpause.

    /// @notice The admin Safe proposes a successor for this client. The successor must have been
    ///         deployed by a registered factory (so audited code only), carry the same clientId and
    ///         the same client key as this contract's active key, not be retired, and not already have
    ///         received a migration. Nothing moves yet: the proposal waits 7 days, during which the
    ///         client may cancel. Re-proposing overwrites the pending successor and restarts the clock; the
    ///         client's acceptance names the successor (F39), so a signature given for the first proposal can
    ///         never complete the second.
    ///         The successor is read through `IClientSuccessor`, the six signatures every version of
    ///         this contract keeps; the key is checked again when the migration executes.
    /// @param successor the proposed successor contract
    function migrate(address successor) external {
        _live();
        if (msg.sender != registry.safe()) revert NotSafe();
        if (!registry.isClient(successor) || successor == address(this)) revert NotSuccessor();
        IClientSuccessor s = IClientSuccessor(successor);
        if (s.clientId() != clientId || s.retired()) revert NotSuccessor();
        (uint256 x, uint256 y) = activeClientKey();
        if (s.clientKeyX() != x || s.clientKeyY() != y) revert KeyMismatch();
        if (s.migratedFrom() != address(0)) revert AlreadyMigrated();
        pendingMigration = successor;
        migrationActiveFrom = uint64(block.timestamp) + MIGRATION_DELAY;
        emit MigrationProposed(successor, migrationActiveFrom);
    }

    /// @notice The client refuses a proposed migration with their key. Allowed at any time until the
    ///         migration executes (there is no deadline) and under any freeze: refusing is defensive.
    ///         A client who objects can therefore always keep their contract where it is: there is no
    ///         path by which WhiteBeard completes a migration without the client's signature (F30).
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function cancelMigration(uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth) external {
        _live();
        _consume(nonce_, expiresAt);
        if (pendingMigration == address(0)) revert NothingPending();
        _requireClient(hashTypedData(keccak256(abi.encode(CANCEL_MIGRATION_TYPEHASH, nonce_, expiresAt))), auth);
        address cancelled = pendingMigration;
        pendingMigration = address(0);
        migrationActiveFrom = 0;
        emit MigrationCancelled(cancelled);
    }

    /// @notice The client accepts the migration after the 7 days: the whole balance and both counters
    ///         move to the successor and this contract retires. The client's own signature is the only
    ///         way to move to NEW code (a successor from a later factory), which is as it should be:
    ///         new code is a change to the rules the client agreed to, and since F30 it is the ONLY way
    ///         a migration completes at all: the admin Safe proposes and nothing more. Refused under
    ///         either freeze: the successor starts unfrozen, so a frozen client stays where the freeze is
    ///         until the Safe clears it. Allowed under pause, which is what makes it usable in an incident.
    ///         The signed struct names the successor (F39): the client signs for the exact contract they
    ///         reviewed, and a Safe that re-proposes another one cannot complete it with a signature given
    ///         for the first.
    /// @param successor the proposed successor the client is accepting; must equal `pendingMigration`
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function acceptMigration(address successor, uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth)
        external
    {
        _live();
        if (adminFrozen) revert AdminFrozen();
        if (clientFrozen) revert ClientFrozen();
        _consume(nonce_, expiresAt);
        if (pendingMigration == address(0)) revert NothingPending();
        if (successor != pendingMigration) revert NotSuccessor();
        if (block.timestamp < migrationActiveFrom) revert TooEarly();
        _requireClient(
            hashTypedData(keccak256(abi.encode(ACCEPT_MIGRATION_TYPEHASH, successor, nonce_, expiresAt))), auth
        );
        _executeMigration();
    }

    /// @notice The fresh start after a key compromise (F36). A migration can only reach a successor carrying the
    ///         same key; when the key itself can no longer be trusted the client needs a contract with a NEW key,
    ///         and the registry's pointer (`currentOf`, which WhiteBeard's off-chain service treats as the truth
    ///         of which contract is the client's) must move to it. Nobody but the client moves that pointer:
    ///         the admin Safe deploys the successor with the client's new key (`deploySuccessor`, Safe-only for
    ///         a new key), and the client signs for it here with the OLD key, which the owner still holds even
    ///         when a thief holds a copy. A hostile Safe cannot produce the signature; a thief cannot choose the
    ///         successor, and cannot point at an operator-staged same-key copy, since the successor must carry a
    ///         different key. No funds move: the client exits this contract's balance to their registered
    ///         address, which the thief can never change, before or after. Allowed at once and under any
    ///         freeze (that is when it is needed) and under pause; refused on a retired contract. The successor
    ///         must be a registered contract carrying this client id, not retired, never migrated into, with a
    ///         key other than this contract's active key. The registry accepts the move only from the id's
    ///         current contract (`recordMigration`).
    /// @param successor the fresh contract, deployed by the admin Safe with the client's new key
    /// @param nonce_    the contract's current `nonce`
    /// @param expiresAt the unix timestamp after which the instruction is void
    /// @param auth      the WebAuthn assertion by the client's active key over this instruction's EIP-712 digest
    function acceptFreshStart(address successor, uint256 nonce_, uint256 expiresAt, WebAuthn.WebAuthnAuth calldata auth)
        external
    {
        _live();
        _consume(nonce_, expiresAt);
        if (!registry.isClient(successor) || successor == address(this)) revert NotSuccessor();
        IClientSuccessor s = IClientSuccessor(successor);
        if (s.clientId() != clientId || s.retired() || s.migratedFrom() != address(0)) revert NotSuccessor();
        (uint256 x, uint256 y) = activeClientKey();
        if (s.clientKeyX() == x && s.clientKeyY() == y) revert SameKey();
        _requireClient(
            hashTypedData(keccak256(abi.encode(ACCEPT_FRESH_START_TYPEHASH, successor, nonce_, expiresAt))), auth
        );
        registry.recordMigration(successor);
        emit FreshStartAccepted(successor);
    }

    /// @notice Called by the predecessor during _executeMigration, before it transfers its balance.
    ///         Only a contract a registered factory deployed, carrying this client id, may call it (F40), and
    ///         this contract may receive exactly one migration in its life (migratedFrom is set once). Counters
    ///         are ADDED, not overwritten, so a successor that already had activity keeps its own history. The payout
    ///         address in force on the predecessor carries over and is in force here at once (F29): it
    ///         was matured under the same client key, and without it a migrated client under an admin
    ///         freeze could neither register one nor exit. A successor that already holds an address in
    ///         force keeps its own; a pending address does not travel. Freezes do not carry over: the
    ///         successor starts unfrozen and WhiteBeard's off-chain service re-applies one the
    ///         predecessor had.
    /// @param deposited_ the predecessor's `deposited` counter
    /// @param swept_ the predecessor's `swept` counter
    /// @param withdrawalAddress_ the predecessor's payout address in force, zero if none
    function receiveMigration(uint256 deposited_, uint256 swept_, address withdrawalAddress_) external {
        _live();
        if (!registry.isClient(msg.sender)) revert NotClient();
        if (IClientSuccessor(msg.sender).clientId() != clientId) revert NotClient();
        if (migratedFrom != address(0)) revert AlreadyMigrated();
        migratedFrom = msg.sender;
        deposited += deposited_;
        swept += swept_;
        _syncWithdrawalAddress();
        address carried;
        if (withdrawalAddress == address(0) && withdrawalAddress_ != address(0)) {
            carried = withdrawalAddress_;
            withdrawalAddress = carried;
            emit WithdrawalAddressActivated(carried);
        }
        emit MigrationReceived(msg.sender, deposited_, swept_, carried);
    }

    // ================================================================ billing: fees to WhiteBeard's own two places

    /// @notice WhiteBeard invoices this client for its service fees. The signature of WhiteBeard's earlier wallet
    ///         contract, kept character for character so the invoice service is unchanged.
    ///         Callable only by the registry's billing address. Pays `amountUsd × dividendBps / 10,000` to the dividend
    ///         pool and the remainder to the treasury Safe, both read from the registry at execution time; nothing else
    ///         can ever be a destination, so a stolen billing key moves money to WhiteBeard, never away from it (a
    ///         refund, not a loss). Bounded by free(): money a client has moved into their trading account can never be
    ///         invoiced away. Bounded by the client's 24-hour billing cap (registry.dailyBillingCap, charged through
    ///         registry.consumeBillingAllowance, F41): a stolen billing key takes at most the cap per client per
    ///         window before the admin Safe removes it, and an honest invoice above the cap is split over two days
    ///         or the cap raised (12 hours) before the next settlement. Refused under pause and admin freeze;
    ///         allowed under the client's own freeze (fee disputes are commercial, not security). Neither blocked
    ///         by nor clearing a pending forced exit: a client cannot dodge fees by pulling the switch, and
    ///         WhiteBeard taking a fee is not serving the client.
    /// @param invoiceId WhiteBeard's invoice reference, recorded in the event only
    /// @param volumeUsd the traded volume the invoice covers, as the invoice states it; recorded in the event only
    /// @param feeUsd    the fee the invoice states; recorded in the event only
    /// @param amountUsd the amount settled, in USDC units (6 decimals); greater than zero, at most `free()` and
    ///                  within the client's 24-hour billing cap
    function settleInvoice(string calldata invoiceId, uint256 volumeUsd, uint256 feeUsd, uint256 amountUsd) external {
        _live();
        if (registry.paused()) revert IsPaused();
        if (adminFrozen) revert AdminFrozen();
        address billing_ = registry.billing();
        if (msg.sender != billing_ || billing_ == address(0)) revert NotBilling();
        if (amountUsd == 0) revert AmountZero();
        if (amountUsd > free()) revert ExceedsFree();
        registry.consumeBillingAllowance(amountUsd); // reverts above the client's 24-hour billing cap (F41)
        address treasury_ = registry.treasury();
        if (treasury_ == address(0)) revert NoTreasury();
        uint256 bps = registry.dividendBps();
        address dividend_ = registry.dividend();
        uint256 toDividend = 0;
        if (bps != 0) {
            if (dividend_ == address(0)) revert NoDividend();
            toDividend = (amountUsd * bps) / registry.BPS_DENOMINATOR();
        }
        uint256 toTreasury = amountUsd - toDividend;
        if (toDividend > 0) usdc.safeTransfer(dividend_, toDividend);
        if (toTreasury > 0) usdc.safeTransfer(treasury_, toTreasury);
        emit InvoiceSettled(invoiceId, volumeUsd, feeUsd, amountUsd, toTreasury, toDividend, treasury_, dividend_);
    }

    // ================================================================ retired: forward USDC sent here by mistake

    /// @notice Anyone may send the USDC that arrived on this contract AFTER it retired to the client's current
    ///         contract, the one the registry names for this client id, and nowhere else (F35). A retired
    ///         address stays valid on chain and a client, or a counterparty with the old address saved, will
    ///         eventually send to it; without this the money could never move, since a retired contract pays
    ///         out through none of its functions and USDC is never rescuable. The destination is a contract a
    ///         registered factory deployed for the same client id, so the money lands as that contract's free
    ///         funds, exactly as the same transfer to the right address would have. The counters stay as the
    ///         migration left them: they are the record of what was migrated, and this money was never pledged.
    function forwardToCurrent() external {
        if (!retired) revert NotRetired();
        address current = registry.currentOf(clientId);
        if (current == address(0) || current == address(this) || IClientSuccessor(current).retired()) {
            revert NoCurrentContract();
        }
        uint256 amount = balance();
        if (amount == 0) revert NoBalance();
        usdc.safeTransfer(current, amount);
        emit ForwardedToCurrent(current, amount);
    }

    // ================================================================ rescue (never USDC)

    /// @notice The admin Safe moves a token that is NOT USDC, sent here by mistake, to the Safe. USDC is
    ///         refused outright: there is no function anywhere that lets WhiteBeard send a client's USDC
    ///         to an address of its choosing. The contract has no receive or fallback, so
    ///         ETH cannot arrive and cannot get stuck. Works on a retired contract.
    /// @param token the ERC-20 token to move; its whole balance here goes to the admin Safe; never USDC
    function rescueToken(address token) external {
        address safe_ = registry.safe();
        if (msg.sender != safe_) revert NotSafe();
        if (token == address(usdc)) revert UsdcNotRescuable();
        uint256 amount = IERC20(token).balanceOf(address(this));
        IERC20(token).safeTransfer(safe_, amount);
        emit TokenRescued(token, amount, safe_);
    }

    // ================================================================ internals

    /// @dev A retired contract (migrated away) accepts nothing but views, freezes, the sync helpers, rescueToken and
    ///      forwardToCurrent.
    function _live() private view {
        if (retired) revert Retired();
    }

    /// @dev The gate for everything the client's key can do that moves money or changes where it can
    ///      go: not retired, not paused, and under neither freeze.
    function _liveForClientOutflow() private view {
        if (retired) revert Retired();
        if (registry.paused()) revert IsPaused();
        if (adminFrozen) revert AdminFrozen();
        if (clientFrozen) revert ClientFrozen();
    }

    /// @dev Replay and staleness protection for every client instruction. One sequential nonce per
    ///      contract: instructions are strictly ordered and one is in flight at a time. The nonce and
    ///      expiry are fields of the signed struct, so they are covered by the signature. Checked
    ///      before anything else so a replay reports BadNonce and a stale signature Expired.
    function _consume(uint256 nonce_, uint256 expiresAt) private {
        if (nonce_ != nonce) revert BadNonce();
        if (block.timestamp > expiresAt) revert Expired();
        nonce = nonce_ + 1;
    }

    /// @dev A key is accepted only if it is a point on the P-256 curve: both coordinates non-zero and below the
    ///      field prime, and satisfying the curve equation (the library's `ecAff_isOnCurve`, the test the verifier's
    ///      Solidity fallback applies too). Checked wherever a key enters: the constructor, a client rotation, a Safe
    ///      recovery. A key that failed this test could never sign, so accepting one would leave the contract
    ///      unusable until the admin Safe recovered it; refusing it here fails the mistaken transaction instead.
    /// @param x the x coordinate
    /// @param y the y coordinate
    function _requireValidKey(uint256 x, uint256 y) private pure {
        if (x == 0 || y == 0) revert ZeroKey();
        if (!FCL_Elliptic_ZZ.ecAff_isOnCurve(x, y)) revert InvalidKey();
    }

    /// @dev The client's approval: a WebAuthn assertion by the device holding the active client key,
    ///      over our EIP-712 digest as the challenge. This contract checks that authenticatorData is
    ///      long enough and starts with sha256 of our relying party id ("whitebeard.ai", fixed in the
    ///      registry), so an assertion made for any other site is refused here regardless of what else
    ///      it contains. The stateless verifier then checks the rest: clientDataJSON has type
    ///      "webauthn.get" and carries exactly this digest as the challenge, the user-present and
    ///      user-verified flags are set, the signature has a low s, and the P-256 signature over
    ///      authenticatorData ‖ sha256(clientDataJSON) verifies against (x, y) using Base's RIP-7212
    ///      precompile or the Solidity fallback. The origin field is not checked: the hardware-written
    ///      rpIdHash is the binding relied on.
    function _requireClient(bytes32 digest, WebAuthn.WebAuthnAuth calldata auth) private view {
        if (auth.authenticatorData.length < 37) revert BadClientSignature();
        if (bytes32(auth.authenticatorData[0:32]) != registry.rpIdHash()) revert BadClientSignature();
        (uint256 x, uint256 y) = activeClientKey();
        if (!verifier.verify(digest, auth, x, y)) revert BadClientSignature();
    }

    /// @dev WhiteBeard's co-signature on anything that pays the client or lowers deposited: the admin
    ///      Safe as msg.sender (its signers already approved the transaction) counts for any amount, else
    ///      an ECDSA secp256k1 signature by registry.operator() over the same digest the client signed
    ///      (so it cannot be reused for another instruction or function). Refused when there is no
    ///      operator: then the Safe is the only co-signer. OpenZeppelin's tryRecover rejects malleable
    ///      (high-s) signatures and never returns the zero address as a signer.
    function _requireCoSigner(bytes32 digest, bytes calldata coSignature) private view returns (bool bySafe) {
        if (msg.sender == registry.safe()) return true;
        address operator_ = registry.operator();
        if (operator_ == address(0)) revert BadCoSignature();
        (address signer, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, coSignature);
        if (err != ECDSA.RecoverError.NoError || signer != operator_) revert BadCoSignature();
        return false;
    }

    /// @dev For stop-only actions the automated key may take (clientFreeze). A removed operator (zero)
    ///      has no power, and msg.sender can never be zero.
    function _requireOperatorOrSafe() private view {
        address operator_ = registry.operator();
        if (msg.sender != registry.safe() && (msg.sender != operator_ || operator_ == address(0))) {
            revert NotOperatorOrSafe();
        }
    }

    /// @dev Payouts go to the registered address and nowhere else (`exit`, `executeForcedExit`). Promotes a
    ///      matured pending change first, then requires one to be registered and returns it.
    function _registeredRecipient() private returns (address to) {
        _syncWithdrawalAddress();
        to = withdrawalAddress;
        if (to == address(0)) revert NoWithdrawalAddress();
    }

    /// @dev The per-client cap on operator-co-signed payouts (`exit`). A
    ///      fixed 24-hour window opens with the first payout and resets when it has elapsed, so the
    ///      worst case over any single day is twice the cap: cheaper than a
    ///      rolling window, and it bounds only what a stolen operator key could do, never what an
    ///      honest client can. Safe payouts bypass this entirely.
    function _consumeDailyCap(uint256 amount) private {
        if (block.timestamp >= capWindowStart + WINDOW) {
            capWindowStart = uint64(block.timestamp);
            withdrawnInWindow = 0;
        }
        uint256 total = withdrawnInWindow + amount;
        if (total > registry.dailyWithdrawalCap()) revert ExceedsDailyCap();
        withdrawnInWindow = total;
    }

    /// @dev A pending address is in force once its 24 hours have passed AND no freeze holds it. Which freeze
    ///      holds it depends on whether an address is already in force (F34).
    ///      - Replacing an address in force: held by either freeze. During a freeze the key is exactly what is
    ///        no longer trusted, so a change it signed waits; clearClientFreeze then discards it, clearAdminFreeze
    ///        lets it resume. A freeze set after the change matured cannot reverse it: the freeze functions
    ///        promote it first (F25).
    ///      - The FIRST address, when none is in force: held only by a compliance hold. The forced exit pays the
    ///        address in force and nothing else, so a Safe-set or operator-set freeze inside the first 24 hours
    ///        would otherwise leave a client who funded against a pending address (F27) with no exit at all,
    ///        which is the lock-in by WhiteBeard's own keys that the forced exit exists to rule out. A thief who
    ///        proposed that first address gains nothing from this: the owner cancels it while frozen, and a
    ///        compliance hold from the guardian or the freezer holds both the address and the forced exit while
    ///        the admin Safe recovers the key.
    function _pendingAddressMatured() private view returns (bool) {
        if (pendingWithdrawalAddress == address(0) || block.timestamp < withdrawalActiveFrom) return false;
        bool held = withdrawalAddress == address(0) ? complianceHold : (clientFrozen || adminFrozen);
        return !held;
    }

    /// @dev Clears a pending forced-exit request, by the client (false) or because WhiteBeard completed a
    ///      co-signed payout for the client (true).
    function _clearForcedExit(bool byWhiteBeardAction) private {
        if (forcedExitRequestedAt != 0) {
            forcedExitRequestedAt = 0;
            emit ForcedExitCancelled(byWhiteBeardAction);
        }
    }

    /// @dev Deletes a pending address change (clearClientFreeze, recoverClientKey). Emits the cancel event.
    function _dropPendingWithdrawalAddress() private {
        if (pendingWithdrawalAddress != address(0)) {
            emit WithdrawalAddressChangeCancelled(pendingWithdrawalAddress);
            pendingWithdrawalAddress = address(0);
            withdrawalActiveFrom = 0;
        }
    }

    /// @dev Writes a matured pending address into storage. Called lazily by the payouts and the change
    ///      functions; the view activeWithdrawalAddress gives the same answer without writing.
    function _syncWithdrawalAddress() private {
        if (_pendingAddressMatured()) {
            withdrawalAddress = pendingWithdrawalAddress;
            pendingWithdrawalAddress = address(0);
            withdrawalActiveFrom = 0;
            emit WithdrawalAddressActivated(withdrawalAddress);
        }
    }

    /// @dev Whether the pending key has become the active key. Three conditions, in order.
    ///      1. A key is pending: `pendingKeyX != 0`. Both coordinates are written together by the only two
    ///         writers (`rotateClientKey`, `recoverClientKey`), each of which refuses a zero coordinate, and
    ///         both are cleared together, so one coordinate stands for the pair.
    ///      2. Its delay has passed: `block.timestamp >= keyActiveFrom` (24 hours for a client rotation, 72 for
    ///         an admin Safe recovery).
    ///      3. The freeze rule, which depends on who proposed the key.
    ///         - Proposed by the admin Safe (`pendingKeyBySafe`): matures regardless of freezes, because a lost
    ///           or stolen key is replaced exactly while the client is frozen. It is not an override: the current
    ///           key may cancel it at any time during the delay (`cancelKeyChange`), the client's veto over the
    ///           Safe. A thief sharing the owner's key can therefore cancel every recovery, but gains nothing
    ///           while frozen; that stalemate is resolved by the Safe clearing the freeze and co-signing the
    ///           owner's exit to the registered address, which the thief can never change.
    ///         - Proposed by the client: matures only while the client is under neither freeze. A rotation
    ///           signed during a freeze is more likely a thief's, so it is held; `clearClientFreeze` discards it,
    ///           `clearAdminFreeze` lets it mature. Because maturity is computed, not stored, a freeze set AFTER
    ///           a rotation matured would otherwise make this false again and resurrect the old key; the freeze
    ///           functions therefore promote matured changes first (F25), as does `_pendingAddressMatured`'s
    ///           caller set.
    ///      `activeClientKey()` gives this answer without writing; `_syncClientKey()` writes it.
    function _pendingKeyMatured() private view returns (bool) {
        if (pendingKeyX == 0 || block.timestamp < keyActiveFrom) return false;
        return pendingKeyBySafe || (!clientFrozen && !adminFrozen);
    }

    /// @dev Deletes a pending CLIENT rotation (clearClientFreeze, recoverClientKey). A pending Safe recovery is kept.
    function _dropPendingClientRotation() private {
        if (pendingKeyX != 0 && !pendingKeyBySafe) {
            pendingKeyX = 0;
            pendingKeyY = 0;
            keyActiveFrom = 0;
            emit ClientKeyChangeCancelled();
        }
    }

    /// @dev Writes a matured pending key into storage and clears the pending slot. Called lazily by the
    ///      key functions; the view activeClientKey gives the same answer without writing.
    function _syncClientKey() private {
        if (_pendingKeyMatured()) {
            clientKeyX = pendingKeyX;
            clientKeyY = pendingKeyY;
            pendingKeyX = 0;
            pendingKeyY = 0;
            pendingKeyBySafe = false;
            keyActiveFrom = 0;
            emit ClientKeyActivated(clientKeyX, clientKeyY);
        }
    }

    /// @dev Moves everything to the successor, in a deliberate order: clear the pending slot (so it can
    ///      never run twice), promote any matured address or key, check the successor still carries the
    ///      key now in force (F28: at least 7 days have passed since the proposal, and a rotation or a
    ///      recovery in between would otherwise hand the funds to a successor on the old key; the Safe
    ///      deploys a successor with the current key and proposes again), read the balance, set retired
    ///      BEFORE any external call, hand the counters and the payout address in force to the successor
    ///      (which adds the counters to its own and takes the address unless it already has one, F29),
    ///      then transfer the whole USDC balance. From here this contract accepts only views, freezes,
    ///      rescueToken and forwardToCurrent.
    function _executeMigration() private {
        address successor = pendingMigration;
        pendingMigration = address(0);
        migrationActiveFrom = 0;
        _syncWithdrawalAddress();
        _syncClientKey();
        IClientSuccessor s = IClientSuccessor(successor);
        if (s.clientKeyX() != clientKeyX || s.clientKeyY() != clientKeyY) revert KeyMismatch();
        uint256 bal = balance();
        retired = true;
        s.receiveMigration(deposited, swept, withdrawalAddress);
        registry.recordMigration(successor);
        if (bal > 0) usdc.safeTransfer(successor, bal);
        emit Migrated(successor, bal, deposited, swept);
    }
}

/// @dev What a migration needs from the successor contract, and therefore the one interface every future
///      version of the client contract keeps, name for name and type for type: `migrate` reads the five views
///      to check the successor, `_executeMigration` checks the key again and hands over the counters and the
///      payout address in force. A successor that lacks any of them cannot be proposed (the call reverts).
interface IClientSuccessor {
    /// @notice The client's identifier; a successor must carry the same one as its predecessor.
    function clientId() external view returns (bytes32);
    /// @notice True once the contract has itself migrated away; a retired contract is never a successor.
    function retired() external view returns (bool);
    /// @notice The x coordinate of the client key in storage; compared with the predecessor's active key.
    function clientKeyX() external view returns (uint256);
    /// @notice The y coordinate of the client key in storage; compared with the predecessor's active key.
    function clientKeyY() external view returns (uint256);
    /// @notice The predecessor already migrated into this contract, zero if none; a successor must have none.
    function migratedFrom() external view returns (address);
    /// @notice Receives the predecessor's counters and payout address in force; its USDC follows in the same
    ///         transaction. Callable only by a registered client contract carrying the same client id, once.
    /// @param deposited_ the predecessor's `deposited` counter, added to this contract's
    /// @param swept_ the predecessor's `swept` counter, added to this contract's
    /// @param withdrawalAddress_ the predecessor's payout address in force, zero if none
    function receiveMigration(uint256 deposited_, uint256 swept_, address withdrawalAddress_) external;
}
