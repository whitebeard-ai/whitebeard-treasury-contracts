// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

import {WhiteBeardRegistry} from "./WhiteBeardRegistry.sol";

/// @dev The one function of a client contract this vault calls.
interface IClientTopUp {
    function topUp(uint256 amount) external;
}

/// @title WhiteBeardPayoutVault
/// @author WhiteBeard
/// @notice WhiteBeard's float and the clearing house of the nightly settlement. Each day the operator sweeps
///         clients' trading losses into it and tops clients' trading gains up from it, so that every client
///         contract's backing equals the client's trading-account balance; it also returns swept funds when a
///         client withdraws and funds profit above what a client deposited. USDC can leave in exactly two
///         ways and to no other destination:
///         1. `topUp` and `topUpMany`, called by the registry's operator, moving float into client contracts
///            deployed by a registered factory, within a per-client and a total 24-hour cap, not while paused;
///         2. `withdraw`, called by the registry's admin Safe, paying only an allowlisted settlement
///            destination; or `withdrawToTreasury`, called by the guardian or the admin Safe, paying only the
///            treasury Safe.
///         There is no owner, no emergency withdrawal, no arbitrary transfer and no way to receive ETH.
/// @dev Every authority is read from the `WhiteBeardRegistry` at call time. Both caps are raised only through
///      a 48-hour proposal and lowered at once, and a lowering drops any pending raise. Each cap is counted in
///      a fixed 24-hour window that opens with the first top-up and resets when it has elapsed, so the worst
///      case over any single day is twice the cap. A compromised operator key can therefore at most move
///      float into clients' own contracts, which obey only their clients, bounded by the caps and the vault's
///      balance, and never to an outside address. That holds because the operator cannot create a client
///      contract: a client's first contract is deployed by the registry's deployer key or the admin Safe
///      (F32), so the operator can only fund contracts whose key a real client enrolled, or their same-key
///      successors. The pause stops top-ups; it does not stop the admin Safe's
///      withdrawal to a settlement destination, which is itself a stop. The guardian's `withdrawToTreasury`
///      exists for one case: an admin Safe that has fallen into the wrong hands could sweep every client's
///      backing into this vault (the vault is a settlement destination) and then refuse to withdraw it,
///      holding WhiteBeard's and the clients' money unreachable. Letting the guardian move the vault to the
///      treasury Safe, and only there, takes that money out of the fight; a compromised guardian could at most
///      move WhiteBeard's own float to WhiteBeard's own treasury.
/// @custom:security-contact info@whitebeard.ai
contract WhiteBeardPayoutVault {
    using SafeERC20 for IERC20;

    // ---------------------------------------------------------------- errors

    /// @notice The caller is not the registry's admin Safe.
    error NotSafe();
    /// @notice The caller is neither the registry's admin Safe nor its guardian.
    error NotSafeOrGuardian();
    /// @notice The caller is neither the registry's activator nor its guardian.
    error NotActivator();
    /// @notice The registry has no treasury address set.
    error NoTreasury();
    /// @notice The caller is not the registry's operator, or none is installed.
    error NotOperator();
    /// @notice The destination is not a client contract deployed by a registered factory.
    error NotClient();
    /// @notice The destination is not on the registry's settlement allowlist.
    error NotSettlement();
    /// @notice The amount is zero.
    error AmountZero();
    /// @notice The registry is paused; top-ups are refused until the admin Safe unpauses.
    error IsPaused();
    /// @notice The top-up would exceed the per-client 24-hour cap.
    error ExceedsClientDailyCap();
    /// @notice The top-up would exceed the total 24-hour cap.
    error ExceedsTotalDailyCap();
    /// @notice The vault holds less USDC than the amount requested.
    error InsufficientBalance();
    /// @notice A cap can only be raised through a timelocked proposal.
    error RaiseNeedsDelay();
    /// @notice No caps proposal is pending.
    error NothingPending();
    /// @notice The delay has not yet elapsed.
    error TooEarly();
    /// @notice `clients` and `amounts` have different lengths.
    error LengthMismatch();

    // ---------------------------------------------------------------- events

    /// @notice Float was moved into a client contract.
    /// @param client            the client contract
    /// @param amount            the amount, in USDC units (6 decimals)
    /// @param clientWindowTotal that client's total so far in the current window
    /// @param totalWindowTotal  the total across all clients so far in the current window
    event ToppedUp(address indexed client, uint256 amount, uint256 clientWindowTotal, uint256 totalWindowTotal);

    /// @notice Float left the vault: the admin Safe moved it to a settlement destination, or the guardian moved
    ///         it to the treasury Safe.
    /// @param to     the destination
    /// @param amount the amount, in USDC units (6 decimals)
    /// @param by     the admin Safe or the guardian
    event Withdrawn(address indexed to, uint256 amount, address indexed by);

    /// @notice New caps were proposed.
    /// @param perClientDailyCap the proposed per-client cap
    /// @param totalDailyCap     the proposed total cap
    /// @param activeFrom        the timestamp from which they may be activated
    event CapsProposed(uint256 perClientDailyCap, uint256 totalDailyCap, uint64 activeFrom);

    /// @notice The caps changed (also emitted once at deployment).
    /// @param perClientDailyCap the per-client cap now in force
    /// @param totalDailyCap     the total cap now in force
    event CapsChanged(uint256 perClientDailyCap, uint256 totalDailyCap);

    /// @notice A pending caps proposal was withdrawn or superseded by a lowering.
    event CapsProposalCancelled();

    // ---------------------------------------------------------------- types

    /// @notice A 24-hour cap window: `start` is the timestamp at which it opened (zero before the first top-up)
    ///         and `total` what has been charged to it since. Once `WINDOW` has elapsed since `start` the next
    ///         top-up replaces the window rather than extending it (`_advance`).
    struct Window {
        uint64 start;
        uint256 total;
    }

    // ---------------------------------------------------------------- constants

    /// @notice Length of both cap windows.
    uint64 public constant WINDOW = 24 hours;
    /// @notice Delay before proposed caps may be activated.
    uint64 public constant CAP_RAISE_DELAY = 48 hours;

    // ---------------------------------------------------------------- immutables

    /// @notice The registry: the operator, the admin Safe, the factories, the settlement allowlist and the pause.
    WhiteBeardRegistry public immutable registry;
    /// @notice The USDC token, read once from the registry at deployment.
    IERC20 public immutable usdc;

    // ---------------------------------------------------------------- caps

    /// @notice Per client contract, per 24-hour window: the most the operator may top one client up by.
    uint256 public perClientDailyCap;
    /// @notice Across all client contracts, per 24-hour window: the most the operator may move in total.
    uint256 public totalDailyCap;
    /// @notice A proposed per-client cap, meaningful while `capsActiveFrom` is non-zero.
    uint256 public pendingPerClientDailyCap;
    /// @notice A proposed total cap, meaningful while `capsActiveFrom` is non-zero.
    uint256 public pendingTotalDailyCap;
    /// @notice The timestamp from which proposed caps may be activated; zero when none are pending.
    uint64 public capsActiveFrom;

    // ---------------------------------------------------------------- windows

    /// @notice The current window of each client contract.
    mapping(address client => Window) public clientWindow;
    /// @notice The current window across all client contracts.
    Window public totalWindow;

    // ---------------------------------------------------------------- modifiers

    /// @dev Only the registry's admin Safe.
    modifier onlySafe() {
        if (msg.sender != registry.safe()) revert NotSafe();
        _;
    }

    // ---------------------------------------------------------------- constructor

    /// @notice Binds the vault to its registry, reads the USDC token from it and sets the initial caps, which
    ///         take effect at once (`CapsChanged` is emitted for them). The vault starts empty and is funded by
    ///         plain USDC transfers (the registry's sweeps pay settlement destinations, of which the vault is
    ///         one); nothing here receives ETH.
    /// @param registry_          the address of the deployed `WhiteBeardRegistry`
    /// @param perClientDailyCap_ the initial per-client cap, in USDC units (6 decimals)
    /// @param totalDailyCap_     the initial total cap, in USDC units (6 decimals)
    constructor(address registry_, uint256 perClientDailyCap_, uint256 totalDailyCap_) {
        registry = WhiteBeardRegistry(registry_);
        usdc = IERC20(registry.usdc());
        perClientDailyCap = perClientDailyCap_;
        totalDailyCap = totalDailyCap_;
        emit CapsChanged(perClientDailyCap_, totalDailyCap_);
    }

    // ---------------------------------------------------------------- top-up (operator)

    /// @notice Moves `amount` of float into a client contract as backing of the client's trading-account
    ///         balance: the nightly settlement's gains leg, the return of funds WhiteBeard had swept
    ///         (the contract's `owed()`), and profit above what the client deposited ahead of a payout.
    /// @dev Order of checks: the caller is the operator, the registry is not paused, the amount is non-zero,
    ///      the destination is a registered client contract, the client's window and the total window can
    ///      take the amount, the vault's balance covers it. Mechanics: approve the client contract for exactly
    ///      `amount`, call its `topUp` (which pulls the USDC, repays its own `swept` counter first and books
    ///      the rest as backing), then reset the approval to zero so nothing is left behind. A retired client
    ///      contract refuses the call, and so does one under either freeze (WhiteBeard places nothing into a
    ///      contract under a hold or with a key in doubt), which reverts this one.
    /// @param client the client contract to top up; must have been deployed by a registered factory
    /// @param amount the amount, in USDC units (6 decimals); must be greater than zero
    function topUp(address client, uint256 amount) external {
        _requireOperator();
        _requireNotPaused();
        _topUp(client, amount);
    }

    /// @notice Tops up many client contracts in one transaction: the nightly settlement's gains leg, the
    ///         counterpart of the registry's `sweepMany`. Same checks per entry as `topUp`; the per-client
    ///         and total caps apply to each entry in turn.
    /// @dev Atomic: one failing entry (not a client, zero, a cap, the balance, a retired or frozen client contract)
    ///      reverts the whole batch and nothing is moved, so the caller sizes every amount from the figures it
    ///      has just read. The two arrays are matched by index.
    /// @param clients the client contracts to top up; each deployed by a registered factory
    /// @param amounts the amount for each, in USDC units (6 decimals); same length as `clients`
    function topUpMany(address[] calldata clients, uint256[] calldata amounts) external {
        _requireOperator();
        _requireNotPaused();
        if (clients.length != amounts.length) revert LengthMismatch();
        for (uint256 i = 0; i < clients.length; i++) {
            _topUp(clients[i], amounts[i]);
        }
    }

    // ---------------------------------------------------------------- withdrawal (admin Safe, guardian)

    /// @notice The admin Safe takes float back out, but only to an address on the registry's settlement
    ///         allowlist. The vault's second and last exit.
    /// @dev Order of checks: the caller is the admin Safe, the amount is non-zero, the destination is an
    ///      active settlement destination, the vault's balance covers the amount. Not gated by the pause: the
    ///      admin Safe can unpause anyway, and moving float to a settlement destination is a stop, not a leak.
    /// @param amount the amount to move, in USDC units (6 decimals); greater than zero and at most the balance
    /// @param to     the destination; must be on the registry's settlement allowlist
    function withdraw(uint256 amount, address to) external onlySafe {
        if (amount == 0) revert AmountZero();
        if (!registry.isSettlement(to)) revert NotSettlement();
        if (usdc.balanceOf(address(this)) < amount) revert InsufficientBalance();
        usdc.safeTransfer(to, amount);
        emit Withdrawn(to, amount, msg.sender);
    }

    /// @notice The guardian, or the admin Safe, moves `amount` of the vault to the registry's treasury Safe and
    ///         nowhere else: there is no destination parameter.
    /// @dev The guardian's one money-moving power, and it moves WhiteBeard's own money between two of
    ///      WhiteBeard's own addresses, from the vault that a lost admin Safe could hold unreachable to the
    ///      treasury Safe the registry names in advance. Order of checks: the caller is the guardian or the
    ///      admin Safe, the amount is non-zero, the registry has a treasury, the balance covers the amount.
    /// @param amount the amount to move, in USDC units (6 decimals); greater than zero and at most the balance
    function withdrawToTreasury(uint256 amount) external {
        if (msg.sender != registry.guardian() && msg.sender != registry.safe()) revert NotSafeOrGuardian();
        if (amount == 0) revert AmountZero();
        address treasury_ = registry.treasury();
        if (treasury_ == address(0)) revert NoTreasury();
        if (usdc.balanceOf(address(this)) < amount) revert InsufficientBalance();
        usdc.safeTransfer(treasury_, amount);
        emit Withdrawn(treasury_, amount, msg.sender);
    }

    // ---------------------------------------------------------------- caps (admin Safe): raise 48 h, lower now

    /// @notice The admin Safe proposes new caps. Active after 48 hours (`activateCaps`). A raise widens what
    ///         the operator's automated key can do, hence the wait; to lower at once use `lowerCaps`.
    /// @dev Order of checks: the caller is the admin Safe. The values are not compared with the caps in force,
    ///      so a proposal may also lower a cap, only slower than `lowerCaps`. One proposal at a time: proposing
    ///      again overwrites the pending values and restarts the 48 hours (no `CapsProposalCancelled` then).
    /// @param newPerClientDailyCap the proposed per-client cap, in USDC units (6 decimals)
    /// @param newTotalDailyCap     the proposed total cap, in USDC units (6 decimals)
    function proposeCaps(uint256 newPerClientDailyCap, uint256 newTotalDailyCap) external onlySafe {
        pendingPerClientDailyCap = newPerClientDailyCap;
        pendingTotalDailyCap = newTotalDailyCap;
        capsActiveFrom = uint64(block.timestamp) + CAP_RAISE_DELAY;
        emit CapsProposed(newPerClientDailyCap, newTotalDailyCap, capsActiveFrom);
    }

    /// @notice The registry's activator, or its guardian, activates matured cap values; the admin Safe decided
    ///         them 48 hours earlier, activation only applies them. The admin Safe itself cannot activate, so
    ///         raising the vault's caps takes the admin Safe and a second key of a different kind.
    /// @dev Order of checks: the caller is an installed activator or the guardian, a proposal is pending, its
    ///      48 hours have passed. Applies both pending values, clears the proposal and emits `CapsChanged`.
    function activateCaps() external {
        _requireActivatorOrGuardian();
        if (capsActiveFrom == 0) revert NothingPending();
        if (block.timestamp < capsActiveFrom) revert TooEarly();
        perClientDailyCap = pendingPerClientDailyCap;
        totalDailyCap = pendingTotalDailyCap;
        pendingPerClientDailyCap = 0;
        pendingTotalDailyCap = 0;
        capsActiveFrom = 0;
        emit CapsChanged(perClientDailyCap, totalDailyCap);
    }

    /// @notice The admin Safe lowers one or both caps at once. Also drops any pending raise, so an emergency
    ///         lowering cannot be undone two days later by a proposal made before the emergency.
    /// @dev Order of checks: the caller is the admin Safe, neither value exceeds its cap in force
    ///      (`RaiseNeedsDelay` otherwise). A value equal to the current cap leaves that cap unchanged.
    /// @param newPerClientDailyCap the new per-client cap, in USDC units (6 decimals); at most the current one
    /// @param newTotalDailyCap     the new total cap, in USDC units (6 decimals); at most the current one
    function lowerCaps(uint256 newPerClientDailyCap, uint256 newTotalDailyCap) external onlySafe {
        if (newPerClientDailyCap > perClientDailyCap || newTotalDailyCap > totalDailyCap) revert RaiseNeedsDelay();
        perClientDailyCap = newPerClientDailyCap;
        totalDailyCap = newTotalDailyCap;
        _dropPendingCaps();
        emit CapsChanged(newPerClientDailyCap, newTotalDailyCap);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws a pending raise without changing the caps in
    ///         force (F38: the guardian's veto covers every pending proposal in the system, this one included).
    /// @dev Order of checks: the caller is the admin Safe or the guardian, a proposal is pending. Emits
    ///      `CapsProposalCancelled`.
    function cancelCapsProposal() external {
        if (msg.sender != registry.safe() && msg.sender != registry.guardian()) revert NotSafeOrGuardian();
        if (capsActiveFrom == 0) revert NothingPending();
        _dropPendingCaps();
    }

    // ---------------------------------------------------------------- views

    /// @notice The USDC currently held by the vault.
    /// @return the balance in USDC units (6 decimals)
    function balance() external view returns (uint256) {
        return usdc.balanceOf(address(this));
    }

    // ---------------------------------------------------------------- internals

    /// @dev Reverts unless the caller is the registry's operator and one is installed. A removed operator
    ///      (zero address) has no power.
    function _requireOperator() private view {
        address operator_ = registry.operator();
        if (msg.sender != operator_ || operator_ == address(0)) revert NotOperator();
    }

    /// @dev Reverts while the registry is paused. The pause is set by the admin Safe or the guardian and
    ///      cleared by the admin Safe only; it stops the automated flows across the system (here the top-ups),
    ///      not the admin Safe's and the guardian's withdrawals above.
    function _requireNotPaused() private view {
        if (registry.paused()) revert IsPaused();
    }

    /// @dev Reverts unless the caller is the registry's activator (and one is installed) or its guardian.
    function _requireActivatorOrGuardian() private view {
        address a = registry.activator();
        if ((msg.sender != a || a == address(0)) && msg.sender != registry.guardian()) revert NotActivator();
    }

    /// @dev One top-up: the amount and destination checks, both cap windows, the balance, then approve, pull
    ///      and reset the approval. Order of checks as documented on `topUp`.
    /// @param client the client contract
    /// @param amount the amount, in USDC units (6 decimals)
    function _topUp(address client, uint256 amount) private {
        if (amount == 0) revert AmountZero();
        if (!registry.isClient(client)) revert NotClient();

        uint256 clientTotal = _advance(clientWindow[client]) + amount;
        if (clientTotal > perClientDailyCap) revert ExceedsClientDailyCap();
        clientWindow[client].total = clientTotal;

        uint256 total = _advance(totalWindow) + amount;
        if (total > totalDailyCap) revert ExceedsTotalDailyCap();
        totalWindow.total = total;

        if (usdc.balanceOf(address(this)) < amount) revert InsufficientBalance();
        usdc.forceApprove(client, amount);
        IClientTopUp(client).topUp(amount);
        usdc.forceApprove(client, 0);
        emit ToppedUp(client, amount, clientTotal, total);
    }

    /// @dev Opens a new window if the current one has elapsed, and returns what has been charged to the
    ///      window now in force.
    /// @param w the client's window or the total window
    /// @return the total charged so far in the current window
    function _advance(Window storage w) private returns (uint256) {
        if (block.timestamp >= w.start + WINDOW) {
            w.start = uint64(block.timestamp);
            w.total = 0;
        }
        return w.total;
    }

    /// @dev Deletes a pending caps proposal, with its event (`lowerCaps`, `cancelCapsProposal`).
    function _dropPendingCaps() private {
        if (capsActiveFrom != 0) {
            pendingPerClientDailyCap = 0;
            pendingTotalDailyCap = 0;
            capsActiveFrom = 0;
            emit CapsProposalCancelled();
        }
    }
}
