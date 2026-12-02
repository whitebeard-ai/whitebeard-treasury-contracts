// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @title WhiteBeardRegistry
/// @author WhiteBeard
/// @notice The one place that holds every setting shared by all `WhiteBeard` client contracts: who holds each
///         role, which factories may deploy client contracts, where sweeps and dividends may be paid, the
///         caps on the automated keys, the fee split, and the pause. The client contracts read it at call
///         time and store none of this themselves, so a setting is changed once here and applies to every
///         client. The registry holds no USDC and has no transfer function.
/// @dev
///      WHO MAY DO WHAT. Every function belongs to exactly one of three tiers.
///        1. The admin Safe proposes changes and performs the immediate stops and settings: `propose*`, `remove*`,
///           `lowerCaps`, `lowerBillingCap`, `raiseMinBackingBps`, `setBackingBps`, `setClientBackingBps`,
///           `unpause`, `setFactory` (once), `pause` (shared with the guardian) and `sweepMany` (which the
///           operator may also call).
///        2. The guardian (a separate cold Safe) stops, never starts: `pause`, and the veto, which is every
///           `cancel*Proposal` function, shared with the admin Safe.
///        3. The activator, or the guardian in its place, carries out a matured proposal: `activate*`. The
///           decision was the admin Safe's when it proposed; activation only applies it after the delay.
///           The admin Safe itself cannot activate, so applying any change takes two keys of different
///           kinds: the Safe's signers and the back office's activator. `acceptSafe` is the one exception,
///           callable only by the proposed Safe itself.
///
///      DELAYS. Anything that widens what a key can do or adds a place money can go waits; anything that
///      narrows or stops is immediate. While a proposal waits, the guardian may cancel it.
///        - 7 days:   a new admin Safe (two-step: proposed, then accepted by the new Safe); a new factory.
///        - 48 hours: a new holder for any role; a new settlement destination; a new payee; a raise of either
///                    operator cap; any change of the dividend share; a lowering of the backing floor.
///        - 12 hours: a raise of the billing cap. Invoices are settled once a day, so a day's volume that will
///                    exceed the cap is seen in time to raise it before the next settlement (F41).
///        - at once:  removing a role holder, a settlement destination or a payee; lowering a cap; raising the
///                    backing floor; setting the working backing ratio anywhere at or above the floor; pausing;
///                    canceling a pending proposal. Lowering a cap, raising the floor or removing a role also
///                    drops any pending proposal for it, so an emergency action cannot be undone by an earlier
///                    proposal.
///        - never:    the guardian and the treasury cannot be set to zero, only replaced; the treasury can
///                    never be the admin Safe.
///
///      ROLES, one address each.
///        - `safe`        the admin Safe: administers everything, custodies nothing, never receives funds. It
///                        holds no other role, is never a settlement destination or a payee, and an address that
///                        is any of those cannot become the Safe (F37): applying a change always takes the Safe
///                        and a key of another kind, and no path lets the Safe collapse the two into one.
///        - `guardian`    a separate cold Safe: pause, admin-freeze a client, release a client's compliance
///                        hold (the exit path only), veto, the vault's withdrawal to the treasury, and
///                        activation in the activator's place. It cannot unpause, unfreeze or propose.
///        - `operator`    WhiteBeard's automated key: co-signs client payouts up to the per-client cap,
///                        sweeps up to its daily total, tops up from the vault within the vault's caps,
///                        deploys same-key successors for existing clients, sets a client's own freeze.
///                        Zero when none is installed, in which case the admin Safe is the only co-signer.
///        - `deployer`    the onboarding service's key, which deploys a client's first contract when their
///                        onboarding completes. By operating policy never the operator's key and never held by
///                        the same service (F32): a key that could both create a "client" contract and fund it
///                        from the vault could pay the vault out to itself through a contract nobody enrolled.
///                        The registry does not enforce that separation; only the admin Safe is refused every
///                        role. Zero when none is installed, in which case the admin Safe deploys.
///        - `freezer`     a back-office key with one power: the admin freeze on a client.
///        - `activator`   a back-office key with one power: applying a matured proposal. It cannot propose,
///                        so alone it changes nothing. Zero when none is installed, in which case the
///                        guardian applies proposals.
///        - `vault`       the payout vault, which client contracts accept as a top-up caller.
///        - `billing`     the invoice service's key: may settle invoices on client contracts, free funds
///                        only, paid to the treasury and the dividend pool and nowhere else.
///        - `treasury`    the Safe where fees and WhiteBeard's profits accumulate; its own signers.
///        - `dividend`    the dividend pool contract that receives the dividend share of every invoice.
///        - `distributor` the dividend service's key: may pay the pool out to allowlisted payees only.
///
///      ALLOWLISTS AND CAPS.
///        - Settlement destinations: WhiteBeard's own addresses a sweep may pay (never the admin Safe, refused
///          in code since F37).
///        - Payees: the shareholder addresses the dividend pool may pay.
///        - `dailyWithdrawalCap`: per client per 24-hour window, the most the operator alone may co-sign in
///          payouts; above it only the admin Safe may execute.
///        - `operatorDailySweepCap`: across all clients per 24-hour window, the most the operator may sweep.
///        - `dailyBillingCap`: per client per 24-hour window, the most the billing key may settle in invoices
///          (F41). Zero at deployment, so no invoice can be settled until the admin Safe has proposed a cap
///          and it has matured. The windows are kept here, one per client contract
///          (`consumeBillingAllowance`), so the client contract carries no state for it.
///        - `dividendBps`: the share of every invoice that goes to the dividend pool, in basis points.
///        - `minBackingBps` and `backingBps`: the floor and the working ratio of how much of each client's
///          trading-account balance the nightly settlement keeps in the client's own contract (10,000 = fully
///          backed on-chain), the rest being WhiteBeard's hedging capital with liquidity providers. The floor is
///          the promise to clients and is lowered only after 48 hours under the guardian's veto; the working
///          ratio is the hedging dial the admin Safe moves at once anywhere at or above the floor. A client
///          may be given their own dial (`clientBackingBps`, by client id), which replaces the global one for
///          that client; `backingBpsOf` answers the ratio in force for a client, never below the floor. The
///          contracts themselves never read trading-account balances.
///        Windows are fixed, opened by the first use and reset when 24 hours have passed, so the worst
///        case over any single day is twice the cap.
///
///      FACTORIES AND CLIENT CONTRACTS. The first factory is set once at deployment; every later one (a new
///      version of the client contract) is a 7-day proposal, and factories are never removed. A registered
///      factory records each contract it deploys (`registerClient`), so `factoryOf` and `isClient` are one
///      storage read however many factories and clients exist. `currentOf` names each client id's current
///      contract: set by the first deployment, moved only by the current contract itself (`recordMigration`),
///      which it calls from a completed migration or from the client's accepted fresh start after a key
///      compromise; never by the admin Safe alone (F36). It carries no authority over funds.
///
///      WHAT THE CLIENT CONTRACTS ASK OF THE REGISTRY AT CALL TIME. The role holders and the pause; whether
///      an address is a settlement destination; whether an address is a client contract; the caps; and,
///      during an operator sweep, `consumeOperatorSweepAllowance`, and during an invoice settlement,
///      `consumeBillingAllowance`, which only a registered client contract may call. `sweepMany` lets the
///      admin Safe or the operator sweep many client contracts in one transaction; while it runs,
///      `currentSweeper` tells each client contract who initiated the batch.
/// @custom:security-contact info@whitebeard.ai
contract WhiteBeardRegistry {
    // ---------------------------------------------------------------- errors
    /// @notice The caller is not the admin Safe.
    error NotSafe();
    /// @notice The caller is neither the admin Safe nor the guardian.
    error NotSafeOrGuardian();
    /// @notice The caller is neither the activator nor the guardian.
    error NotActivator();
    /// @notice The caller is not the proposed new admin Safe, or no transfer is pending.
    error NotPendingSafe();
    /// @notice The address is not a client contract deployed by a registered factory.
    error NotClient();
    /// @notice The caller is neither the admin Safe nor the operator.
    error NotSweeper();
    /// @notice The address is zero.
    error ZeroAddress();
    /// @notice The admin Safe holds no other role and is never a settlement destination or a payee; an address
    ///         that is any of those cannot be proposed as, or accept the role of, the admin Safe (F37).
    error IsSafe();
    /// @notice There is no pending proposal of this kind, or the role is unknown.
    error NothingPending();
    /// @notice The delay has not yet elapsed.
    error TooEarly();
    /// @notice The destination or payee is already active.
    error AlreadySet();
    /// @notice The first factory is already set, or this factory is already registered.
    error FactoryAlreadySet();
    /// @notice The caller is not a registered factory.
    error NotFactory();
    /// @notice The client contract is already registered.
    error AlreadyRegistered();
    /// @notice The caller is not the client id's current contract.
    error NotCurrent();
    /// @notice The two contracts carry different client ids.
    error ClientIdMismatch();
    /// @notice A share above 10,000 basis points (100 percent).
    error BpsTooHigh();
    /// @notice A non-zero dividend share was given without a dividend pool.
    error DividendUnset();
    /// @notice The operator's 24-hour sweep total would be exceeded.
    error OperatorSweepCapExceeded();
    /// @notice An invoice settlement would exceed the client's 24-hour billing cap (F41).
    error BillingCapExceeded();
    /// @notice The two arrays have different lengths.
    error LengthMismatch();
    /// @notice The registry is not paused.
    error NotPaused();
    /// @notice A cap can only be raised through a timelocked proposal.
    error RaiseNeedsDelay();
    /// @notice The backing floor can only be lowered through a timelocked proposal.
    error LowerNeedsDelay();
    /// @notice The backing ratio cannot be set below the floor.
    error BelowFloor();

    // ---------------------------------------------------------------- events
    /// @notice A new admin Safe was proposed.
    /// @param pendingSafe the proposed Safe
    /// @param activeFrom the timestamp from which it may accept
    event SafeProposed(address indexed pendingSafe, uint64 activeFrom);

    /// @notice The admin Safe changed (also emitted once at deployment).
    /// @param oldSafe the previous Safe
    /// @param newSafe the Safe now in force
    event SafeChanged(address indexed oldSafe, address indexed newSafe);

    /// @notice A proposed admin Safe transfer was withdrawn or vetoed.
    /// @param pendingSafe the Safe that will not take over
    event SafeProposalCancelled(address indexed pendingSafe);

    /// @notice A proposed settlement destination was withdrawn or vetoed.
    /// @param destination the destination that will not become active
    event SettlementProposalCancelled(address indexed destination);

    /// @notice An address was proposed for a role.
    /// @param role the role identifier
    /// @param account the proposed address
    /// @param activeFrom the timestamp from which it may be activated
    event RoleProposed(bytes32 indexed role, address indexed account, uint64 activeFrom);

    /// @notice An address took a role (also emitted at deployment for the initial holders).
    /// @param role the role identifier
    /// @param account the address now holding it
    event RoleActivated(bytes32 indexed role, address indexed account);

    /// @notice A role was removed, effective at once.
    /// @param role the role identifier
    /// @param account the address that held it
    event RoleRemoved(bytes32 indexed role, address indexed account);

    /// @notice A settlement destination was proposed.
    /// @param destination the proposed destination
    /// @param activeFrom the timestamp from which it may be activated
    event SettlementProposed(address indexed destination, uint64 activeFrom);

    /// @notice A settlement destination became active.
    /// @param destination the destination
    event SettlementActivated(address indexed destination);

    /// @notice A settlement destination was removed, effective at once.
    /// @param destination the destination
    event SettlementRemoved(address indexed destination);

    /// @notice New caps were proposed.
    /// @param dailyWithdrawalCap the proposed per-client payout cap
    /// @param operatorDailySweepCap the proposed operator sweep total
    /// @param activeFrom the timestamp from which they may be activated
    event CapsProposed(uint256 dailyWithdrawalCap, uint256 operatorDailySweepCap, uint64 activeFrom);

    /// @notice The caps changed.
    /// @param dailyWithdrawalCap the per-client payout cap now in force
    /// @param operatorDailySweepCap the operator sweep total now in force
    event CapsChanged(uint256 dailyWithdrawalCap, uint256 operatorDailySweepCap);

    /// @notice A pending caps proposal was withdrawn, vetoed or superseded by a lowering.
    event CapsProposalCancelled();

    /// @notice A new billing cap was proposed.
    /// @param dailyBillingCap the proposed per-client billing cap
    /// @param activeFrom the timestamp from which it may be activated
    event BillingCapProposed(uint256 dailyBillingCap, uint64 activeFrom);

    /// @notice The billing cap changed.
    /// @param dailyBillingCap the per-client billing cap now in force
    event BillingCapChanged(uint256 dailyBillingCap);

    /// @notice A pending billing cap proposal was withdrawn, vetoed or superseded by a lowering.
    event BillingCapProposalCancelled();

    /// @notice A pending role proposal was withdrawn, vetoed or dropped by a removal.
    /// @param role the role identifier
    /// @param account the address that will not take it
    event RoleProposalCancelled(bytes32 indexed role, address indexed account);

    /// @notice The registry was paused.
    /// @param by the admin Safe or the guardian
    event PausedBy(address indexed by);

    /// @notice The admin Safe unpaused the registry.
    event Unpaused();

    /// @notice A factory was registered.
    /// @param factory the factory
    event FactorySet(address indexed factory);

    /// @notice A further factory was proposed.
    /// @param factory the proposed factory
    /// @param activeFrom the timestamp from which it may be activated
    event FactoryProposed(address indexed factory, uint64 activeFrom);

    /// @notice A proposed factory was withdrawn or vetoed.
    /// @param factory the factory that will not be registered
    event FactoryProposalCancelled(address indexed factory);

    /// @notice A registered factory recorded a client contract it deployed.
    /// @param client the client contract
    /// @param factory the factory that deployed it
    event ClientRegistered(address indexed client, address indexed factory);

    /// @notice The contract a client id points to changed.
    /// @param clientId the client's identifier
    /// @param previous the contract it pointed to before (zero on the first deployment)
    /// @param current the contract it points to now
    event CurrentContractChanged(bytes32 indexed clientId, address indexed previous, address indexed current);

    /// @notice A dividend payee was proposed.
    /// @param payee the proposed payee
    /// @param activeFrom the timestamp from which it may be activated
    event PayeeProposed(address indexed payee, uint64 activeFrom);

    /// @notice A dividend payee became active.
    /// @param payee the payee
    event PayeeActivated(address indexed payee);

    /// @notice A dividend payee was removed, effective at once.
    /// @param payee the payee
    event PayeeRemoved(address indexed payee);

    /// @notice A proposed payee was withdrawn or vetoed.
    /// @param payee the payee that will not become active
    event PayeeProposalCancelled(address indexed payee);

    /// @notice A new dividend share was proposed.
    /// @param bps the proposed share in basis points
    /// @param activeFrom the timestamp from which it may be activated
    event DividendBpsProposed(uint256 bps, uint64 activeFrom);

    /// @notice The dividend share changed (also emitted once at deployment).
    /// @param bps the share now in force, in basis points
    event DividendBpsChanged(uint256 bps);

    /// @notice A pending dividend share proposal was withdrawn or vetoed.
    event DividendBpsProposalCancelled();

    /// @notice A lower backing floor was proposed.
    /// @param bps the proposed floor in basis points
    /// @param activeFrom the timestamp from which it may be activated
    event MinBackingBpsProposed(uint256 bps, uint64 activeFrom);

    /// @notice The backing floor changed (also emitted once at deployment).
    /// @param bps the floor now in force, in basis points
    event MinBackingBpsChanged(uint256 bps);

    /// @notice A pending backing-floor proposal was withdrawn, vetoed or superseded by an immediate raise.
    event MinBackingBpsProposalCancelled();

    /// @notice The working backing ratio changed (also emitted once at deployment).
    /// @param bps the ratio now in force, in basis points
    event BackingBpsChanged(uint256 bps);

    /// @notice A client's own backing ratio was set or cleared.
    /// @param clientId the client's identifier
    /// @param bps the client's ratio in basis points, zero meaning the client follows the global ratio again
    event ClientBackingBpsChanged(bytes32 indexed clientId, uint256 bps);

    /// @notice An operator-initiated sweep was charged against the 24-hour total.
    /// @param client the client contract swept
    /// @param amount the amount swept
    /// @param windowTotal the operator's total so far in the current window
    event OperatorSweep(address indexed client, uint256 amount, uint256 windowTotal);

    /// @notice A client contract charged an invoice settlement against its billing window (F41).
    /// @param client the client contract
    /// @param amount the amount settled
    /// @param windowTotal the client's total so far in the current window
    event BillingCharged(address indexed client, uint256 amount, uint256 windowTotal);

    // ---------------------------------------------------------------- constants

    /// @notice Role identifier of the guardian Safe (pause, admin freeze, veto, the activator's stand-in; replaced,
    ///         never removed).
    bytes32 public constant ROLE_GUARDIAN = keccak256("GUARDIAN");
    /// @notice Role identifier of the operator, WhiteBeard's automated co-signing and sweeping key.
    bytes32 public constant ROLE_OPERATOR = keccak256("OPERATOR");
    /// @notice Role identifier of the freezer, the back-office key whose one power is the admin freeze.
    bytes32 public constant ROLE_FREEZER = keccak256("FREEZER");
    /// @notice Role identifier of the activator, the back-office key whose one power is applying a matured proposal.
    bytes32 public constant ROLE_ACTIVATOR = keccak256("ACTIVATOR");
    /// @notice Role identifier of the deployer, the onboarding service's key whose one power is deploying a
    ///         client's first contract (by policy never the operator's key, F32).
    bytes32 public constant ROLE_DEPLOYER = keccak256("DEPLOYER");
    /// @notice Role identifier of the payout vault.
    bytes32 public constant ROLE_VAULT = keccak256("VAULT");
    /// @notice Role identifier of the billing key, which settles invoices on client contracts.
    bytes32 public constant ROLE_BILLING = keccak256("BILLING");
    /// @notice Role identifier of the treasury Safe, where fees accumulate (replaced, never removed).
    bytes32 public constant ROLE_TREASURY = keccak256("TREASURY");
    /// @notice Role identifier of the dividend pool contract.
    bytes32 public constant ROLE_DIVIDEND = keccak256("DIVIDEND");
    /// @notice Role identifier of the distributor, the key that pays the dividend pool out to payees.
    bytes32 public constant ROLE_DISTRIBUTOR = keccak256("DISTRIBUTOR");
    /// @notice Basis points in one whole: 10,000.
    uint256 public constant BPS_DENOMINATOR = 10_000;

    /// @notice Delay before a proposed admin Safe may accept the role.
    uint64 public constant SAFE_TRANSFER_DELAY = 7 days;
    /// @notice Delay before a proposed factory may be activated. A new factory means a new version of the
    ///         client contract, the largest change possible, so it carries the longest delay.
    uint64 public constant FACTORY_DELAY = 7 days;
    /// @notice Delay before a proposed role holder, a proposed dividend share or a proposed lower backing floor may
    ///         be activated.
    uint64 public constant ROLE_DELAY = 48 hours;
    /// @notice Delay before a proposed settlement destination or payee may be activated.
    uint64 public constant SETTLEMENT_DELAY = 48 hours;
    /// @notice Delay before proposed caps may be activated.
    uint64 public constant CAP_RAISE_DELAY = 48 hours;
    /// @notice Delay before a proposed billing cap may be activated: shorter than the other raises because
    ///         invoices are settled once a day and a cap that the day's volume will exceed must be raisable
    ///         before the next settlement (F41).
    uint64 public constant BILLING_CAP_RAISE_DELAY = 12 hours;
    /// @notice Length of the operator's sweep-total window and of each client contract's billing window.
    uint64 public constant WINDOW = 24 hours;

    // ---------------------------------------------------------------- immutables

    /// @notice The USDC token every contract in the system uses.
    address public immutable usdc;
    /// @notice The stateless WebAuthn verifier every client contract uses to check its client's passkey
    ///         signatures. Fixed forever; a client contract copies this address at deployment.
    address public immutable verifier;
    /// @notice SHA-256 of the WebAuthn relying party identifier (the domain the clients' passkeys are bound
    ///         to). Every client signature's authenticator data must start with it.
    bytes32 public immutable rpIdHash;

    // ---------------------------------------------------------------- admin Safe

    /// @notice The admin Safe: administers everything, custodies nothing, never receives funds.
    address public safe;
    /// @notice A proposed new admin Safe, zero when none is pending.
    address public pendingSafe;
    /// @notice The timestamp from which the proposed admin Safe may accept.
    uint64 public safeActiveFrom;

    // ---------------------------------------------------------------- factories and client contracts

    /// @dev Every factory ever registered, oldest first. Each one embeds one audited version of the
    ///      client contract. Never removed: a client may stay on old code forever.
    address[] private _factories;
    /// @notice True for every factory ever registered.
    mapping(address factory => bool) public isFactory;
    /// @notice A proposed factory, zero when none is pending.
    address public pendingFactory;
    /// @notice The timestamp from which the proposed factory may be activated.
    uint64 public factoryActiveFrom;
    /// @notice The factory that deployed each client contract, zero for any other address. Written by the
    ///         registry, once per address, when the deploying factory calls `registerClient` immediately after
    ///         creating the contract. One mapping read answers "is this a client contract" (`isClient`) and
    ///         "which version of the code is it", whatever the number of factories or of clients.
    mapping(address client => address factory) public factoryOf;
    /// @notice The contract that is currently the client's, by client id. Set by the first deployment, moved
    ///         only by the current contract itself: from a completed migration (the retiring contract records
    ///         its successor) or from the client's accepted fresh start with a new key (F36). It carries no authority
    ///         over funds, but three things depend on it: a migration completes only from the current contract
    ///         (`recordMigration`), the factory gives a client only one first deployment and reads the key for an
    ///         operator-staged successor from it, and WhiteBeard's off-chain service treats it as the truth of
    ///         which contract is the client's.
    mapping(bytes32 clientId => address) public currentOf;

    // ---------------------------------------------------------------- roles

    /// @notice A proposed role holder and the time from which it may be activated.
    struct PendingRole {
        address account;
        uint64 activeFrom;
    }

    /// @notice The guardian Safe: pause, admin freeze, release of a compliance hold, veto, the vault's withdrawal
    ///         to the treasury, and activation in the activator's place. It cannot unpause, unfreeze or propose.
    address public guardian;
    /// @notice WhiteBeard's automated co-signer; zero when none is installed, in which case the admin Safe is the
    ///         only co-signer.
    address public operator;
    /// @notice The back-office key with one power, the admin freeze; zero when none is installed.
    address public freezer;
    /// @notice The back-office key with one power, applying a matured proposal; zero when none is installed, in
    ///         which case the guardian applies them.
    address public activator;
    /// @notice The back-office key with one power, deploying a client's first contract through a registered
    ///         factory; zero when none is installed, in which case the admin Safe deploys. Kept apart from the
    ///         operator by operating policy (F32); the registry does not enforce the separation.
    address public deployer;
    /// @notice The payout vault, recognized by client contracts as a top-up caller.
    address public vault;
    /// @notice The invoice service's key: may call settleInvoice on client contracts (free funds only, to
    ///         the treasury and the dividend pool, nowhere else). Install 48 h, remove now.
    address public billing;
    /// @notice The treasury Safe: where the fee share and WhiteBeard's profits accumulate. Distinct from
    ///         the admin Safe, which never receives funds. Replaced, never removed.
    address public treasury;
    /// @notice The dividend pool (a WhiteBeardDividend contract). Zero until deployed; settleInvoice refuses
    ///         while zero and dividendBps > 0.
    address public dividend;
    /// @notice The dividend distributor's key: may disburse from the pool to allowlisted payees only.
    address public distributor;
    /// @notice The pending proposal for each role, if any (`account` zero when none).
    mapping(bytes32 role => PendingRole) public pendingRole;

    // ---------------------------------------------------------------- dividend split, payees
    /// @notice Share of every invoice that goes to the dividend pool, in basis points (0 to 10,000).
    uint256 public dividendBps;
    /// @notice A proposed dividend share, meaningful while `dividendBpsActiveFrom` is non-zero.
    uint256 public pendingDividendBps;
    /// @notice The timestamp from which the proposed dividend share may be activated; zero when none is pending.
    uint64 public dividendBpsActiveFrom;
    /// @notice True for every address the dividend pool may pay: the shareholders. Added after 48 hours
    ///         (the guardian may veto), removed at once.
    mapping(address payee => bool) public isPayee;
    /// @notice The timestamp from which a proposed payee may be activated; zero when none is pending.
    mapping(address payee => uint64) public payeeActiveFrom;

    // ---------------------------------------------------------------- settlement destinations

    /// @notice True for every address a sweep may pay: WhiteBeard's own settlement addresses, never the
    ///         admin Safe. Added after 48 hours (the guardian may veto), removed at once.
    mapping(address destination => bool) public isSettlement;
    /// @notice The timestamp from which a proposed destination may be activated; zero when none is pending.
    mapping(address destination => uint64) public settlementActiveFrom;

    // ---------------------------------------------------------------- caps
    /// @notice Per client, per 24-hour window: up to this amount the operator alone co-signs payouts;
    ///         above it only the admin Safe may. Bounds what a stolen operator key could pay out to
    ///         clients (their own registered wallets) in a day. The window is fixed, opened by the first
    ///         payout, so the worst case over any single day is twice the cap.
    uint256 public dailyWithdrawalCap;
    /// @notice Across all clients, per 24-hour window: what the operator may sweep without the Safe.
    ///         Sweeps move only backing and only to allowlisted addresses, which is why they can be
    ///         automated at all; this total is the second bound on a stolen operator key.
    uint256 public operatorDailySweepCap;
    /// @notice A proposed per-client payout cap, meaningful while `capsActiveFrom` is non-zero.
    uint256 public pendingDailyWithdrawalCap;
    /// @notice A proposed operator sweep total, meaningful while `capsActiveFrom` is non-zero.
    uint256 public pendingOperatorDailySweepCap;
    /// @notice The timestamp from which proposed caps may be activated; zero when none are pending.
    uint64 public capsActiveFrom;
    /// @notice Per client per 24-hour window, the most the billing key may settle in invoices (F41). One window
    ///         per client contract, kept here (`billingWindowStart`, `billedInWindow`), opened by its first
    ///         settlement. Zero until the admin Safe has proposed a cap and it has matured.
    uint256 public dailyBillingCap;
    /// @notice A proposed billing cap, meaningful while `billingCapActiveFrom` is non-zero.
    uint256 public pendingDailyBillingCap;
    /// @notice The timestamp from which the proposed billing cap may be activated; zero when none is pending.
    uint64 public billingCapActiveFrom;

    // ---------------------------------------------------------------- backing ratio

    /// @notice The backing floor, in basis points: the lowest share of a client's trading-account balance that
    ///         WhiteBeard may keep in the client's own contract without notice. Lowering it waits 48 hours under
    ///         the guardian's veto; raising it is immediate. This is the promise published to clients.
    uint256 public minBackingBps;
    /// @notice A proposed lower floor, meaningful while `minBackingBpsActiveFrom` is non-zero.
    uint256 public pendingMinBackingBps;
    /// @notice The timestamp from which the proposed floor may be activated; zero when none is pending.
    uint64 public minBackingBpsActiveFrom;
    /// @notice The working backing ratio, in basis points: the share of each client's trading-account balance
    ///         that the nightly settlement keeps in the client's own contract, with the rest being WhiteBeard's
    ///         capital placed with liquidity providers to hedge the book, reconciled daily off-chain. The admin
    ///         Safe sets it at once anywhere between the floor and 10,000, so hedging capital
    ///         can be moved as the book requires; the floor is what protects clients from a surprise. The
    ///         contracts never read trading-account balances; WhiteBeard's off-chain settlement obeys this value.
    uint256 public backingBps;
    /// @notice A client's own working ratio, by client id, zero when the client follows `backingBps`. A commercial
    ///         arrangement per client (one client at 100 percent, another at the global dial); the floor applies
    ///         to every client all the same. Read through `backingBpsOf`, which clamps it to the floor.
    mapping(bytes32 clientId => uint256 bps) public clientBackingBps;

    // ---------------------------------------------------------------- operator sweep window

    /// @notice Start of the operator's current sweep-total window.
    uint64 public sweepWindowStart;
    /// @notice The operator's sweeps so far in the current window, in USDC units.
    uint256 public sweptInWindow;

    // ---------------------------------------------------------------- billing windows, one per client contract

    /// @notice Start of a client contract's current billing-cap window (F41).
    mapping(address client => uint64 start) public billingWindowStart;
    /// @notice Invoices settled on a client contract so far in its current window, in USDC units (F41).
    mapping(address client => uint256 billed) public billedInWindow;

    // ---------------------------------------------------------------- pause

    /// @notice True while every outflow in the system is stopped.
    bool public paused;

    // ---------------------------------------------------------------- batch sweep

    /// @dev The initiator of the batch sweep currently executing; zero outside `sweepMany`. Client contracts
    ///      read it through `currentSweeper` to learn who started the batch that is calling them.
    address private _currentSweeper;

    // ---------------------------------------------------------------- modifiers

    /// @dev Only the admin Safe.
    modifier onlySafe() {
        if (msg.sender != safe) revert NotSafe();
        _;
    }

    /// @dev The admin Safe or the guardian. Used by `pause` and by every `cancel*Proposal`: the guardian's two
    ///      stops. Neither moves money nor changes a setting in force, so both are safe to give the guardian.
    ///      The veto is what contains a compromised admin Safe, which can then neither add its own address,
    ///      install its own key, register its own factory nor hand itself the registry while the guardian
    ///      stands. A compromised guardian can only hold change hostage while the system runs on its current
    ///      settings.
    modifier onlySafeOrGuardian() {
        if (msg.sender != safe && msg.sender != guardian) revert NotSafeOrGuardian();
        _;
    }

    /// @dev The activator or the guardian. Used by every `activate*`. Activation applies a proposal the admin
    ///      Safe made and the delay has matured, nothing else, so the key that performs it holds no power of
    ///      its own; what matters is who does NOT hold it: the admin Safe. A compromised Safe can propose but
    ///      cannot apply, so every change needs a second key of a different kind. The guardian stands in for a
    ///      lost or removed activator, including for the proposal that installs its replacement, so the system
    ///      can never deadlock on this role. A removed activator (zero address) has no power.
    modifier onlyActivatorOrGuardian() {
        address a = activator;
        if ((msg.sender != a || a == address(0)) && msg.sender != guardian) revert NotActivator();
        _;
    }

    // ---------------------------------------------------------------- constructor

    /// @notice Deploys the registry with its initial settings. The first factory, the vault, the dividend pool
    ///         (unless given here), the billing key, the distributor and every settlement destination and
    ///         payee are added afterward through the normal proposals.
    /// @param usdc_                  the USDC token
    /// @param verifier_              the stateless WebAuthn verifier
    /// @param rpIdHash_              SHA-256 of the relying party identifier the clients' passkeys are bound to
    /// @param safe_                  the admin Safe; never zero
    /// @param guardian_              the guardian Safe; never zero
    /// @param operator_              the operator key; may be zero, in which case the admin Safe is the only co-signer
    /// @param freezer_               the freezer key; may be zero
    /// @param activator_             the activator key; may be zero, in which case the guardian applies proposals
    /// @param deployer_              the deployer key; may be zero, in which case the admin Safe deploys client
    ///                               contracts
    /// @param dailyWithdrawalCap_    the per-client payout cap, in USDC units (6 decimals)
    /// @param operatorDailySweepCap_ the operator's total sweep cap, in USDC units (6 decimals)
    /// @param treasury_              the treasury Safe; never zero and never the admin Safe
    /// @param dividend_              the dividend pool; may be zero at deployment, in which case `dividendBps_` must
    ///                               be zero
    /// @param dividendBps_           the dividend share of every invoice, in basis points, at most 10,000
    /// @param minBackingBps_         the backing floor, in basis points; at most `backingBps_`
    /// @param backingBps_            the working backing ratio, in basis points; at least `minBackingBps_` and at
    ///                               most 10,000
    constructor(
        address usdc_,
        address verifier_,
        bytes32 rpIdHash_,
        address safe_,
        address guardian_,
        address operator_,
        address freezer_,
        address activator_,
        address deployer_,
        uint256 dailyWithdrawalCap_,
        uint256 operatorDailySweepCap_,
        address treasury_,
        address dividend_,
        uint256 dividendBps_,
        uint256 minBackingBps_,
        uint256 backingBps_
    ) {
        // ---- checks
        if (usdc_ == address(0) || verifier_ == address(0) || safe_ == address(0) || guardian_ == address(0)) {
            revert ZeroAddress();
        }
        if (treasury_ == address(0)) revert ZeroAddress();
        if (
            guardian_ == safe_ || operator_ == safe_ || freezer_ == safe_ || activator_ == safe_ || deployer_ == safe_
                || treasury_ == safe_ || dividend_ == safe_
        ) revert IsSafe(); // the admin Safe holds no other role and never receives funds (F37)
        if (dividendBps_ > BPS_DENOMINATOR) revert BpsTooHigh();
        if (dividend_ == address(0) && dividendBps_ != 0) revert DividendUnset();
        if (backingBps_ > BPS_DENOMINATOR) revert BpsTooHigh();
        if (backingBps_ < minBackingBps_) revert BelowFloor();

        // ---- immutables
        usdc = usdc_;
        verifier = verifier_;
        rpIdHash = rpIdHash_;

        // ---- admin Safe
        safe = safe_;
        emit SafeChanged(address(0), safe_);

        // ---- roles, each announced with the same event a later activation emits, so indexers see the
        //      initial holders in the event history (the slots are written directly; `_setRole` serves the
        //      proposal path, where the role arrives as a label)
        guardian = guardian_;
        emit RoleActivated(ROLE_GUARDIAN, guardian_);
        operator = operator_; // may be zero at deployment: then the Safe is the only co-signer
        if (operator_ != address(0)) emit RoleActivated(ROLE_OPERATOR, operator_);
        freezer = freezer_;
        if (freezer_ != address(0)) emit RoleActivated(ROLE_FREEZER, freezer_);
        activator = activator_;
        if (activator_ != address(0)) emit RoleActivated(ROLE_ACTIVATOR, activator_);
        deployer = deployer_;
        if (deployer_ != address(0)) emit RoleActivated(ROLE_DEPLOYER, deployer_);
        treasury = treasury_;
        emit RoleActivated(ROLE_TREASURY, treasury_);
        dividend = dividend_;
        if (dividend_ != address(0)) emit RoleActivated(ROLE_DIVIDEND, dividend_);

        // ---- caps
        dailyWithdrawalCap = dailyWithdrawalCap_;
        operatorDailySweepCap = operatorDailySweepCap_;
        emit CapsChanged(dailyWithdrawalCap_, operatorDailySweepCap_);

        // ---- fee split
        dividendBps = dividendBps_;
        emit DividendBpsChanged(dividendBps_);

        // ---- backing floor and dial
        minBackingBps = minBackingBps_;
        emit MinBackingBpsChanged(minBackingBps_);
        backingBps = backingBps_;
        emit BackingBpsChanged(backingBps_);
    }

    // ================================================================ factories: the first at once, then 7 days each

    /// @notice The admin Safe sets the first factory, once, with no delay: the system cannot exist without it.
    /// @param factory_ the first factory; never zero
    function setFactory(address factory_) external onlySafe {
        if (_factories.length != 0) revert FactoryAlreadySet();
        if (factory_ == address(0)) revert ZeroAddress();
        _addFactory(factory_);
    }

    /// @notice The admin Safe proposes a further factory, carrying a new version of the client contract.
    ///         Active after 7 days (`activateFactory`); the guardian may veto meanwhile. Any code reaches an
    ///         existing client only through a migration the client accepts with their own key: the admin Safe
    ///         proposes a migration and cannot complete one (see `WhiteBeard.acceptMigration`).
    /// @param factory_ the proposed factory; never zero, not already registered
    function proposeFactory(address factory_) external onlySafe {
        if (factory_ == address(0)) revert ZeroAddress();
        if (isFactory[factory_]) revert FactoryAlreadySet();
        pendingFactory = factory_;
        factoryActiveFrom = uint64(block.timestamp) + FACTORY_DELAY;
        emit FactoryProposed(factory_, factoryActiveFrom);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws the pending factory proposal. Immediate.
    function cancelFactoryProposal() external onlySafeOrGuardian {
        if (pendingFactory == address(0)) revert NothingPending();
        emit FactoryProposalCancelled(pendingFactory);
        pendingFactory = address(0);
        factoryActiveFrom = 0;
    }

    /// @notice The activator, or the guardian, activates the pending factory once its 7 days have passed; the
    ///         admin Safe decided it when it proposed, activation only applies it.
    function activateFactory() external onlyActivatorOrGuardian {
        address f = pendingFactory;
        if (f == address(0)) revert NothingPending();
        if (block.timestamp < factoryActiveFrom) revert TooEarly();
        pendingFactory = address(0);
        factoryActiveFrom = 0;
        if (isFactory[f]) revert FactoryAlreadySet();
        _addFactory(f);
    }

    /// @dev Appends a factory. No ceiling on the count: lookups are a mapping read (`factoryOf`), never a loop.
    /// @param f the factory to register
    function _addFactory(address f) private {
        isFactory[f] = true;
        _factories.push(f);
        emit FactorySet(f);
    }

    /// @notice A registered factory records a contract it has just deployed. Once per address. The first
    ///         contract ever registered for a client id becomes that id's current contract; later ones
    ///         (successors) do not, until the current contract hands the pointer over (`recordMigration`); the
    ///         admin Safe has no way to move it (F36).
    /// @param client the newly deployed client contract
    function registerClient(address client) external {
        if (!isFactory[msg.sender]) revert NotFactory();
        if (client == address(0)) revert ZeroAddress();
        if (factoryOf[client] != address(0)) revert AlreadyRegistered();
        factoryOf[client] = msg.sender;
        emit ClientRegistered(client, msg.sender);
        bytes32 cid = IClientView(client).clientId();
        if (currentOf[cid] == address(0)) {
            currentOf[cid] = client;
            emit CurrentContractChanged(cid, address(0), client);
        }
    }

    /// @notice The client id's current contract hands the pointer to a successor: from a completed migration
    ///         (the retiring contract, with the funds) or from the client's accepted fresh start with a new key
    ///         (`acceptFreshStart`, no funds, signed by the client).
    /// @dev Callable only by a registered client contract that is its id's current contract, for a
    ///      registered successor with the same id. Never by the admin Safe (F36): nobody but the client, through
    ///      their own contract, decides which contract is theirs.
    /// @param successor the contract the id now points to
    function recordMigration(address successor) external {
        if (!isClient(msg.sender)) revert NotClient();
        bytes32 cid = IClientView(msg.sender).clientId();
        if (currentOf[cid] != msg.sender) revert NotCurrent();
        if (!isClient(successor)) revert NotClient();
        if (IClientView(successor).clientId() != cid) revert ClientIdMismatch();
        currentOf[cid] = successor;
        emit CurrentContractChanged(cid, msg.sender, successor);
    }

    /// @notice The factory new clients are deployed from: the newest one registered.
    /// @return the newest factory, or zero before any is set
    function factory() external view returns (address) {
        uint256 n = _factories.length;
        return n == 0 ? address(0) : _factories[n - 1];
    }

    /// @notice Every factory ever registered, oldest first. Each is one version of the client contract.
    /// @return the factories
    function factories() external view returns (address[] memory) {
        return _factories;
    }

    /// @notice Whether a registered factory deployed `account`. This is the one definition of "a client
    ///         contract" used by the client contracts, the vault and the sweep allowance. Because each factory
    ///         embeds exactly one version of the client contract, two contracts with the same `factoryOf`
    ///         run the same code (their code hashes differ, since each contract caches its own address for
    ///         EIP-712, so the hash cannot be compared directly).
    /// @param account the address to check
    /// @return true if a registered factory deployed it
    function isClient(address account) public view returns (bool) {
        return factoryOf[account] != address(0);
    }

    // ================================================================ admin Safe, two-step, 7 days
    //
    // The admin Safe is the only party that proposes changes and the only one that installs or removes the
    // other roles; no address can override it, because any such address would simply become the more
    // valuable target. Its powers are bounded instead: each is a named function with a stated limit and a
    // delay, the guardian may veto any proposal before it lands, the activator or the guardian must apply
    // it, and the client key keeps a veto over everything that would move a client's money anywhere new.

    /// @notice The current admin Safe names its replacement. Takes effect only when the new Safe itself calls
    ///         `acceptSafe` after 7 days, so the role can never be handed to an address that cannot act, and
    ///         never to zero. The 7 days are the alarm; the guardian may veto meanwhile.
    /// @param newSafe the proposed admin Safe; never zero, and not an address that holds a role, is a settlement
    ///                destination or is a payee (F37; checked again when it accepts)
    function proposeSafe(address newSafe) external onlySafe {
        if (newSafe == address(0)) revert ZeroAddress();
        _requireHoldsNothing(newSafe);
        pendingSafe = newSafe;
        safeActiveFrom = uint64(block.timestamp) + SAFE_TRANSFER_DELAY;
        emit SafeProposed(newSafe, safeActiveFrom);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws the pending replacement. Immediate. The
    ///         guardian's veto here is what stops a compromised admin Safe from handing the registry to itself.
    function cancelSafeProposal() external onlySafeOrGuardian {
        if (pendingSafe == address(0)) revert NothingPending();
        emit SafeProposalCancelled(pendingSafe);
        pendingSafe = address(0);
        safeActiveFrom = 0;
    }

    /// @notice The proposed Safe accepts the role once the 7 days have passed. Only it may call this. There is
    ///         no renounce: the registry always has an admin Safe.
    function acceptSafe() external {
        if (msg.sender != pendingSafe || pendingSafe == address(0)) revert NotPendingSafe();
        if (block.timestamp < safeActiveFrom) revert TooEarly();
        _requireHoldsNothing(pendingSafe); // roles may have changed during the 7 days
        address old = safe;
        safe = pendingSafe;
        pendingSafe = address(0);
        safeActiveFrom = 0;
        emit SafeChanged(old, safe);
    }

    // ================================================================ roles: install 48 h, remove now
    //
    // Ten roles, one address each, listed in the contract header. Installing an address waits 48 hours
    // because a new key is a new power; removing one is immediate because a removal can only stop things.
    // The guardian and the treasury are replaced, never removed.

    /// @notice The admin Safe proposes an address for a role. Active after 48 hours (`activateRole`); the
    ///         guardian may veto meanwhile. One pending proposal per role; proposing again replaces it and
    ///         restarts the clock.
    /// @param role    one of the `ROLE_*` identifiers
    /// @param account the proposed holder; never zero, never the admin Safe (F37)
    function proposeRole(bytes32 role, address account) external onlySafe {
        _checkRole(role);
        if (account == address(0)) revert ZeroAddress();
        _requireNotSafe(account);
        uint64 activeFrom = uint64(block.timestamp) + ROLE_DELAY;
        pendingRole[role] = PendingRole(account, activeFrom);
        emit RoleProposed(role, account, activeFrom);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws a pending role proposal. Immediate. The
    ///         guardian may veto its own replacement: a compromised admin Safe must not be able to remove the
    ///         one party that blocks it.
    /// @param role one of the `ROLE_*` identifiers
    function cancelRoleProposal(bytes32 role) external onlySafeOrGuardian {
        _checkRole(role);
        _dropPendingRole(role);
    }

    /// @notice The activator, or the guardian, activates a role proposal once its 48 hours have passed; the
    ///         admin Safe decided it when it proposed, activation only applies it.
    /// @param role one of the `ROLE_*` identifiers
    function activateRole(bytes32 role) external onlyActivatorOrGuardian {
        _checkRole(role);
        PendingRole memory p = pendingRole[role];
        if (p.account == address(0)) revert NothingPending();
        if (block.timestamp < p.activeFrom) revert TooEarly();
        _requireNotSafe(p.account); // the Safe may have changed since the proposal (F37)
        delete pendingRole[role];
        _setRole(role, p.account);
        emit RoleActivated(role, p.account);
    }

    /// @notice The admin Safe removes a role holder, effective at once. With no operator, the admin Safe is
    ///         the only co-signer for payouts. Also drops any pending proposal for the same role, so a key
    ///         proposed before an incident cannot install itself two days into it. The guardian and the
    ///         treasury cannot be removed, only replaced.
    /// @param role one of the `ROLE_*` identifiers
    function removeRole(bytes32 role) external onlySafe {
        _checkRole(role);
        address old = _getRole(role);
        _setRole(role, address(0));
        _dropPendingRole(role);
        emit RoleRemoved(role, old);
    }

    /// @dev Deletes a pending proposal for a role, with its event (`cancelRoleProposal`, `removeRole`).
    /// @param role one of the `ROLE_*` identifiers
    function _dropPendingRole(bytes32 role) private {
        PendingRole memory p = pendingRole[role];
        if (p.account != address(0)) {
            delete pendingRole[role];
            emit RoleProposalCancelled(role, p.account);
        }
    }

    /// @dev The admin Safe holds no other role and is never a settlement destination or a payee (F37). Checked
    ///      when an address is proposed and again when it is activated, since the Safe itself may change in between.
    /// @param account the address being given a role, a settlement slot or a payee slot
    function _requireNotSafe(address account) private view {
        if (account == safe) revert IsSafe();
    }

    /// @dev An address that holds any role, or is a settlement destination or a payee, cannot become the admin
    ///      Safe (F37). Checked at the proposal and again at acceptance, since roles may change in the 7 days.
    /// @param account the proposed admin Safe
    function _requireHoldsNothing(address account) private view {
        if (
            account == guardian || account == operator || account == freezer || account == activator
                || account == deployer || account == vault || account == billing || account == treasury
                || account == dividend || account == distributor || isSettlement[account] || isPayee[account]
        ) revert IsSafe();
    }

    /// @dev Only the ten known roles exist; anything else reverts.
    /// @param role the identifier to check
    function _checkRole(bytes32 role) private pure {
        if (
            role != ROLE_GUARDIAN && role != ROLE_OPERATOR && role != ROLE_FREEZER && role != ROLE_ACTIVATOR
                && role != ROLE_DEPLOYER && role != ROLE_VAULT && role != ROLE_BILLING && role != ROLE_TREASURY
                && role != ROLE_DIVIDEND && role != ROLE_DISTRIBUTOR
        ) {
            revert NothingPending();
        }
    }

    /// @dev The address currently holding a role (zero when unset or removed). Every one of the ten roles is
    ///      named explicitly; an unknown label reverts rather than falling through to a default.
    /// @param role one of the `ROLE_*` identifiers
    /// @return the holder
    function _getRole(bytes32 role) private view returns (address) {
        if (role == ROLE_GUARDIAN) return guardian;
        if (role == ROLE_OPERATOR) return operator;
        if (role == ROLE_FREEZER) return freezer;
        if (role == ROLE_ACTIVATOR) return activator;
        if (role == ROLE_DEPLOYER) return deployer;
        if (role == ROLE_VAULT) return vault;
        if (role == ROLE_BILLING) return billing;
        if (role == ROLE_TREASURY) return treasury;
        if (role == ROLE_DIVIDEND) return dividend;
        if (role == ROLE_DISTRIBUTOR) return distributor;
        revert NothingPending(); // unreachable: every caller runs `_checkRole` first
    }

    /// @dev Writes a role, each of the ten named explicitly, an unknown label reverting rather than falling
    ///      through to a default. The guardian and the treasury can be replaced but never set to zero: there is
    ///      always a second, independent party able to pause everything, and always a place for fees to
    ///      go that is not the admin Safe.
    /// @param role    one of the `ROLE_*` identifiers
    /// @param account the new holder, or zero to remove
    function _setRole(bytes32 role, address account) private {
        if (role == ROLE_GUARDIAN) {
            if (account == address(0)) revert ZeroAddress(); // the guardian is never removed, only replaced
            guardian = account;
        } else if (role == ROLE_OPERATOR) {
            operator = account;
        } else if (role == ROLE_FREEZER) {
            freezer = account;
        } else if (role == ROLE_ACTIVATOR) {
            activator = account;
        } else if (role == ROLE_DEPLOYER) {
            deployer = account;
        } else if (role == ROLE_VAULT) {
            vault = account;
        } else if (role == ROLE_BILLING) {
            billing = account;
        } else if (role == ROLE_TREASURY) {
            if (account == address(0)) revert ZeroAddress(); // never removed, only replaced
            treasury = account;
        } else if (role == ROLE_DIVIDEND) {
            dividend = account;
        } else if (role == ROLE_DISTRIBUTOR) {
            distributor = account;
        } else {
            revert NothingPending(); // unreachable: every caller runs `_checkRole` first
        }
    }

    // ================================================================ dividend share: any change 48 h, guardian veto

    /// @notice The admin Safe proposes a new dividend share. Active after 48 hours (`activateDividendBps`);
    ///         the guardian may veto meanwhile.
    /// @param bps the proposed share of every invoice, in basis points, at most 10,000
    function proposeDividendBps(uint256 bps) external onlySafe {
        if (bps > BPS_DENOMINATOR) revert BpsTooHigh();
        pendingDividendBps = bps;
        dividendBpsActiveFrom = uint64(block.timestamp) + ROLE_DELAY;
        emit DividendBpsProposed(bps, dividendBpsActiveFrom);
    }

    /// @notice The activator, or the guardian, activates the pending share once its 48 hours have passed.
    function activateDividendBps() external onlyActivatorOrGuardian {
        if (dividendBpsActiveFrom == 0) revert NothingPending();
        if (block.timestamp < dividendBpsActiveFrom) revert TooEarly();
        dividendBps = pendingDividendBps;
        pendingDividendBps = 0;
        dividendBpsActiveFrom = 0;
        emit DividendBpsChanged(dividendBps);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws the pending share. Immediate.
    function cancelDividendBpsProposal() external onlySafeOrGuardian {
        if (dividendBpsActiveFrom == 0) revert NothingPending();
        pendingDividendBps = 0;
        dividendBpsActiveFrom = 0;
        emit DividendBpsProposalCancelled();
    }

    // ================================================================ payees: where the dividend pool may pay

    /// @notice The admin Safe proposes a shareholder address. Active after 48 hours (`activatePayee`); the
    ///         guardian may veto meanwhile.
    /// @param payee the proposed payee; never zero, never the admin Safe (F37), not already active
    function proposePayee(address payee) external onlySafe {
        if (payee == address(0)) revert ZeroAddress();
        _requireNotSafe(payee);
        if (isPayee[payee]) revert AlreadySet();
        uint64 activeFrom = uint64(block.timestamp) + SETTLEMENT_DELAY;
        payeeActiveFrom[payee] = activeFrom;
        emit PayeeProposed(payee, activeFrom);
    }

    /// @notice The activator, or the guardian, activates a proposed payee once its 48 hours have passed.
    /// @param payee the proposed payee
    function activatePayee(address payee) external onlyActivatorOrGuardian {
        uint64 activeFrom = payeeActiveFrom[payee];
        if (activeFrom == 0) revert NothingPending();
        if (block.timestamp < activeFrom) revert TooEarly();
        _requireNotSafe(payee);
        delete payeeActiveFrom[payee];
        isPayee[payee] = true;
        emit PayeeActivated(payee);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws a pending payee. Active payees are untouched.
    /// @param payee the proposed payee
    function cancelPayeeProposal(address payee) external onlySafeOrGuardian {
        if (payeeActiveFrom[payee] == 0) revert NothingPending();
        delete payeeActiveFrom[payee];
        emit PayeeProposalCancelled(payee);
    }

    /// @notice The admin Safe removes a payee, effective at once: a removal can only make a disbursement fail.
    /// @param payee the payee to remove (active or pending)
    function removePayee(address payee) external onlySafe {
        isPayee[payee] = false;
        delete payeeActiveFrom[payee];
        emit PayeeRemoved(payee);
    }

    // ================================================================ settlement destinations
    //
    // The allowlist of WhiteBeard's own addresses a sweep may pay: liquidity-provider accounts dedicated to
    // WhiteBeard, the treasury wallet. Adding one waits 48 hours (an alarm: a new place client backing can
    // go); removing one is immediate (it can only make sweeps fail). The admin Safe itself is never on this
    // list, refused in code (F37), so that a compromised admin Safe cannot sweep backing straight into an
    // address it controls; any other address it controls still faces the 48-hour wait and the guardian's veto.

    /// @notice The admin Safe proposes a settlement destination. Active after 48 hours (`activateSettlement`);
    ///         the guardian may veto meanwhile.
    /// @param destination the proposed destination; never zero, never the admin Safe (F37), not already active
    function proposeSettlement(address destination) external onlySafe {
        if (destination == address(0)) revert ZeroAddress();
        _requireNotSafe(destination);
        if (isSettlement[destination]) revert AlreadySet();
        uint64 activeFrom = uint64(block.timestamp) + SETTLEMENT_DELAY;
        settlementActiveFrom[destination] = activeFrom;
        emit SettlementProposed(destination, activeFrom);
    }

    /// @notice The activator, or the guardian, activates a proposed destination once its 48 hours have passed.
    /// @param destination the proposed destination
    function activateSettlement(address destination) external onlyActivatorOrGuardian {
        uint64 activeFrom = settlementActiveFrom[destination];
        if (activeFrom == 0) revert NothingPending();
        if (block.timestamp < activeFrom) revert TooEarly();
        _requireNotSafe(destination);
        delete settlementActiveFrom[destination];
        isSettlement[destination] = true;
        emit SettlementActivated(destination);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws a pending destination. Active destinations
    ///         are untouched: the guardian may stop a new place for money, not break sweeps.
    /// @param destination the proposed destination
    function cancelSettlementProposal(address destination) external onlySafeOrGuardian {
        if (settlementActiveFrom[destination] == 0) revert NothingPending();
        delete settlementActiveFrom[destination];
        emit SettlementProposalCancelled(destination);
    }

    /// @notice The admin Safe removes a destination, effective at once: a removal can only make sweeps fail,
    ///         never redirect them.
    /// @param destination the destination to remove (active or pending)
    function removeSettlement(address destination) external onlySafe {
        isSettlement[destination] = false;
        delete settlementActiveFrom[destination];
        emit SettlementRemoved(destination);
    }

    // ================================================================ caps: raise 48 h, lower now

    /// @notice The admin Safe proposes new values for both caps. Active after 48 hours (`activateCaps`); the
    ///         guardian may veto meanwhile. A raise widens what the automated key can do, hence the wait; to
    ///         lower at once use `lowerCaps`.
    /// @param newDailyWithdrawalCap    the proposed per-client payout cap, in USDC units (6 decimals)
    /// @param newOperatorDailySweepCap the proposed operator sweep total, in USDC units (6 decimals)
    function proposeCaps(uint256 newDailyWithdrawalCap, uint256 newOperatorDailySweepCap) external onlySafe {
        pendingDailyWithdrawalCap = newDailyWithdrawalCap;
        pendingOperatorDailySweepCap = newOperatorDailySweepCap;
        capsActiveFrom = uint64(block.timestamp) + CAP_RAISE_DELAY;
        emit CapsProposed(newDailyWithdrawalCap, newOperatorDailySweepCap, capsActiveFrom);
    }

    /// @notice The activator, or the guardian, activates the pending caps once their 48 hours have passed.
    function activateCaps() external onlyActivatorOrGuardian {
        if (capsActiveFrom == 0) revert NothingPending();
        if (block.timestamp < capsActiveFrom) revert TooEarly();
        dailyWithdrawalCap = pendingDailyWithdrawalCap;
        operatorDailySweepCap = pendingOperatorDailySweepCap;
        pendingDailyWithdrawalCap = 0;
        pendingOperatorDailySweepCap = 0;
        capsActiveFrom = 0;
        emit CapsChanged(dailyWithdrawalCap, operatorDailySweepCap);
    }

    /// @notice The admin Safe lowers one or both caps at once: lowering can only make the operator need the
    ///         Safe sooner. Also drops any pending raise, so an emergency lowering cannot be undone two days
    ///         later by a proposal made before the emergency.
    /// @param newDailyWithdrawalCap    the new per-client payout cap; at most the current one
    /// @param newOperatorDailySweepCap the new operator sweep total; at most the current one
    function lowerCaps(uint256 newDailyWithdrawalCap, uint256 newOperatorDailySweepCap) external onlySafe {
        if (newDailyWithdrawalCap > dailyWithdrawalCap || newOperatorDailySweepCap > operatorDailySweepCap) {
            revert RaiseNeedsDelay();
        }
        dailyWithdrawalCap = newDailyWithdrawalCap;
        operatorDailySweepCap = newOperatorDailySweepCap;
        _dropPendingCaps();
        emit CapsChanged(newDailyWithdrawalCap, newOperatorDailySweepCap);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws the pending caps without changing the caps
    ///         in force. Immediate.
    function cancelCapsProposal() external onlySafeOrGuardian {
        if (capsActiveFrom == 0) revert NothingPending();
        _dropPendingCaps();
    }

    /// @dev Deletes a pending caps proposal, with its event (`lowerCaps`, `cancelCapsProposal`).
    function _dropPendingCaps() private {
        if (capsActiveFrom != 0) {
            pendingDailyWithdrawalCap = 0;
            pendingOperatorDailySweepCap = 0;
            capsActiveFrom = 0;
            emit CapsProposalCancelled();
        }
    }

    // ================================================================ billing cap: raise 12 h, lower now

    /// @notice The admin Safe proposes a new per-client billing cap. Active after 12 hours (`activateBillingCap`);
    ///         the guardian may veto meanwhile. Both raising and lowering may go this way; to lower at once use
    ///         `lowerBillingCap`.
    /// @param newDailyBillingCap the proposed cap, in USDC units (6 decimals)
    function proposeBillingCap(uint256 newDailyBillingCap) external onlySafe {
        pendingDailyBillingCap = newDailyBillingCap;
        billingCapActiveFrom = uint64(block.timestamp) + BILLING_CAP_RAISE_DELAY;
        emit BillingCapProposed(newDailyBillingCap, billingCapActiveFrom);
    }

    /// @notice The activator, or the guardian, activates the pending billing cap once its 12 hours have passed.
    function activateBillingCap() external onlyActivatorOrGuardian {
        if (billingCapActiveFrom == 0) revert NothingPending();
        if (block.timestamp < billingCapActiveFrom) revert TooEarly();
        dailyBillingCap = pendingDailyBillingCap;
        pendingDailyBillingCap = 0;
        billingCapActiveFrom = 0;
        emit BillingCapChanged(dailyBillingCap);
    }

    /// @notice The admin Safe lowers the billing cap at once: lowering only narrows what a stolen billing key could
    ///         take. Drops any pending proposal, so an emergency lowering cannot be undone by an earlier raise.
    /// @param newDailyBillingCap the new cap; at most the current one
    function lowerBillingCap(uint256 newDailyBillingCap) external onlySafe {
        if (newDailyBillingCap > dailyBillingCap) revert RaiseNeedsDelay();
        dailyBillingCap = newDailyBillingCap;
        _dropPendingBillingCap();
        emit BillingCapChanged(newDailyBillingCap);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws the pending billing cap without changing the
    ///         cap in force. Immediate.
    function cancelBillingCapProposal() external onlySafeOrGuardian {
        if (billingCapActiveFrom == 0) revert NothingPending();
        _dropPendingBillingCap();
    }

    /// @dev Deletes a pending billing cap proposal, with its event (`lowerBillingCap`, `cancelBillingCapProposal`).
    function _dropPendingBillingCap() private {
        if (billingCapActiveFrom != 0) {
            pendingDailyBillingCap = 0;
            billingCapActiveFrom = 0;
            emit BillingCapProposalCancelled();
        }
    }

    // =============================================================== backing floor (lower 48 h, raise now), dial (now)

    /// @notice The admin Safe proposes a lower backing floor. Active after 48 hours (`activateMinBackingBps`);
    ///         the guardian may veto meanwhile. The floor is the promise to clients, so lowering it is the one
    ///         backing change that waits.
    /// @param bps the proposed floor, in basis points, at most 10,000
    function proposeMinBackingBps(uint256 bps) external onlySafe {
        if (bps > BPS_DENOMINATOR) revert BpsTooHigh();
        pendingMinBackingBps = bps;
        minBackingBpsActiveFrom = uint64(block.timestamp) + ROLE_DELAY;
        emit MinBackingBpsProposed(bps, minBackingBpsActiveFrom);
    }

    /// @notice The activator, or the guardian, activates the pending floor once its 48 hours have passed. The
    ///         working ratio is never below the floor, so if the new floor is higher than the ratio in force
    ///         the ratio rises with it.
    function activateMinBackingBps() external onlyActivatorOrGuardian {
        if (minBackingBpsActiveFrom == 0) revert NothingPending();
        if (block.timestamp < minBackingBpsActiveFrom) revert TooEarly();
        _setMinBackingBps(pendingMinBackingBps);
        pendingMinBackingBps = 0;
        minBackingBpsActiveFrom = 0;
    }

    /// @notice The admin Safe raises the floor at once: a stronger promise to clients needs no delay. Also drops
    ///         any pending lowering, and raises the working ratio to the new floor if it was below it.
    /// @param bps the new floor, in basis points; at least the current one and at most 10,000
    function raiseMinBackingBps(uint256 bps) external onlySafe {
        if (bps > BPS_DENOMINATOR) revert BpsTooHigh();
        if (bps < minBackingBps) revert LowerNeedsDelay();
        _dropPendingMinBackingBps();
        _setMinBackingBps(bps);
    }

    /// @notice The admin Safe, or the guardian as a veto, withdraws the pending floor. Immediate.
    function cancelMinBackingBpsProposal() external onlySafeOrGuardian {
        if (minBackingBpsActiveFrom == 0) revert NothingPending();
        _dropPendingMinBackingBps();
    }

    /// @notice The admin Safe sets the working backing ratio at once, anywhere from the floor up to 10,000. This
    ///         is the hedging dial: lowering it lets the next sweep move more of clients' backing to liquidity
    ///         providers, raising it brings more back on-chain at the next settlement.
    /// @param bps the new ratio, in basis points; at least `minBackingBps` and at most 10,000
    function setBackingBps(uint256 bps) external onlySafe {
        if (bps > BPS_DENOMINATOR) revert BpsTooHigh();
        if (bps < minBackingBps) revert BelowFloor();
        backingBps = bps;
        emit BackingBpsChanged(bps);
    }

    /// @notice The admin Safe gives one client their own working ratio, at once, anywhere from the floor up to
    ///         10,000, or clears it with zero so the client follows the global ratio again. The floor still
    ///         applies: a later higher floor overrules the stored value for as long as it stands (`backingBpsOf`),
    ///         and the stored value returns when the floor comes back down.
    /// @param clientId the client's identifier
    /// @param bps the client's ratio in basis points; zero to clear; otherwise at least `minBackingBps`
    function setClientBackingBps(bytes32 clientId, uint256 bps) external onlySafe {
        if (bps > BPS_DENOMINATOR) revert BpsTooHigh();
        if (bps != 0 && bps < minBackingBps) revert BelowFloor();
        clientBackingBps[clientId] = bps;
        emit ClientBackingBpsChanged(clientId, bps);
    }

    /// @notice The backing ratio the nightly settlement applies to a client: the client's own ratio if one is
    ///         set, otherwise the global one, and never below the floor.
    /// @param clientId the client's identifier
    /// @return bps the ratio in force for this client, in basis points
    function backingBpsOf(bytes32 clientId) external view returns (uint256 bps) {
        bps = clientBackingBps[clientId];
        if (bps == 0) bps = backingBps;
        if (bps < minBackingBps) bps = minBackingBps;
    }

    /// @dev Writes the floor and lifts the working ratio onto it if the ratio was lower.
    /// @param bps the new floor
    function _setMinBackingBps(uint256 bps) private {
        minBackingBps = bps;
        emit MinBackingBpsChanged(bps);
        if (backingBps < bps) {
            backingBps = bps;
            emit BackingBpsChanged(bps);
        }
    }

    /// @dev Deletes a pending floor proposal, with its event (`raiseMinBackingBps`, `cancelMinBackingBpsProposal`).
    function _dropPendingMinBackingBps() private {
        if (minBackingBpsActiveFrom != 0) {
            pendingMinBackingBps = 0;
            minBackingBpsActiveFrom = 0;
            emit MinBackingBpsProposalCancelled();
        }
    }

    // ================================================================ pause: Safe or guardian stop, Safe restarts

    /// @notice Stops every outflow everywhere in one transaction: payouts, own-wallet withdrawals, sweeps,
    ///         top-ups, invoices, dividend disbursements and new deposits are refused by every contract in the
    ///         system while set. USDC can still arrive, the client's forced exit still runs, and migrations
    ///         can still execute, which is how a defect is fixed under pause. The admin Safe or the guardian
    ///         may set it. Immediate.
    function pause() external onlySafeOrGuardian {
        paused = true;
        emit PausedBy(msg.sender);
    }

    /// @notice Only the admin Safe restarts. The guardian can stop, never restart, never move money.
    function unpause() external onlySafe {
        if (!paused) revert NotPaused();
        paused = false;
        emit Unpaused();
    }

    // ================================================================ operator sweep allowance (24 h window)

    /// @notice Called by a client contract during an operator-initiated sweep to charge the amount against
    ///         the operator's 24-hour total across all clients. Only a registered client contract may call
    ///         it. Reverts above the cap, which reverts the sweep. The window is fixed: opened by the first
    ///         charge, reset once 24 hours have passed, so the worst case over any single day is twice the cap.
    /// @param amount the amount being swept, in USDC units (6 decimals)
    function consumeOperatorSweepAllowance(uint256 amount) external {
        if (!isClient(msg.sender)) revert NotClient();
        if (block.timestamp >= sweepWindowStart + WINDOW) {
            sweepWindowStart = uint64(block.timestamp);
            sweptInWindow = 0;
        }
        uint256 total = sweptInWindow + amount;
        if (total > operatorDailySweepCap) revert OperatorSweepCapExceeded();
        sweptInWindow = total;
        emit OperatorSweep(msg.sender, amount, total);
    }

    // ================================================================ billing allowance (24 h window per client)

    /// @notice Called by a client contract during an invoice settlement to charge the amount against that
    ///         client's 24-hour billing cap (F41). Only a registered client contract may call it, and it
    ///         charges the caller's own window. Reverts above the cap, which reverts the settlement. The window
    ///         is fixed: opened by the first charge, reset once 24 hours have passed. Invoices settle once a
    ///         day, so an honest settlement opens a fresh window each time; the cap bounds what a stolen
    ///         billing key could take from one client before the admin Safe removes it.
    /// @param amount the amount being settled, in USDC units (6 decimals)
    function consumeBillingAllowance(uint256 amount) external {
        if (!isClient(msg.sender)) revert NotClient();
        uint256 total;
        if (block.timestamp >= billingWindowStart[msg.sender] + WINDOW) {
            billingWindowStart[msg.sender] = uint64(block.timestamp);
            total = amount;
        } else {
            total = billedInWindow[msg.sender] + amount;
        }
        if (total > dailyBillingCap) revert BillingCapExceeded();
        billedInWindow[msg.sender] = total;
        emit BillingCharged(msg.sender, amount, total);
    }

    // ================================================================ batch sweep

    /// @notice Sweeps many client contracts in one transaction. Callable by the admin Safe or the operator;
    ///         every entry must be a registered client contract, and each one enforces its own bounds
    ///         (backing, the settlement allowlist, its freezes) and, for the operator, charges the 24-hour
    ///         total. While the batch runs, `currentSweeper` tells each client contract who initiated it.
    ///         Atomic: one failing entry reverts the whole batch, so the caller sizes every amount from the
    ///         figures it has just read. The registry itself never holds USDC.
    /// @param clients the client contracts to sweep
    /// @param amounts the amount to sweep from each, in USDC units (6 decimals); same length as `clients`
    /// @param to      the settlement destination every amount is paid to
    function sweepMany(address[] calldata clients, uint256[] calldata amounts, address to) external {
        if (msg.sender != safe && msg.sender != operator) revert NotSweeper();
        if (clients.length != amounts.length) revert LengthMismatch();
        _currentSweeper = msg.sender;
        for (uint256 i = 0; i < clients.length; i++) {
            if (!isClient(clients[i])) revert NotClient(); // fail early on a typo
            IClientSweep(clients[i]).sweep(amounts[i], to);
        }
        _currentSweeper = address(0);
    }

    /// @notice Who initiated the batch sweep currently executing.
    /// @return the admin Safe or the operator during `sweepMany`, zero at any other time
    function currentSweeper() external view returns (address) {
        return _currentSweeper;
    }

    // ================================================================ views

    /// @notice The seven operating role holders in one call; with `feeRoles` this is the whole role table.
    /// @return safe_      the admin Safe
    /// @return guardian_  the guardian Safe
    /// @return operator_  the operator, or zero
    /// @return freezer_   the freezer, or zero
    /// @return activator_ the activator, or zero
    /// @return deployer_  the deployer, or zero
    /// @return vault_     the payout vault, or zero
    function roles()
        external
        view
        returns (
            address safe_,
            address guardian_,
            address operator_,
            address freezer_,
            address activator_,
            address deployer_,
            address vault_
        )
    {
        return (safe, guardian, operator, freezer, activator, deployer, vault);
    }

    /// @notice The fee roles and the dividend share in one call.
    /// @return billing_     the billing key, or zero
    /// @return treasury_    the treasury Safe
    /// @return dividend_    the dividend pool, or zero
    /// @return distributor_ the distributor key, or zero
    /// @return dividendBps_ the dividend share, in basis points
    function feeRoles()
        external
        view
        returns (address billing_, address treasury_, address dividend_, address distributor_, uint256 dividendBps_)
    {
        return (billing, treasury, dividend, distributor, dividendBps);
    }
}

/// @dev The one view of a client contract the registry reads: its client identifier.
interface IClientView {
    /// @notice The client identifier a client contract was deployed with; every contract of one client, across
    ///         migrations, carries the same id. Read by `registerClient` and `recordMigration` to key `currentOf`.
    /// @return the client id
    function clientId() external view returns (bytes32);
}

/// @dev The one function of a client contract the registry calls, from `sweepMany`.
interface IClientSweep {
    /// @notice Sweeps `amount` of the client's backing to a settlement destination. The client contract enforces
    ///         its own bounds (backing, the settlement allowlist, its freezes, the pause) and, when the batch was
    ///         initiated by the operator (`currentSweeper`), charges the operator's 24-hour total.
    /// @param amount the amount to sweep, in USDC units (6 decimals)
    /// @param to     the settlement destination, which must be allowlisted (`isSettlement`)
    function sweep(uint256 amount, address to) external;
}
