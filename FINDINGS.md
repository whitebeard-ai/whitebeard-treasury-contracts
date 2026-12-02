# Findings from WhiteBeard's pre-audit review

This is the list of findings from WhiteBeard's own source review and quality control of the
contracts in `src/`, between 2026-10-10 and 2026-11-20, before the code was frozen for this
competition. Each entry says what the issue risked, what was decided, and what changed in the code
and the tests. Two of them were accepted without a code change (F1, F5), one was applied and reverted
the same day (F2), and one is a pointer rather than a finding (F8).

The list is published for two reasons. First, so that researchers do not spend time rediscovering
what is already known and settled: a report that matches an entry below is not new, although a
report that shows an entry's fix to be incomplete is very welcome. Second, so that the references in
the code resolve: the NatSpec comments in `src/`, the test names in `test/` and the brief (AUDIT.md)
cite these entries by number, `F36`, `F41` and so on. The numbers are the original ones; nothing has
been renumbered, which is why F2, F6 and F1 were decided first and F8 is a pointer.

Vocabulary used throughout: "the admin Safe" (or "the Safe") is the multisignature wallet that
administers the registry; "the guardian Safe" (or "the guardian") is a second multisignature wallet
with stop-only powers; "the Controller" is WhiteBeard's automated off-chain service, which holds the
operator key and runs the nightly settlement; "the client" is the holder of the P-256 passkey enrolled
in a client contract; "the specification" is SPEC.md. The off-chain MetaTrader 5 (MT5) trading account
is the ledger the on-chain counters mirror.

## Where USDC moves

Every `safeTransfer` and `safeTransferFrom` of USDC in the code base, with its destination and its
bound. There are eleven; the review guide listed ten until F35 added `forwardToCurrent`. If your
reading finds a twelfth, that is a finding.

| Where | Destination | Bound |
| --- | --- | --- |
| `WhiteBeard.exit` | the registered payout address | `free`; the per-client daily cap unless the Safe co-signs |
| `WhiteBeard.executeForcedExit` | the registered payout address | the entire balance, 30 days after the client's request with no co-signed payout in between and no compliance hold |
| `WhiteBeard.sweep` (directly or through `WhiteBeardRegistry.sweepMany`) | a settlement address | `backing`; the operator's daily total |
| `WhiteBeard.topUp` | into the client contract (a pull from `msg.sender`) | the caller is the vault or a settlement address |
| `WhiteBeard.settleInvoice` | the treasury Safe and the dividend pool | `free`; the billing role; the per-client daily billing cap (F41); the split from the registry |
| `WhiteBeard._executeMigration` | the factory-deployed successor, if it still carries the key in force (F28) | 7 days and the client's acceptance; there is no other way (F30) |
| `WhiteBeard.forwardToCurrent` | the registry's current contract for the same client id | a retired contract only; the whole balance (F35) |
| `WhiteBeardPayoutVault.withdraw` | a settlement address | Safe only |
| `WhiteBeardPayoutVault.withdrawToTreasury` | the treasury Safe | guardian or Safe (F17) |
| `WhiteBeardDividend.disburse` / `disburseMany` | allowlisted payees | the distributor role; not paused |
| `WhiteBeardDividend.withdraw` | the treasury Safe | Safe only |

Plus `WhiteBeard.rescueToken`, which moves any token except USDC to the admin Safe. The registry and
the factory hold no USDC and have no transfer. The client contract has no `receive` or `fallback`, so
ETH cannot get stuck in it.

## The invariants the fuzzer holds

`test/Invariants.t.sol` drives one client contract with every party (the client, the operator, the
Safe, the guardian, the freezer, the billing key, the vault, a stranger) acting at random, and checks
after every call:

- `invariant_usdcOnlyLeavesToAllowedDestinations`: every unit of USDC that left the contract went to
  the registered payout address, a settlement address, the treasury Safe, the dividend pool or a
  successor; never to a stranger, never to the admin Safe (whose balance stays zero).
- `invariant_sweptNeverExceedsDeposited`: `swept` never exceeds what was deposited plus top-ups:
  WhiteBeard never takes more than the client ever deposited.
- `invariant_accountingIdentities`: `backing`, `owed` and `free` agree with the counters and the balance.
- `invariant_nonceCountsInstructions`: the nonce equals the number of accepted client instructions.
- `invariant_capsHold`: the operator's payout and sweep windows and the billing window hold.
- `invariant_registryUntouched`: the registry's settings, which decide where money can go, are
  changed by nothing but the Safe.

The handler also pulls the forced-exit switch at random, batches top-ups, invoices at random and
tries `reverseDeposit` from both the operator and the Safe.

## The findings

### F1. The 24 h windows are fixed, not rolling

**Status:** accepted, documented; no code change (2026-10-10).

`_consumeDailyCap` in the client contract, `consumeOperatorSweepAllowance` in the registry and both
vault windows open a 24-hour window at the first use and reset it once it has elapsed. In any 24-hour
span that straddles a window boundary, up to twice the cap can pass (the cap at 23:59 of one window,
the cap again at 00:01 of the next). The specification had said "rolling 24 h" for the per-client
payout cap, the operator sweep total and the vault's two top-up caps. A true rolling window costs a
ring buffer per contract and more gas per payout.

Decided: accept the fixed window and state it everywhere ("a window opens with the first payout and
lasts 24 hours; the worst case over any day is twice the cap"), choosing the cap values with that in
mind. The per-client payout cap stays at 10,000 USDC; the factor of two applies to the bound on the
operator key, not to what any one client can take. Tests: `test_exit_dailyCap_operator_rolling`,
`test_exit_dailyWindow_isCumulative`, `test_consumeAllowance_rollingWindow`, `test_topUp_perClientCap_rolling`.

### F2. A stolen passkey can cancel the Safe's recovery for ever

**Status:** applied, then reverted the same day (2026-10-10). The code is as before F2.

The specification calls the Safe's `recoverClientKey` the only tie-breaker of a shared-key stalemate
(an attacker holds a copy of the owner's passkey) and says the client may cancel a recovery with the
old key during the 72-hour delay. `cancelKeyChange` needs only `_live()` and the current key, so it
works while the client is frozen and cancels a Safe recovery. An attacker holding the owner's passkey
can therefore cancel every recovery at hour 71, indefinitely. No USDC is at risk (the owner's freeze
holds), but the owner is locked out for good and the Safe has no tie-breaker. Confirmed: three
recoveries in a row cancelled by the shared key, the owner's key still in force.

The fix first applied (a Safe recovery is uncancellable while the client is frozen) was reverted the
same day after checking a hostile Safe against key recovery: with it, a compromised Safe quorum could
`clientFreeze` a client, `recoverClientKey` to its own key with no veto, then register an address and
withdraw in about four days. That breaks the property of SPEC.md section 1, which must hold against the
Safe too. The original problem is a nuisance, not a loss: in the shared-key case the owner still
controls the registered payout wallet, so the resolution is operational (freeze, identity check, exit
everything to the registered wallet with support, a fresh contract). The client's veto over the Safe
is now pinned by `test_recoverKey_hostileSafe_clientKeyCancelsWhileFrozen`. A stronger design that
handles both cases (a recovery endorsed by a transaction from the registered wallet) is noted for a
later version.

### F3. Freezes do not travel with a migration

**Status:** applied (2026-10-10); the "Safe decides about frozen clients" half reversed by F30.

`acceptMigration` needed only `_live()` and the client key, so a frozen client (or an attacker with
the key) could accept a Safe-proposed migration after 7 days and the successor started unfrozen. The
successor has no registered address and every payout needs the operator, so this was a nuisance, not
a loss. Applied: `acceptMigration` reverts `AdminFrozen` / `ClientFrozen`; the Controller re-applies
the freeze on the successor; the specification notes that the registered address did not carry over
either (F29 changed that later). Test `test_migrate_acceptRefusedWhileFrozen_untilCleared`.

### F4. A lowered cap is undone by an earlier raise proposal

**Status:** applied (2026-10-10).

Registry and vault: `proposeCaps(high)`, then an incident, `lowerCaps(low)` takes effect at once, then
48 hours after the proposal anyone calls `activateCaps` and the high values land. There was no
`cancelCapsProposal`. The same shape existed for roles: `removeRole(OPERATOR)` did not clear a pending
`proposeRole(OPERATOR)`, so a key proposed before an incident still activated. Confirmed by test.

Applied: `lowerCaps` drops a pending raise, `removeRole` drops a pending proposal for that role, and
both the registry and the vault gained an explicit `cancelCapsProposal`. Operationally, after any
emergency removal every pending proposal is checked and cancelled. Tests
`test_caps_lowerDropsPendingRaise`, `test_caps_cancelProposal_safeOnly`,
`test_roles_removeDropsPendingProposal`, vault `test_caps_lowerDropsPending_cancelProposal`.

### F5. The operator can pre-empt a client's deployment

**Status:** note; accepted (2026-10-10). Superseded in substance by F32.

`factory.deploy` was operator-or-Safe and one per `clientId`. A compromised operator could deploy a
contract for a client who had not reached KYC yet, with an attacker's key, and the real deployment
then failed with `AlreadyDeployed`. Recovery is `recoverClientKey` by the Safe (72 h), and the
application already compares the key the factory emits with the one it enrolled (`test_K1_keyInConstructor_factoryEmitsIt`).
Accepted at the time with the recovery steps recorded; F32 later took `deploy` away from the operator
altogether.

### F6. The operator alone can turn backing into free funds

**Status:** applied (2026-10-10): `reverseDeposit` is Safe-only.

`reverseDeposit` exists for the cases where an MT5 credit was refused, timed out or was reorged away
(scenarios D4 to D6). It was callable by the operator alone, for any amount up to `deposited`. A
compromised operator key plus a colluding client (or an attacker who is also a client): deposit
10,000, MT5 credited 10,000, `reverseDeposit(10,000)`, `exit(10,000)` co-signed by the same key within
the daily cap, while the MT5 balance still stands. Confirmed by test. The loss is bounded by the daily
cap per colluding client per day, the same bound the specification already accepts for the operator
key, but through a path the specification did not describe, and it also let an operator mis-state the
counters for every client at once.

Decided: `reverseDeposit` requires `msg.sender == registry.safe()`. The reversal cases are rare
operational events that already open a case in WhiteBeard's back office; the Controller proposes the
exact transaction to the Safe, which approves it, as above-cap payouts work. The alternative
(a 24-hour pending reversal the Safe can cancel) was rejected because the client would wait a day for
funds the application already knows are theirs. Tests `test_reverseDeposit_safeOnly_boundedByDeposited`,
`test_reverseDeposit_operatorCannotFreeBackingForAnExit`, `test_D4_D5_D6_*`; the invariant handler
tries both parties.

### F7. Specification tidy-ups

**Status:** applied (2026-10-10).

Six small gaps between the specification and the code, all settled:

- The specification mentioned an "implementations list" in the registry; there is none. The registry's
  `isClient` (from `factoryOf`) is the list.
- The EIP-712 type strings are recorded exactly, since the application signs them:
  `RecordWithdrawalToWallet(uint256 amount,bytes32 mt5Ref,uint256 nonce,uint256 expiresAt)`,
  `Exit(uint256 amount,uint256 nonce,uint256 expiresAt)` (and, since F39,
  `AcceptMigration(address successor,uint256 nonce,uint256 expiresAt)`). Test `test_eip712_typeStrings_pinned`.
- Guardian replacement is a 48-hour role change like the other roles; the specification now lists it.
- `lowerCaps` reverted with `TooEarly` when asked to raise; renamed `RaiseNeedsDelay`, as the vault does.
- `sweepMany` did not check `isClient` on its entries. Harmless (the registry holds nothing and each
  callee checks the initiator), but one line makes a typo in the batch fail early. Test
  `test_sweepMany_rejectsNonClientEntries`.
- The specification notes that a successor starts with no freezes (F3).

### F8. What the auditor should look hardest at

**Status:** note. Not a finding: the list of places where a mistake would matter most. It is in
AUDIT.md, "Where to look hardest"; the number is kept here so that references to it resolve.

### F9. Migration could not reach new code

**Status:** applied (2026-10-10); the Safe's same-factory completion path later removed by F30.

The factory embedded one fixed copy of the client contract's bytecode and the registry's factory was
set once for ever, so `migrate` could only move a client to another copy of the same code. The
specification promised that migration "protects against a contract defect"; the implementation could
not keep that promise, and in a real defect the only way to move clients off the code would have been
to unpause with the defect live.

Applied: the registry keeps a list of factories (the first set at deployment with `setFactory`, every
later one a 7-day Safe proposal through `proposeFactory` / `activateFactory`, never removed, no limit
on their number); each factory records its deployments with `registry.registerClient`, so `isClient`
and `factoryOf` are one mapping read and replace the single factory everywhere. Same-code is "same
factory" rather than a code-hash comparison because EIP-712 caches each contract's own address as an
immutable, so no two client contracts share a code hash. A cap of 8 factories, first put on the list
to bound a lookup loop, was removed in QC: immutable code should not carry a ceiling, and the mapping
makes the loop unnecessary. Tests `test_proposeFactory_*`, `test_factories_unbounded_constantLookup`,
`test_registerClient_onlyFactories_once`, `test_migrate_newCode_onlyTheClientAccepts` (with a mock v2
factory and contract, `test/mocks/ClientV2Mock.sol`).

### F10. A hacked admin Safe could steal backing and take over the registry

**Status:** applied (2026-10-15).

Nothing sits above the Safe by design, so a compromised quorum could add its own settlement address
(48 h), install its own operator (48 h), register its own factory (7 d) or hand itself the registry
(7 d), and sweep every client's backing into an address it controls, at once if the Safe was itself a
settlement destination.

Applied, three rules: (1) the admin Safe is never a settlement destination (an operational rule here;
enforced in code by F37); (2) the guardian may cancel any pending registry proposal:
`cancelSafeProposal`, `cancelRoleProposal`, `cancelSettlementProposal` (new), `cancelCapsProposal`,
`cancelFactoryProposal` are Safe-or-guardian and stop-only; (3) that includes the proposal replacing
the guardian itself, so a compromised Safe cannot remove the one party that blocks it. Tests
`test_guardian_vetoesEveryPendingProposal`, `test_guardian_cannotProposeActivateOrRemove`, scenario
`test_O9b_hostileSafeProposals_guardianVetoes`.

### F11. A hacked admin Safe could trap every client's funds for ever

**Status:** applied (2026-10-15).

With F10 closed, a hostile Safe still removes the operator and refuses to co-sign, and no client can
ever withdraw: not stolen, stuck. No key can be given the power to break the trap without becoming a
new single point of failure, so the remedy is time: `requestForcedExit` (client key), 30 days with no
co-signed payout, then `executeForcedExit` (anyone) pays the entire balance to the registered payout
address. It ignores the pause, the client freeze and a Safe-set admin freeze; it respects a compliance
hold, which is a freeze set by the guardian or the freezer, recorded in `complianceHold` and never
downgraded by the Safe. Any co-signed payout clears the request, so in normal operation the switch
never fires. The nightly sweeps keep backing at or below the MT5 balance, which is what makes a
whole-balance payout safe: `deposited` falls by the backing returned and the Controller debits MT5 by
the same figure. Two alternatives were rejected: a forced exit of free funds only (too small to
matter) and a recovery endorsed from the registered wallet (unneeded complexity). Tests
`test_forcedExit_*` (6), scenario `test_O9a_hostileSafeTrap_clientsLeaveAfter30Days`; the invariant
handler pulls the switch at random.

### F12. One contract for every client type, billing under the registry

**Status:** applied (2026-10-17).

Decided: one contract for every client type (quants, brokers, liquidity providers and plugin clients
alike), rather than a quant-only contract beside legacy per-client wallets. `WhiteBeardQuant` became
`WhiteBeard`, one per client of any type; `WhiteBeardQuantFactory` became `WhiteBeardFactory`
(`isClient`, `clientOf`, `ClientDeployed`). `settleInvoice`, with the legacy signature and event,
joined the client contract: bounded to free funds, refused under pause and admin freeze, paying only
the registry's treasury Safe and dividend pool, uncapped at the time (F41 added the cap). The registry
gained the roles `BILLING`, `TREASURY` (never zero, never the admin Safe), `DIVIDEND` and
`DISTRIBUTOR`, the `dividendBps` split (48 h, veto) and the payee allowlist (48 h to add, veto,
instant removal). The new `WhiteBeardDividend` pool pays allowlisted payees on the distributor's call
and the treasury on the Safe's. The legacy contracts were moved out of the compiled tree (`legacy/`, outside `src/`); the new stack reads
none of them. Tests `test_settleInvoice_*`,
`test/WhiteBeardDividend.t.sol`, `test_constructor_feeArguments`, `test_feeRoles_*`,
`test_dividendBps_*`, `test_payees_*`, scenarios `test_B1_*`, `test_B2_*`, `test_B3_*`; the invariant
handler invoices at random and the destination invariant admits the treasury and the pool and asserts
that the admin Safe's balance stays zero.

### F13. Which contract is the client's

**Status:** applied (2026-10-17); the Safe's `setCurrent` of this finding removed by F36.

The factory's `clientOf` pointed at the first deployment for ever, so after a migration or a fresh
start it named a retired contract. Moved to the registry as `currentOf[clientId]`: set by the first
`registerClient` for an id, moved by `recordMigration` (callable only by a registered contract that is
its id's current one, from inside `_executeMigration`, so the pointer moves exactly when the funds do
and never on a proposal or a cancel), or by the client's accepted fresh start (`acceptFreshStart`,
F36). The factory keeps no state at all: `deploy` reads `registry.currentOf` and refuses a second
first deployment across every factory. Tests `test_currentOf_movesOnMigration_notOnProposalOrCancel`,
`test_currentOf_freshStart_clientSignsSafeCannot`.

### F14. A code upgrade across a million clients

**Status:** applied (2026-10-17).

With `deploySuccessor` Safe-only, upgrading every client to new code cost two Safe transactions per
client (deploy the successor, then `migrate`): thousands of signed batches at scale. Now the operator
may deploy a successor when, and only when, the key it passes equals the active key of the client's
current contract; a same-key successor obeys nobody but the client, so the automated service gains no
power by staging one. `migrate` stays Safe-only (the one path that moves USDC outside the standard
rules) and the client's acceptance stays required (for new code then; for every migration since F30).
A successor with a different key, the fresh start after a compromised passkey, stays Safe-only. Tests
`test_deploySuccessor_operatorOnlyWithCurrentKey`, `test_deploySuccessor_operatorFollowsActiveKey`,
`test_deploySuccessor_newKeySafeOnly_notRegisteredAsPrimary`.

### F15. The nightly settlement: WhiteBeard's money is always backing

**Status:** applied (2026-10-17).

Decided: every day each client's contract should hold exactly their MT5 balance, so clients see their
statement figure in their own contract. The gains leg exposed a trap in `topUp`: its excess beyond
`swept` became free funds, exitable without an MT5 debit, so a nightly profit top-up would have paid
profit twice. Applied: `topUp` repays `swept` first and raises `deposited` with the rest, so backing
rises by the full amount and free is unchanged; profit leaves only through MT5-debiting payouts. The
vault gained `topUpMany` (batch, atomic, caps per entry) as the counterpart of `sweepMany`, and the
vault is made a settlement destination so that losses flow into it. Tests
`test_topUp_fromVault_repaysSweptFirst`, `test_W5_*`, `test_O5a_*` (the float is swept straight back),
`test_topUpMany_batch_atomic_capsPerEntry`, scenario `test_S1_nightlySettlement_backingEqualsTradingBalance`;
the invariant handler batches top-ups and counts top-up-raised `deposited`; fork `test_fork_topUpManyGas`
measures the real per-client gas.

### F16. The published backing floor and the hedging dial

**Status:** applied (2026-10-17; revised the same day; launch values revised 2026-11-29).

Growth may need WhiteBeard's capital at liquidity providers faster than parallel money can be raised,
so the nightly settlement must be able to keep less than 100 percent of each client's balance
on-chain. Two registry values: the floor `minBackingBps` (lowered only by `proposeMinBackingBps` /
`activateMinBackingBps` after 48 hours under the guardian's veto; raised at once by
`raiseMinBackingBps`, which drops a pending lowering and lifts the dial if it was below) and the dial
`backingBps` (set at once by `setBackingBps`, anywhere at or above the floor). Both are constructor
arguments; 5,000 at launch when decided, revised on 2026-11-29 to 0 at launch and raised later with the
same logic. A single delayed ratio was tried first and replaced the same day: a large deposit must be
hedged at the providers the hour it arrives, so the working ratio cannot wait, while the floor is the
promise clients can rely on. The contracts never read trading-account balances, so the value binds the
off-chain settlement rather than any function here; it is on-chain for the delay, the veto and the
visibility. The nightly job sweeps first, then tops up. Tests
`test_backing_floorWaitsAndIsVetoable_dialMovesNowWithinFloor`, `test_constructor_backingArguments`;
the guardian veto test includes the floor. F31 added a per-client dial beside it.

### F17. A lost admin Safe could hold the vault hostage

**Status:** applied (2026-10-18).

The vault is a settlement destination for the nightly settlement, so a hostile admin Safe could sweep
every client's backing into it in one batch and then refuse the only exit, `withdraw`, which was
Safe-only: nothing stolen, everything unreachable, forced exits returning only free funds. Applied:
`withdrawToTreasury(amount)`, callable by the guardian or the admin Safe, paying the registry's
treasury Safe and nothing else (no destination parameter). The guardian stays stop-only in substance:
it moves WhiteBeard's own money from one WhiteBeard address to another with a separate key set, taking
it out of the fight, and the vault float is no longer written off in the hostile-Safe scenario. Test
`test_withdrawToTreasury_guardianOrSafe_treasuryOnly`.

### F18. No activation open to the world: the activator role

**Status:** applied (2026-10-18).

Every `activate*` was permissionless, the common timelock pattern: the Safe decided, the delay ran,
anyone could apply. Decided: no external function should be callable by anyone when a key WhiteBeard
controls can hold it without creating a single point of failure. Applied: a registry role `activator`
(`ROLE_ACTIVATOR`, a constructor argument, installed in 48 h and removed at once like the others); the
registry's activations and the vault's `activateCaps` are callable only by the activator or the
guardian, **never by the admin Safe**. Effect: a stolen Safe quorum can propose but cannot complete
anything, since applying a change now takes a second key of a different kind (the Safe is a
multisignature wallet; the activator is an automated service key in WhiteBeard's back office); a stolen
activator can apply only what the Safe already proposed, on or after its date, and the Safe removes it
at once. No deadlock: the guardian activates in the activator's place, including the proposal that
installs its replacement; a removed activator (zero) has no power. Not the operator's key, on purpose:
it is the hottest key and already moves money within the caps; least privilege keeps the two powers
apart. `acceptSafe` (the proposed Safe only), `executeForcedExit` (anyone: the client's protection
against WhiteBeard) and the client contract's `sync*` housekeeping are unchanged. Tests
`test_activation_activatorOrGuardian_neverSafe`, `test_activator_role_lostKeyRecoveredThroughGuardian`,
`test_operator_install48h_activatorActivates`, the vault's `test_caps_raise48h_lowerNow_safeOnly`.

### F19. A key off the curve could be installed

**Status:** applied (2026-10-20). Found in internal QC.

The factory, `rotateClientKey` and `recoverClientKey` checked only that neither coordinate was zero. A
pair that is not a point on P-256 can never produce an accepted signature, so a malformed key from the
application would have produced a contract nobody could sign for: harmless at first deployment (empty;
a successor fixes it), a 72-hour lockout after a rotation matured (the old key dead by lazy promotion,
the bad key unable to cancel, the Safe's recovery the only way back). Applied: `_requireValidKey` in
the client contract, called at the constructor (so the factory's `new` reverts with `InvalidKey` before
registering anything), at the rotation and at the recovery: zero coordinates still revert `ZeroKey`,
otherwise the library's `ecAff_isOnCurve` or `InvalidKey`. A few hundred gas per key change. The
libraries are untouched: the check calls a function FreshCryptoLib already exposes. Test
`test_keyNotOnCurve_refusedAtEveryEntry`.

### F20. `mt5Ref` described as a ticket hash

**Status:** applied (2026-10-27); comment-only. Found in internal QC.

The comment on `recordWithdrawalToWallet` called `mt5Ref` "the hash of that debit ticket". It cannot
be: `mt5Ref` is inside the signed struct and the client signs before the trading account is debited
(quote, passkey signature, debit, co-signature, relay), so no ticket exists at signing time. `mt5Ref`
is the hash of the operation reference, `keccak256("WB-WDR-<op>")`, which the debit carries as its
comment; the client signs it before the debit, the operator co-signs the same digest only once the
debit with that comment has happened, and the ticket is found by the comment. No bytecode other than
the metadata hash moved.

### F21. `withdrawExternal` removed: one payout path

**Status:** applied (2026-11-10). Decided in internal QC.

`withdrawExternal` debited the trading account and paid the registered address in one call, bounded by
`balance`, and lowered `deposited` by `min(amount, deposited)`: the one place where trading-account
funding and free funds were handled together. The rule decided: funds always go MT5 → the client's
contract → outside, as two instructions, `recordWithdrawalToWallet` (bound `deposited`) then `exit`
(bound `free`); and the mirror for deposits, outside → contract → `recordDeposit` → MT5. Removed: the
function, `WITHDRAW_EXTERNAL_TYPEHASH`, `WithdrawnExternal`, `ExceedsBalance`. USDC now leaves to the
client only through `exit` and the forced exit, the daily cap gates `exit` alone, and the Controller
has one trading-account withdrawal flow (the vault top-up `T = owed + max(0, W − backing)` before the
debit, and an `eth_call` simulation of the exit after it). Not a security change: both instructions
carry the same signatures; the gain is one invariant and less code. Tests re-homed onto `exit`
(registered address, matured pending address, cap window, Safe above the cap, freezes and pause);
scenarios W3, W4, W5, W5b, W5c, W6 and W16 rewritten as two-step scenarios; the invariant handler lost
its `withdrawExternal` action.

### F22. `exit` takes no recipient argument

**Status:** applied (2026-11-10). Decided in internal QC.

`exit` carried `address recipient` in the signed struct and reverted `WrongRecipient` unless it equaled
the registered address in force. The argument protected nothing: whoever holds the passkey can sign any
recipient, and what stops them is the registered-address rule and the 24-hour delay on changing it,
both of which stay. Its one effect was a revert in the race where a pending address change matures
inside the 10-minute expiry of a signed exit, instead of a payout to the client's own newly registered
address. Removed: the parameter, `WrongRecipient`, `_requireRegisteredRecipient`. Added:
`_registeredRecipient()` (promote a matured change, revert `NoWithdrawalAddress`, return the address),
used by `exit` and by `executeForcedExit`, so both payout functions pay the registered address by the
same three lines. The type string is `Exit(uint256 amount,uint256 nonce,uint256 expiresAt)`; the
`Exited` event keeps the destination. The race becomes a Controller rule: do not relay an exit whose
expiry falls after a pending address change matures. Tests: `test_exit_recipientMustEqualRegistered`
removed; the stranger sub-step of `test_exit_safeStillNeedsClient` removed;
`test_K6_attackerChangesAddress_ownerFreezesAndCancels` now shows the payout landing at the owner's
address while the attacker's change is pending.

### F23. `reverseDeposit` refused on a retired contract

**Status:** applied (2026-11-10). Decided in internal QC.

`reverseDeposit` had no liveness check, so the Safe could lower `deposited` on a contract retired by a
migration, whose counters had already been carried to the successor. Harmless to funds (a retired
contract holds no USDC) but wrong in kind: the retired contract's counters are the record of what was
migrated and must stay as they were for audit. Added `_live()` as the first line. The functions still
callable on a retired contract, each on purpose: the two public sync helpers (idempotent), the four
freeze functions (an emergency button must never fail, and nothing can move), `releaseComplianceHold`
(the exit path must stay releasable), `rescueToken` (stray tokens sent after retirement) and, since
F35, `forwardToCurrent`. Test: the retired-contract assertions of
`test_migrate_clientAcceptsAfter7Days_movesEverything` include `reverseDeposit`.

### F24. `topUp` refused under either freeze

**Status:** applied (2026-11-11). Decided in internal QC.

`topUp` was gated on liveness and pause only, with the notice "allowed under both freezes (money
coming in is never blocked)", while the `adminFreeze` notice and the specification's freeze rules
already said a freeze stops top-ups, and every other WhiteBeard-side action (`sweep`, `settleInvoice`,
`recordDeposit`) refuses under the admin freeze. Decided: WhiteBeard places no money into a frozen
contract. Under the admin freeze the contract is under a hold or an incident; under the client's freeze
its key is in doubt (a client freezes only in panic over the key; a lost key is a rotation or a Safe
recovery, not a freeze). In both cases the counters now stand still, as on a retired contract (F23),
until the admin Safe clears the freeze. Added `adminFrozen` and `clientFrozen` checks after the pause
check, in the order of `_liveForClientOutflow`. Sweeps keep running under the client's freeze (a
client's freeze never stops WhiteBeard recovering its backing), so a client-frozen contract's nightly
settlement is one-sided, losses out and nothing in, until it is cleared; WhiteBeard's operating
procedures list it with its `owed`. The money was never at risk either way: under a client freeze every
outflow the key could sign reverts, a pending address change cannot mature, and the only working
outflow, the matured forced exit, pays the registered address in force. Tests
`test_topUp_blockedByAnyFreeze_plainTransferStillWorks`, the vault's
`test_topUp_refusedWhenFrozen_refusedWhenRetired`, scenario
`test_W7a_clientFreeze_sweepsDepositsContinue_topUpsRefused`.

### F25. A freeze could un-mature a change already in force

**Status:** applied (2026-11-11). Found in internal QC.

Maturity of a pending key or address is computed by `_pendingKeyMatured` / `_pendingAddressMatured`,
never stored, and for a client-proposed change it requires "no freeze". Every instruction promotes
lazily without writing, so a rotation could be matured and in use for weeks with `pendingKey*` still
populated. A freeze set then, by the owner for an unrelated reason, by a thief with a session, or by
the Safe, made the predicate false again: `activeClientKey` answered the OLD key, and
`clearClientFreeze` dropped the pending client rotation, deleting the owner's new key and leaving the
old one, possibly deleted from its device or in a thief's hands, as the only key. The address had the
same flaw (old address restored, matured change dropped), less harmful since the old address is the
owner's. Both reproduced with tests before the change.

Fix: both freeze functions call `_syncClientKey()` and `_syncWithdrawalAddress()` before setting the
flag, so a freeze holds a change still waiting and never reverses one already in force; the syncs
cannot revert, so the emergency button stays infallible, and they are no-ops on a retired contract.
Also `recoverClientKey` now drops a pending client rotation through `_dropPendingClientRotation` (with
its cancel event) instead of overwriting it silently. The Controller still calls `syncClientKey` /
`syncWithdrawalAddress` after each maturity as housekeeping; the contract no longer depends on it.
Tests `test_rotateKey_freezeAfterMaturity_cannotResurrectOldKey` (client and admin freeze),
`test_changeAddress_freezeAfterMaturity_cannotRevertToOld`,
`test_recoverKey_replacesPendingRotation_withCancelEvent`.

### F26. The guardian may release a compliance hold

**Status:** applied (2026-11-11). Found in internal QC.

The compliance hold is set by the guardian or the freezer and was cleared by the admin Safe only. The
forced exit respects the hold alone. So a hold set by the freezer, the one hot key in the system (used
daily from WhiteBeard's back office), could lock every client in whenever the admin Safe would not
clear it: a compromised Safe plus a compromised freezer, the two most exposed keys, was a permanent
lock-in that the guardian, the cold quorum kept for incidents, could watch but not undo. Added
`releaseComplianceHold()`, guardian only: clears `complianceHold` and nothing else, so the admin freeze
and every normal flow stay stopped and only the forced-exit path reopens; reverts `NothingPending` when
there is no hold. The resulting matrix: Safe and freezer compromised → the guardian releases and anyone
executes the matured exit (batched, so a re-hold cannot interpose); guardian alone → the Safe clears as
before; Safe and guardian compromised → lock-in, the case clients are told about. Residual: a
compromised guardian could release a legitimate hold and let a held client out with their on-chain
share after 30 days; it already halts all change, and a regulatory hold is enforced on the MT5 account
as well. Tests `test_releaseComplianceHold_guardianOnly_exitPathOnly`,
`test_releaseComplianceHold_safeAndFreezerCompromised_clientsStillLeave`.

### F27. No deposit before a payout address is on file

**Status:** applied (2026-11-11). Decided in internal QC.

The forced exit pays the registered address and `changeWithdrawalAddress` is refused under the admin
freeze, so a client who funded their trading account before ever registering an address and was then
admin-frozen had no way out until the Safe cleared. Decided: an address must be on file before the
first deposit, and pending is enough (a newly verified client is not made to wait 24 hours). Guarded
in the contract, not in the dashboard or the Controller, because only the contract binds every caller
and leaves nothing to unwind: `recordDeposit` reverts `NoWithdrawalAddress` unless `withdrawalAddress`
or `pendingWithdrawalAddress` is set, checked with the other refusal gates before the nonce is
consumed. Plain USDC transfers still land as free funds. Consistent with `clearClientFreeze` dropping a
pending address: the client registers again before the next deposit, as they would for a payout.
Residual accepted at the time (closed by F34): a pending address did not mature under an admin freeze,
so a client frozen before their first address matured still waited for the Safe. Tests
`test_recordDeposit_needsAddressOnFile_pendingIsEnough`; the test base proposes the client wallet when
a deposit is recorded with nothing on file (`_ensureAddressOnFile`).

### F28. The migration key check repeated at execution; the successor interface

**Status:** applied (2026-11-12). Found in internal QC.

`migrate` checked that the successor carries this contract's active key once, at the proposal. At least
7 days pass before `acceptMigration` (and up to 37 before the Safe's completion, which F30 then
removed), and in that window the key can change: a client rotation (24 h) or a Safe recovery (72 h).
`_executeMigration` promoted the matured key and then moved the whole balance into a successor still
holding the OLD key. The bad case is exactly what rotations exist for: a stolen passkey. The client
rotates from K1 to K2 and accepts the migration with K2; the successor is controlled by K1, so the thief
cancels the client's rotations there and starts a payout-address change (the address-change race) until
the Safe recovers the key on the successor. The Safe's silent completion after a Safe recovery had the
same hole; that path is gone since F30, but the check stays, since the client's own acceptance after a
recovery is the same case.

Fix: after `_syncClientKey()`, `_executeMigration` reverts `KeyMismatch` unless the successor's key
equals the key now in force. A stale proposal cannot execute; the Safe deploys a successor with the
current key and proposes again (re-proposing overwrites and restarts the 7 days; the abandoned
successor is an orphan, never migrated into and not retired). In the same change the successor is read
through an explicit `IClientSuccessor` interface declared beside the contract (as the registry does
with `IClientView` and `IClientSweep`): the six signatures every future version of the client contract
must keep, name for name and type for type (`clientId`, `retired`, `clientKeyX`, `clientKeyY`,
`migratedFrom`, `receiveMigration`). `WhiteBeard(successor)` was only ever an ABI cast, so behavior is
unchanged; the interface states the obligation. Tests
`test_migrate_keyRotatedAfterProposal_refused_reproposeWithNewKey`,
`test_migrate_keyRecoveredAfterProposal_refused`.

### F29. The payout address travels with the migration

**Status:** applied (2026-11-12). Found in internal QC.

The successor started with no payout address: the client registered again (24 h). Registering is
refused under the admin freeze (`_liveForClientOutflow`) and the forced exit needs an address, so a
client silent for 37 days, moved by the Safe's `completeMigration` (since removed, F30) and then
admin-frozen on the successor (which the design asks the Controller to do when the predecessor was
frozen) could neither register nor exit: a lock-in by the Safe alone, which the design rules out, and
the gap F27 closed for new clients reopened for migrated ones. In the ordinary path the
re-registration was also a needless 24-hour wait before the next deposit (F27), after a move the client
approved with the very key that matured the address.

Fix: `_executeMigration` passes `withdrawalAddress` (after the sync) and
`receiveMigration(deposited, swept, withdrawalAddress)` promotes its own matured address first and
takes the carried one as in force only when it has none, emitting `WithdrawalAddressActivated`;
`MigrationReceived` carries the address taken (zero if none). A pending address does not travel.
Freezes still do not. `IClientSuccessor` changed accordingly, before any deployment. Tests
`test_migrate_carriesAddress_clientExitsFromSuccessorUnderAdminFreeze` (the Safe freezes the successor
right after the move; the client exits from it without the Safe),
`test_migrate_pendingAddressNotCarried_successorKeepsOwn`.

### F30. The Safe's silent completion of a migration removed

**Status:** applied (2026-11-12). Decided in internal QC.

`completeMigration` let the admin Safe, 30 days after the 7-day proposal, complete a migration the
client had neither accepted nor cancelled, into a successor from the same factory only (F9). With the
counters and now the address (F29) traveling unchanged, no scenario survived the question of what it
was for. A defect or a USDC change needs new code, which only `acceptMigration` reaches, so in the one
incident migration exists for, the Safe's path moved nobody. A stuck state travels with the same code;
what does not travel (freezes, the hold, pending changes, the exit clock, the nonce) the Safe resets
directly or the client controls. A blocklisted address blocks the migration's own transfer. A key
problem is a recovery or a new-key fresh start, never a migration. Against no use stood a real cost:
the only path by which WhiteBeard's keys moved a client's whole balance without the client's
signature, the path the F29 lock-in was reachable through, and a standing row in every compromise
analysis.

Removed: `completeMigration`, `MIGRATION_SILENCE`, `CodeDiffers`. A proposal now has no deadline and
completes only by the client's acceptance, whatever the code; the Safe proposes, re-proposes or waits.
This reverses the Safe half of F9 and the "the Safe decides about frozen clients" half of F3: a frozen
client moves once the Safe clears the freeze and the client accepts. F28 and F29 stay. Tests
`test_migrate_proposalWaitsForTheClient_noSilentCompletion`; the F3, F9, F28, F29 and vault tests
rewritten to the client's acceptance.

### F31. A backing dial per client

**Status:** applied (2026-11-12). Decided in internal QC.

One global dial assumed every client is hedged alike. The business wants to agree the ratio per client:
one client insists on 100 percent on-chain, another takes the default. Since no contract reads the
ratio (the floor and the dial bind the Controller's settlement and are on-chain for the delay, the
veto and the visibility), the change is confined to the registry: `clientBackingBps[clientId]` (zero:
follow the global dial), `setClientBackingBps` (Safe, at once, from the floor to 10,000; zero clears)
with its event, and `backingBpsOf(clientId)`: the client's own ratio if set, else the global one,
clamped to the floor. The clamp is what keeps the floor global without a loop: a higher floor overrules
every stored value from below while it stands, and the stored value returns on its own when the floor
comes down. Keyed by client id, not contract address, so it survives a migration or a fresh start.
There is deliberately no per-client floor: a client's ratio above the floor is a commercial
arrangement, visible to them on their dashboard, in every daily settlement and as a public event on
every change; the one promise in the contract stays the global floor. The client contract, the vault
and the factory are unchanged. The Controller's settlement target is `backingBpsOf` times the lower of
balance and equity per client, read in one batched call or from the events; sweeps and top-ups are
built exactly as before. Test `test_backing_perClientDial_floorStaysGlobal`.

### F32. The operator could create a client to fund

**Status:** applied (2026-11-13). Found in the contract-wide QC and reproduced with a forge test.

Every bound on the vault assumed "a client contract obeys only its client", which holds only when the
key inside it was enrolled by a real client. The operator was allowed to call `factory.deploy` for ANY
client id with ANY key. So a stolen operator key alone could: deploy a contract for a made-up id with
the thief's passkey; have the ghost register the thief's wallet (24 h, no co-signature needed);
`vault.topUp` it (a registered client contract, within the per-client cap); co-sign
`recordWithdrawalToWallet` (counter to zero, backing becomes free) and `exit` to the thief's wallet.
Repeated across ghosts in one block, bounded only by the vault's total daily cap and its balance, with
the money leaving to an address WhiteBeard never allowlisted.

Fix: a registry role `deployer` (`ROLE_DEPLOYER`, a constructor argument after the activator, installed
in 48 h, removed at once; zero means the Safe deploys), the only non-Safe caller of `factory.deploy`;
the operator keeps `deploySuccessor` with the client's current key only. The deployer key belongs to
the onboarding service (where KYC completes) and the operator key to the Controller, two services that
never share a key, so creating a contract and funding one take two keys in two places: a stolen
deployer makes empty contracts that obey the key inside them, a stolen operator funds only contracts a
real client enrolled. Tests `test_deploy_onlyDeployerOrSafe`,
`test_F32_stolenOperatorCannotMintAClientToFund`; the vault's and the client contract's headers state
the rule. Residual, documented: a stolen operator with a colluding REAL client is bounded per account by
the caps, as before (F6).

### F33. A Safe clear or recovery could resurrect an old key or address

**Status:** applied (2026-11-13). Found in the contract-wide QC.

F25 made the two freeze functions promote a matured change before setting the flag. Two other
functions dropped pending slots without promoting first: `recoverClientKey` dropped the pending address
(it synced only the key), and `clearClientFreeze` dropped both pending slots with no sync and no check
that the client was frozen at all. Since maturity is computed lazily, a rotation or address change in
force for weeks still sat in its pending slot, and either call deleted it and brought the old value
back: an honest Safe recovering a lost passkey would pay the next exit to an address the client had
replaced; a careless or hostile Safe clearing an unfrozen contract would reinstate the leaked key the
client had rotated away from.

Fix: `recoverClientKey` syncs the address as well as the key before dropping; `clearClientFreeze`
reverts `NothingPending` when the client is not frozen and syncs both before dropping, so under a real
freeze it still discards exactly what the freeze held back (a client rotation or address change signed
during the freeze never matures behind it, by construction). Tests `test_F33_*` (three).

### F34. A freeze before the first payout address was in force left no exit

**Status:** applied (2026-11-13). Found in the contract-wide QC.

The forced exit pays the address in storage; a pending address never matured under any freeze; and F27
lets a client fund against an address that is only pending. So a Safe-set admin freeze, or an
operator-set client freeze, inside a client's first 24 hours left them with no address in force, unable
to register another while frozen, unable to accept a migration, and a forced exit that reverted
`NoWithdrawalAddress`: a lock-in by WhiteBeard's own keys, permanent with a hostile Safe, the exact
case the forced exit exists for. The obvious fix, requiring an address in force before
`recordDeposit`, was ruled out because a client who has just passed KYC must be able to fund at once.

Applied instead: in `_pendingAddressMatured`, a pending address with NO address in force is held only
by a compliance hold; a replacement of an address in force is held by either freeze, as before. Effect:
the first address lands at 24 hours whatever the Safe or the operator does, so the forced exit always
has a destination; a thief who proposed that first address (only possible in the minutes between
enrolment and the owner's registration) gains nothing, since the owner cancels it while frozen, the
freezer's compliance hold keeps it pending and blocks the exit while the Safe recovers the key, and the
Controller never co-signs to an unscreened address. Tests `test_F34_*` (two); the old first-address
hold test became a replacement test.

### F35. USDC sent to a retired contract was lost

**Status:** applied (2026-11-13). Found in the contract-wide QC.

After a migration the old address stays a valid contract that silently accepts USDC, and a client with
the old address saved at an exchange will eventually send to it; a retired contract pays out through
none of its functions and USDC is never rescuable, so that money could never move. Fix:
`forwardToCurrent()`, callable by anyone on a retired contract only, sends its whole balance to
`registry.currentOf(clientId)` and nowhere else; refused when the registry names no other live contract
for the id. The destination is a factory-deployed contract for the same client, so the money lands as
that contract's free funds, as the same transfer to the right address would have; the retired counters
stay as the migration left them. The Controller watches retired-contract balances and forwards them.
Tests `test_F35_*` (two).

### F36. The Safe alone could re-point a client id

**Status:** applied (2026-11-13). Found in the contract-wide QC.

`setCurrent` let the admin Safe move `registry.currentOf(clientId)` at once to any registered contract
carrying the id, a retired one or one the Safe had deployed with its own key included. The registry
called the pointer informational, but a migration completes only from the current contract, the
factory reads the key for an operator-staged successor from it, and the off-chain service treats it as
the truth of which contract is the client's. So a stolen Safe quorum could, with no delay and no veto,
send a client's future deposits to a contract keyed by itself and leave the client's real contract
unable to migrate. A 48-hour proposal was rejected: the one honest use, the fresh start after a key
compromise, is exactly when the client should not wait.

Applied: `setCurrent` removed; a twelfth client instruction, `acceptFreshStart(successor)`, signed with
the client's current (old) key, which the owner still holds when a thief holds a copy, moves the
pointer through `recordMigration` at once, under any freeze and under pause, with no funds moving and
nothing retiring. The successor must be registered, carry the same id, not be retired, never have
received a migration, and carry a DIFFERENT key (a same-key successor is a migration; this also stops a
thief pointing at an operator-staged copy). A hostile Safe cannot produce the signature; a thief cannot
choose the successor, since new-key contracts are Safe-only to deploy. The Safe's catalogue loses one
immediate power. Tests `test_currentOf_freshStart_clientSignsSafeCannot`, `test_F36_*` (two). Size after
this change: the factory, which embeds the client contract's initcode, is at 24.2 kB with about 400
bytes to the limit (see F41 for the figures after the last change).

### F37. The Safe could become its own activator or guardian

**Status:** applied (2026-11-20). Found in the contract-wide QC.

The registry's rule is that applying any change takes the Safe and a key of another kind (F18), and
that the Safe never receives funds. The code enforced the second only for the treasury. Nothing refused
the Safe's own address as guardian or activator: after one unvetoed 48-hour proposal the Safe would
have held both halves and applied anything alone. `acceptSafe` did not refuse a new Safe that was the
guardian, the activator or the treasury, so the treasury could become the Safe. And the Safe could be
proposed as a settlement destination or a payee, which F10 had left as an operational rule.

Applied: `IsSafe`, refused for the Safe's address in every role proposal and activation, every
settlement and payee proposal and activation, and in the constructor; and `proposeSafe` and
`acceptSafe` refuse an address that holds any role, is a settlement destination or is a payee (checked
at both ends, since roles and the Safe can change during the delays). Honest operations are unchanged:
the Safe never needed any of these. Test
`test_F37_safeHoldsNoOtherRole_neverDestination_proposedSafeHoldsNone`, which also walks the two slow
routes (an address proposed as the next Safe that is given a role before accepting; a pending role or
settlement whose holder becomes the Safe before activation).

### F38. The guardian could not veto a vault cap raise

**Status:** applied (2026-11-13). Found in the contract-wide QC.

Every registry `cancel*Proposal` is Safe-or-guardian (F10); the vault's `cancelCapsProposal` was
Safe-only, so a stolen Safe with a stolen activator could raise the vault's caps with no veto. An
omission, not a decision. Fix: Safe or guardian, with the vault's existing `NotSafeOrGuardian`. Test
`test_caps_lowerDropsPending_cancelProposal` extended.

### F39. The acceptance of a migration did not name the successor

**Status:** applied (2026-11-20). Found in the contract-wide QC.

`AcceptMigration` carried only the nonce and the expiry. The Safe may re-propose a different successor
at any time (overwriting the pending one and restarting the 7 days), so a client who had signed an
acceptance with a long expiry for the successor they reviewed could be moved, by relaying that same
signature a week later, to a successor they never saw. Bounded, since the second successor must still
be factory code with the same id and the client's current key (F28), so the client controls it; but
"the client signs for the contract they reviewed" was not literally enforced. Applied:
`AcceptMigration(address successor,uint256 nonce,uint256 expiresAt)`; `acceptMigration(successor, …)`
reverts `NotSuccessor` unless it equals `pendingMigration`, and a signature for one successor fails on
another. The dashboard shows the successor's address in the signing ceremony. Test
`test_F39_acceptanceNamesTheSuccessor`.

### F40. A migration could be received from a contract of another client id

**Status:** applied (2026-11-13). Found in the contract-wide QC.

`receiveMigration` checked only `isClient(msg.sender)`; the id was checked by `migrate` on the
proposing side, in this code. A future factory's code calling it would have been gated by `isClient`
alone. One line: the caller must carry the same `clientId`, else `NotClient`. Test
`test_F40_receiveMigration_sameClientIdOnly`.

Also on 2026-11-13, comment-only: the `WhiteBeard` header no longer describes the removed 30-day Safe
completion; the unused error `WithdrawalAddressNotActive` and a duplicate notice were removed; the
vault's note that a frozen client accepts top-ups (false since F24) was corrected; the registry's
`currentOf` comment now says what depends on it (a migration completes only from the current contract;
the factory reads the key for an operator-staged successor from it; the off-chain service treats it as
the truth).

### F41. The billing key could empty a client's free funds in one call

**Status:** applied (2026-11-20). Found in the contract-wide QC.

`settleInvoice` was bounded by `free()` and by its two destinations, with no cap by decision. A stolen
billing key could therefore move every client's free balance into WhiteBeard's own treasury Safe and
dividend pool in one pass: not a theft, since the money lands with WhiteBeard, but every client's
balance gone until refunded by hand, and a pending forced exit left with nothing to pay. The key was
also held as a plain stored secret at the time. Two ideas were rejected: refusing invoices while a
forced exit is pending (a client could dodge fees by pulling the switch) and relying on moving the key
to a managed signing service alone.

Decided (2026-11-20): a **per-client billing cap per fixed 24-hour window**, `registry.dailyBillingCap`,
zero at deployment, raised by `proposeBillingCap` after **12 hours** under the guardian's veto and
lowered at once by `lowerBillingCap` (which drops a pending raise). The delay is 12 hours and not 48
because invoices are settled once a day at midnight for the previous day's volume (plugin fees, $5 per
million of volume, a different service from the $3 per $100k broker fee): a day's volume that will break
the cap is seen during the day and the raise lands before that night's settlement. A pending forced
exit neither blocks billing nor is cleared by it: the client is invoiced normally for the 30 days and
the exit pays what is left.

Where the window lives: in the **registry**, one per client contract (`billingWindowStart[client]`,
`billedInWindow[client]`, charged by `consumeBillingAllowance(amount)`, callable only by a registered
client contract and only for its own window, event `BillingCharged`, error `BillingCapExceeded`), on
the pattern of `consumeOperatorSweepAllowance`. Measured first in the client contract: 282 bytes, which
would have left the factory 113 bytes of headroom under the EIP-170 limit; in the registry the client
contract gains one external call, 73 bytes (client contract 20,094 bytes, factory 24,254, headroom
322), and the registry grows to 15.3 kB. The operator's payout window stays in the client contract as
before. Tests `test_settleInvoice_F41_cappedPerClientPerWindow`,
`test_settleInvoice_doesNotClearForcedExit_norBlockedByIt`,
`test_billingCap_zeroAtDeployment_raise12h_lowerNow_veto`,
`test_B2_stolenBillingKey_moneyOnlyReachesWhiteBeard_safeStopsItAtOnce` (the thief's day is bounded
by the cap), the activator tier test, and `invariant_capsHold`.

Operational: the billing key moved to a managed signing key held by the invoice service alone;
removing the billing role is on WhiteBeard's incident checklist; the launch value is 10,000 USDC per
client per 24 hours, proposed at deployment.

## The deployment order

There are two mainnet deployments. The contracts frozen for this competition are deployed for a soft
launch, with WhiteBeard's own people and a few test clients, so that every scenario is executed for
real while the competition runs. The main launch deploys the final audited contracts and starts afresh:
every soft-launch client exits first and nothing migrates. Three things do not bend:

1. **The code is immutable.** There is no upgrade path except a 7-day, client-accepted migration per
   client. Whatever is deployed is what runs, so for the main launch the audit must be finished and its
   findings fixed and re-checked before the first transaction; any change after the audit means the
   changed files go back to the auditors.
2. **The registry constructor needs the real Safe addresses.** The admin Safe, the guardian Safe, the
   treasury Safe and the first caps are constructor arguments, so the Safes exist before anything is
   deployed. Deploying with placeholders and then running the 7-day Safe transfer and 48-hour role
   changes on mainnet to correct them is exactly the kind of live maneuver the plan avoids.
3. **The fork is the rehearsal.** Every deployment transaction is run first on a pinned Base fork with
   the identical calldata (`test/fork/`, in particular the rehearsal test), and every flow is proved
   there before mainnet.

Order on the day, the same for both deployments:

1. `WhiteBeardWebAuthnVerifier` (no arguments).
2. `WhiteBeardRegistry(usdc, verifier, rpIdHash, adminSafe, guardianSafe, operator = 0, freezer,
   activator, deployer, dailyWithdrawalCap, operatorDailySweepCap, treasurySafe, dividend = 0,
   dividendBps = 0, minBackingBps = 0, backingBps = 0)`. Zero percent backing at launch (decided
   2026-11-29; was 5,000 and 5,000). The activator is an automated key in WhiteBeard's back office; the
   deployer is the onboarding service's key (F32), the only non-Safe caller of `factory.deploy`. The
   operator starts at zero: the Safe is the only co-signer until the Controller's key is proposed and
   48 hours pass. The treasury Safe is a separate Safe; the admin Safe is refused there (F37).
3. `WhiteBeardFactory(registry)`, then `registry.setFactory(factory)` from the Safe.
4. `WhiteBeardPayoutVault(registry, perClientDailyCap, totalDailyCap)` and three `WhiteBeardDividend(registry)`
   instances (a plugin-revenue pool, a commission pool and a shareholder pool). Then from the Safe:
   `proposeRole(VAULT, vault)`, `proposeRole(DIVIDEND, pluginRevenuePool)`, `proposeDividendBps(10000)`,
   `proposeSettlement(...)` for each liquidity-provider address and the treasury wallet (never the admin
   Safe), `proposePayee(...)` for the commission pool, the shareholder pool, the treasury Safe and each
   beneficiary and shareholder payout address; 48 hours; activate each (activator or guardian, F18). The
   split percentages between payees live off-chain, not in the contracts.
5. `registry.proposeRole(OPERATOR, <the Controller's key>)`, `proposeRole(FREEZER, <back-office key>)`,
   `proposeRole(BILLING, <invoice service key>)`, `proposeRole(DISTRIBUTOR, <dividend service key>)`;
   48 hours; activate. `proposeBillingCap(10_000e6)` (F41; 10,000 USDC per client per 24 hours; zero
   until then, so no invoice settles); 12 hours; activate. The guardian watches every `*Proposed` event
   during these days and vetoes anything the deployment plan did not list.
6. Verify the source on BaseScan and record the addresses and code hashes in a deployment manifest.
   The application treats the feature as off until the manifest has addresses.
7. The first client contract is deployed at that client's KYC approval through `factory.deploy`.
