# Audit brief: WhiteBeard client contracts

Written for the security researchers of the Immunefi audit competition. Version of 2026-12-02; the dates and the program link are filled in when the competition is announced (see §9).

## 1. What the system does

WhiteBeard is an FX and CFD broker for systematic traders. A client ("quant") funds their MetaTrader 5
(MT5) trading account with USDC on Base. Each client has their own on-chain contract, `WhiteBeard`, which
holds their USDC. The contract, not WhiteBeard's servers and not WhiteBeard's multisig, decides where that
USDC may go:

- to the client's own registered withdrawal address, with the client's passkey signature verified on-chain
  and WhiteBeard's co-signature; or
- to WhiteBeard's allowlisted settlement addresses, only up to the amount the client has "deposited" into
  MT5 (an on-chain counter), as a sweep.

A deposit into MT5 does not move USDC: the client signs `recordDeposit`, the counter rises, and WhiteBeard
credits the MT5 account off-chain. A withdrawal to the client's own wallet also moves no USDC: MT5 is
debited off-chain and the counter falls. USDC leaves the contract only to the two destinations above, to
WhiteBeard's own two fee destinations when an invoice is settled from free funds, or to a successor contract
in a slow, cancelable migration.

Shared contracts: a `WhiteBeardRegistry` (roles, allowlist, caps, pause, all changes timelocked), a
`WhiteBeardFactory` (CREATE2, the only thing that can mark an address as a client contract), a
`WhiteBeardPayoutVault` (WhiteBeard's float for paying profits above deposits, which can only move into
factory-deployed client contracts or to settlement addresses, plus the `withdrawToTreasury` exit to the
treasury Safe, callable by the guardian or the admin Safe), a `WhiteBeardDividend` pool (every invoice's
dividend share; the distributor pays allowlisted payees, the admin Safe moves it to the treasury Safe only),
and a stateless `WhiteBeardWebAuthnVerifier` (P-256 / WebAuthn, RIP-7212 precompile with a Solidity
fallback).

The specification is `SPEC.md`; the function map, our own pre-audit findings (F1 to F41), the table of every
place USDC moves and the deployment order are in `FINDINGS.md`. Build and test instructions are in
`README.md`.

## 2. The property we want confirmed

If every WhiteBeard credential is compromised at once (servers, database, operator key, the admin
multisig's quorum), the attacker can disrupt service but **cannot send a client's USDC anywhere the client
has not registered**, and cannot take more than the client has deposited into MT5. In the same breath: the
client cannot take out USDC that backs their MT5 balance, and WhiteBeard can freeze a client and pause
everything.

Concretely, for every client contract at all times:

1. USDC leaves only through: `exit` or `executeForcedExit` to `withdrawalAddress`; `sweep` to a registry
   settlement address; `settleInvoice` to the registry's treasury Safe and dividend pool;
   `_executeMigration` to a factory-deployed successor with the same client key; from the vault, `topUp`
   into client contracts, `withdraw` to a settlement destination and `withdrawToTreasury` to the treasury
   Safe; and nothing else. (`rescueToken` refuses USDC.) From the dividend pool, USDC leaves only to
   allowlisted payees (distributor) or the treasury Safe (admin Safe). The admin Safe never receives USDC
   from any contract.
2. `sweep` never exceeds `backing = max(0, deposited − swept)`.
3. `exit` never exceeds `free = balance − backing`.
4. No client instruction is valid without a WebAuthn assertion by the current client key over the EIP-712
   digest of exactly that instruction (nonce, expiry, contract address, chain id).
5. No change to `withdrawalAddress`, the client key, the operator, the settlement allowlist, the caps
   (upward) or the admin Safe takes effect without its timelock (24 h, 24 h, 48 h, 48 h, 48 h, 7 days).
   Every stop (pause, freezes, removal of the operator or a destination, lowering caps) is immediate.
6. No function in any contract takes an arbitrary address and sends USDC to it, and there is no
   `delegatecall`, `selfdestruct`, upgrade or emergency withdrawal.
7. No key WhiteBeard holds, the admin Safe's quorum included, can keep a client's funds from their
   registered address for more than 30 days after the client asks (`requestForcedExit`), unless a
   compliance hold set by the guardian or the freezer is in force; and no key can make the forced exit pay
   anyone but the registered address.

## 3. Scope

In scope, all in `src/`:

| File | Lines | Role |
| --- | --- | --- |
| `WhiteBeard.sol` | 1682 | one per client; holds USDC; all client instructions |
| `WhiteBeardRegistry.sol` | 1455 | shared roles, factories (timelocked), allowlist, caps, pause, batch sweep |
| `WhiteBeardFactory.sol` | 155 | CREATE2 deployment, `isClient` |
| `WhiteBeardPayoutVault.sol` | 382 | WhiteBeard's float, capped top-ups |
| `WhiteBeardWebAuthnVerifier.sol` | 42 | stateless P-256 / WebAuthn check |
| `WhiteBeardDividend.sol` | 174 | the dividend pool: distributor pays allowlisted payees; admin Safe moves it to the treasury |

Dependencies, pinned as git submodules under `lib/`, in scope only for how we use them: OpenZeppelin
v5.1.0 (`SafeERC20`, `ECDSA`, `EIP712`), Coinbase `webauthn-sol` v1.0.0 (which vendors FreshCryptoLib and
solady), forge-std v1.17.0 (tests only). We do not ask for a re-audit of those libraries.

Out of scope: WhiteBeard's three earlier broker-side contracts already live on Base (an older, separate
codebase kept under `legacy/`, outside `src/` and not part of the stack; the new stack reads none of them, and the
fork tests only deploy a wallet and move the owner contract's ownership), the tests,
WhiteBeard's automated off-chain service (the Controller), the website, MT5, and the Safe contracts
themselves.

## 4. Actors and trust

| Actor | Holds | May do | Must not be able to do |
| --- | --- | --- | --- |
| Client | a P-256 passkey (phone or laptop authenticator), verified on-chain | record deposits, request withdrawals, change their address or key after a delay, cancel pending changes, accept or cancel a migration | take backing out from under their MT5 balance; pay anyone but their registered address; bypass a freeze |
| Operator (automated: a managed signing key used by the Controller) | ECDSA key, `registry.operator` | co-sign client payouts up to the daily cap; sweep up to the daily total; top up from the vault within caps; deploy same-key successors for existing clients; set a client's own freeze | redirect funds; sweep above backing or to a non-allowlisted address; clear a freeze; change any address or key; move vault float anywhere but a factory-deployed client contract; create a client's first contract (F32) |
| Deployer (a managed signing key usable only by the onboarding service) | `registry.deployer` | `factory.deploy`, a client's first contract, with the key it is given | fund any contract, co-sign, sweep, freeze, deploy a successor (F32: the key that creates a contract and the key that funds one are never the same) |
| Relayer (a managed signing key) | pays gas | submit signed instructions | sign anything |
| Admin Safe (a Safe multisig held by WhiteBeard's principals; the back office may propose transactions as a delegate but holds no signing key) | `registry.safe` | everything administrative, each behind its timelock and subject to the guardian's veto; co-sign any payout as `msg.sender`; sweep (never to itself: operational rule); reverse a deposit counter; freeze and unfreeze; start key recovery (72 h) and migration (7 days); withdraw the vault to settlement addresses | send USDC to a non-allowlisted address; take a client's free funds; shorten a timelock; upgrade code |
| Guardian Safe (a separate Safe multisig with its own signers) | `registry.guardian` | `pause`, `adminFreeze` (a compliance hold), cancel any pending registry proposal including its own and the Safe's replacement, move the vault's balance to the treasury Safe (`withdrawToTreasury`), release a client's compliance hold so the forced exit can run (`releaseComplianceHold`), apply a matured proposal in the activator's place | propose anything, apply anything the Safe did not propose or before its time, unpause, unfreeze, move USDC anywhere else |
| Freezer (WhiteBeard's back office key) | `registry.freezer` | `adminFreeze` | anything else |
| Activator (WhiteBeard's back office, a separate managed signing key) | `registry.activator` | every `activate*` in the registry and the vault's `activateCaps`, once the delay has passed | propose, cancel, remove, pause, freeze or move anything; apply anything before its time or anything the Safe did not propose |
| Billing key (automated, the invoice service) | `registry.billing` | `settleInvoice` on any client contract: free funds only, to the treasury Safe and the dividend pool | reach backing; pay any other address |
| Distributor key (automated, the dividend service) | `registry.distributor` | `disburse` from the pool to allowlisted payees | pay any other address; touch client contracts |
| Treasury Safe (its own signers) | `registry.treasury` | receive fees and pool withdrawals | nothing on any contract |
| Anyone | | call `sync*` and `executeForcedExit` once a delay has matured; send USDC in | call any `activate*` (the activator or the guardian only; never the admin Safe) |

Assumptions we make and want challenged: Base's RIP-7212 P-256 precompile is honest and the FreshCryptoLib
fallback agrees with it; USDC on Base (`0x8335…2913`) is a standard non-rebasing ERC-20 with a blocklist;
the Safe contracts behave as documented; block timestamps are monotonic within the usual tolerance.

## 5. Where to look hardest

In the order we would look ourselves:

1. **WebAuthn verification path**: `WhiteBeard._requireClient` and the verifier. The relying-party-id hash
   is checked in the client contract on the first 32 bytes of `authenticatorData`; the library checks the
   `webauthn.get` type, the challenge (the EIP-712 digest, `abi.encodePacked(bytes32)`), the UP and UV
   flags and a low-s signature. We do not check `origin` in `clientDataJSON`. Is any accepted assertion
   forgeable, replayable across instructions, contracts or chains, or acceptable from a different relying
   party? Provenance, verified 2026-10-20: the library is `base/webauthn-sol` at tag `v1.0.0` (commit
   `619f20ab`, 2024-04-22, unmodified, the only tag, and upstream `main` has no later commit); its vendored
   dependencies match that tag exactly: FreshCryptoLib `76f3f135` (2024-04-21, after every fix to
   `FCL_elliptic.sol`, including the inlined point-doubling fix of 2024-01-12 and the two issues from Base's
   fuzz audit of `ecdsa_verify` against Go's elliptic library; upstream has since changed only its README),
   solady `v0.0.173`, and a second OpenZeppelin tree used only for `Base64`. `WebAuthn.sol` was reviewed by
   Cantina (14 to 19 February 2024, report in `lib/webauthn-sol/audits/`): no critical, high or medium
   findings; one low (the precompile call status, fixed in PR 46 and present at our tag) and four
   informational. One of those informational notes matters here: an invalid signature returns no data from
   the RIP-7212 precompile, so the library then re-checks it with FreshCryptoLib even on Base. Soundness
   therefore rests on both verifiers agreeing that an invalid signature is invalid; a false acceptance in
   the fallback would be exploitable even where the precompile exists. Our test suite exercises the
   fallback (forge's EVM has no precompile) and the precompile path was exercised on an `anvil --optimism`
   fork of Base; all assertion vectors are synthetic (`vm.signP256`). Please look at the fallback with that
   in mind, and at whether the verifier should lock to the precompile once it has proven to exist. Edge
   cases pinned by the WebAuthn edge tests (2026-10-20): UP and UV each required, extra flag bits ignored;
   r or s zero, r at n, any bit flip; `webauthn.create` refused; type and challenge indexes pointing
   elsewhere or past the end; the expected challenge present in another JSON field; a deposit signature
   presented to `exit`, a cancel-address signature presented to `cancelKeyChange`; one passkey on two
   contracts; an off-curve or out-of-field key never verifies; expiry at the exact second accepted, one
   second later refused. Since 2026-10-20 a key is accepted only if it is a point on the curve
   (`_requireValidKey`: non-zero, below the field prime, on the curve, via the library's
   `ecAff_isOnCurve`), at the constructor, a client rotation and a Safe recovery, so a malformed key from
   the application fails the transaction instead of producing a contract no instruction could satisfy.
2. **EIP-712**: domain `WhiteBeard` / `1` per contract and chain; the twelve type strings; the nonce (single
   sequential counter) and `expiresAt` checked before anything else. The library is OpenZeppelin Contracts
   v5.1.0 (submodule at the tagged commit `69c8def5`, unmodified); the separator, the digest and every type
   string are checked by hand against the standard in the EIP-712 tests, independently of the library.
3. **Co-signature**: `_requireCoSigner`. The Safe as `msg.sender` is a co-signer for any amount and does
   not consume the daily window; otherwise an ECDSA signature by `registry.operator()` over the same
   digest, refused when the operator is zero. Malleability, zero-address recovery, signature over a digest
   that was meant for another function.
4. **The money paths**: the eleven USDC transfers listed in the money-path table of `FINDINGS.md`. Is there a
   twelfth?
5. **`sweep` via `registry.sweepMany`**: initiator attribution through `currentSweeper`, reentrancy during
   the batch, the allowance call `consumeOperatorSweepAllowance` guarded by `isClient(msg.sender)`.
6. **`topUp`**: the vault's `forceApprove` / call / `forceApprove(0)`; a settlement address as a manual
   caller; the `swept` repayment arithmetic (worked example in `SPEC.md`, "Deposit and sweep bookkeeping
   on-chain").
7. **Lazy promotion of matured pending values** (`_syncWithdrawalAddress`, `_syncClientKey`,
   `activeWithdrawalAddress`, `activeClientKey`) and how they interact with `clientFrozen`, `adminFrozen`,
   `clearClientFreeze` (which drops pending client changes) and `recoverClientKey` (which matures while
   frozen). Can a pending value take effect early, or be made to survive a cancellation? Can a freeze
   reverse a value already in force (F25: both freeze functions promote matured values before setting the
   flag)?
8. **Migration**: `retired` set before the transfer; successor checks (deployed by a registered factory,
   same `clientId`, same active key, not retired, not already a receiver); counters added on receipt; the
   7-day wait; the rule that only the client's acceptance completes a migration, whatever the successor's
   code, and that nothing completes one for a silent client (F30); what a retired contract still accepts.
   The predecessor reads the successor's `clientId`, `retired`, `clientKeyX/Y` and `migratedFrom` and calls
   its `receiveMigration` (counters and the payout address in force, F29): consider a malicious successor
   from a factory the Safe registered (7-day alarm) that the client nevertheless accepts.
9. **Timelocks and windows in the registry and the vault**: two-step Safe transfer, 48 h roles and
   settlement additions, immediate removals, cap raise 48 h and lower now, the 24 h windows (fixed windows
   opened at first use, see §6 below).
10. **Factory and the client pointer**: CREATE2 with `clientId` as salt, constructor arguments; the factory
    is stateless and the registry holds `factoryOf` (hence `isClient`) and `currentOf`; whether
    `recordMigration` can be called by anything but a current client contract completing its own migration
    or a client accepting a fresh start (`acceptFreshStart`, F36, signed with the old key for a successor
    carrying a new one), and whether anything can move the pointer without the client.
11. **Gas and size**: the client contract's runtime is 20,094 bytes and the factory, which embeds its
    initcode, 24,254 bytes with via-IR (322 bytes below the 24,576-byte limit, so the client contract cannot
    grow further without a size measure); any path that could exceed the block gas limit for a batch of a
    few hundred sweeps.
12. **The nightly settlement** (`sweepMany` into the vault, `topUpMany` out of it): that both legs are
    bounded exactly as their single-entry forms, that a batch cannot leave allowances or partial state
    behind, and that `backing` equal to the trading balance cannot be turned into free funds by any party.
13. **Billing and the pool** (`settleInvoice`, `WhiteBeardDividend`, `consumeBillingAllowance`): the split
    arithmetic, the per-client window and rounding, the `free()` bound against the counters, the behavior
    when the pool is unset or the treasury changes between invoices, whether any path lets the billing or
    distributor key reach an address not on the allowlist, and the invariant that the admin Safe never
    receives USDC.
14. **The forced exit** (`requestForcedExit` / `executeForcedExit`): the 30-day clock, what clears it, which
    freezes it ignores and which hold it respects, `deposited -= min(backing, balance)`, and whether a
    hostile admin Safe has any way to block it or redirect it. **The guardian's veto**: that every
    `cancel*Proposal` is stop-only and that nothing lets the guardian propose, unpause or move funds. **The
    activator**: that no `activate*` in the registry or the vault is callable by the admin Safe or by a
    stranger, that the activator can apply nothing the Safe did not propose and nothing before its time,
    and that a removed or lost activator can never block a change (the guardian applies in its place).

## 6. Known deviations and decisions already taken

So that time is not spent rediscovering them (each `F<n>` is described in full in `FINDINGS.md`; a report
that restates one of these is not a new finding):

- **Fixed, not rolling, 24 h windows** for the per-client payout cap, the operator sweep total and the
  vault caps: a window opens at first use and resets when 24 h have passed, so up to twice the cap can
  pass in a 24 h span straddling a boundary. Accepted as a design choice on 2026-10-10 and documented (F1);
  we would still like to hear if you see a worse case.
- **No `origin` check** in `clientDataJSON`: the relying-party-id hash is the binding we rely on.
- **One nonce per contract**: instructions are strictly sequential; the application serializes them.
- **`sweepMany` is atomic**: one failing entry reverts the batch. Deliberate.
- **`reverseDeposit` is Safe-only** (decided 2026-10-10 after the pre-audit review found the operator-only
  version let a thief who is also a client exit MT5-backed money; F6).
- **A Safe key recovery can always be canceled by the current client key**, frozen or not. This is the
  client's veto over the Safe and the reason the §2 property holds against a compromised Safe quorum; a
  version that removed the veto while frozen was tried and withdrawn on 2026-10-10 (F2). The consequence,
  that a thief sharing the key can also veto, is handled off-chain (the money can only go to the client's
  registered wallet).
- **Several factories**: the registry keeps a list (first at deployment, later ones after 7 days, never
  removed, no limit); each embeds one audited client-contract version and records every contract it
  deploys in the registry (`registerClient`), so `isClient` / `factoryOf` are one mapping read. Every
  migration, same code or new, needs the client's acceptance; the Safe only proposes (F30).
- **The guardian can veto every pending proposal, including its own replacement** (decided 2026-10-15): a
  compromised guardian can freeze governance but not money; a compromised admin Safe cannot remove the
  guardian.
- **The forced exit ignores pause and Safe-set freezes by design** and respects only a compliance hold set
  by the guardian or the freezer; a hostile Safe must not be able to trap funds. The `complianceHold` flag
  is never downgraded by a Safe call and is cleared with the admin freeze or released alone by the guardian
  (`releaseComplianceHold`, F26).
- **One contract for every client type**: brokers, quants and traders share the code; the Controller
  decides per type which flows are offered. `settleInvoice` keeps the exact signature and event of
  WhiteBeard's earlier broker-side wallet contract so an existing invoice service calls old and new
  contracts identically.
- **The billing cap is per client per 24-hour window and lives in the registry** (F41): `settleInvoice`
  calls `registry.consumeBillingAllowance`, which only a registered client contract may call and which
  charges the caller's own window; a raise waits 12 hours (not 48: invoices settle once a day), a lowering
  is immediate; the key can only move money to WhiteBeard's own two places. Please confirm no caller but a
  client contract can charge or reset a window and that a pending forced exit neither blocks nor is cleared
  by billing.
- **`minBackingBps`, `backingBps` and `clientBackingBps` are informational on-chain**: no contract reads
  trading-account balances; the floor is published so that lowering it waits and can be vetoed, the dial
  moves at once within the floor, a client's own dial likewise (`backingBpsOf` clamps it to the floor).
  Please confirm none has any effect on any contract's bounds.
- **Top-ups are always backing**: money the vault or a settlement address places in a client contract
  repays `swept` and then raises `deposited`; it never becomes the client's free funds, so profit can leave
  only through a payout that debits the trading account. The nightly settlement relies on this; please
  confirm no path lets WhiteBeard-sourced USDC be classed as free.
- **Freezes do not carry over in a migration, the payout address in force does** (F3, F29): the successor
  starts unfrozen; a frozen client cannot accept a migration until the Safe clears the freeze; the
  Controller re-applies a freeze; the address matured on the predecessor is in force on the successor at
  once, so a moved client can always exit.
- **The client's acceptance of a migration names the successor** (F39): `AcceptMigration(address successor,
  uint256 nonce, uint256 expiresAt)` must equal `pendingMigration`, so a re-proposed successor cannot be
  completed with a signature given for an earlier one.
- **The admin Safe holds no other role and is never a settlement destination or payee, and an address that
  holds any of those cannot become the Safe** (F37), checked at proposal and at activation or acceptance.
  Please confirm no sequence of proposals lets the Safe apply its own proposal or receive funds.
- **Only the client moves the registry's pointer to their contract** (F36): a completed migration or the
  client's `acceptFreshStart` with the old key for a Safe-deployed successor carrying a new key; the Safe's
  `setCurrent` was removed. Please confirm no key of WhiteBeard's can re-point a client id alone.
- **A client's first payout address matures under a Safe or operator freeze** (F34): with no address in
  force, only a compliance hold (guardian or freezer) holds a pending address; a replacement of an address
  in force waits behind either freeze. Without it a freeze in a client's first 24 hours defeated the forced
  exit. Please check the thief case: a first address proposed by a stolen key before the owner registered
  one.
- **A client's first contract is deployed by the `deployer` role or the admin Safe, never by the operator**
  (F32, 2026-11-13): with `deploy` in the operator's hands, a stolen operator key alone could create a
  contract carrying its own passkey, top it up from the vault and co-sign its exit to its own wallet.
  Please confirm that no key WhiteBeard holds can both create a client contract and fund it.
- **A matured pending key or address is promoted before any function drops the pending slot** (F25 for the
  freezes, F33 for `clearClientFreeze` and `recoverClientKey`); `clearClientFreeze` reverts when the client
  is not frozen. Please look for any remaining path that reverses a value already in force.
- **A retired contract forwards USDC sent to it** to `registry.currentOf(clientId)` only, by anyone
  (`forwardToCurrent`, F35). Please confirm the destination cannot be anything but a factory-deployed
  contract for the same client id.
- **The RIP-7212 precompile is absent from forge's EVM**: the suites exercise the fallback; the precompile
  path was exercised on an `anvil --optimism` fork of Base (`script/PrecompileCheck.s.sol`, 104,898 gas
  versus about 443,000 on the fallback).

## 7. Artifact

- Repository: https://github.com/whitebeard-ai/whitebeard-treasury-contracts, tag `contracts-audit-rc67`,
  which resolves to the one commit of the repository. The repository is the audited artifact: one commit holding exactly this tree with the
  submodules at their pinned commits.
- Code-hash record: `code-hashes.json` at the repository root, generated from this build. For each contract
  it holds the keccak256 of the runtime bytecode with the immutables zeroed (so a deployed instance can be
  checked against it whatever its constructor arguments) and a SHA-256 of the same bytecode with the
  metadata hash stripped, which reproduces across platforms and compiler builds. A reviewer should be able
  to rebuild both from the toolchain below.
- Toolchain: Foundry v1.4.4, solc 0.8.26, EVM `cancun`, optimizer 200 runs, via-IR (`foundry.toml`).
  Submodules at the pinned commits: OpenZeppelin v5.1.0, `base/webauthn-sol` v1.0.0, forge-std v1.17.0;
  `git submodule update --init --recursive` after cloning.
- Target chain: Base mainnet (chain id 8453). USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`. Relying
  party id `whitebeard.ai` (its SHA-256 is `registry.rpIdHash`).
- Specification: `SPEC.md` (the contract and the system around it, including the table of every value and
  timelock). Function map, the pre-audit findings F1 to F41, the money-path table and the deployment order:
  `FINDINGS.md`.
- Deployment: a soft-launch deployment with small caps runs during the review; the final stack is deployed
  after the report, as a fresh stack in the order given in `FINDINGS.md`. The soft-launch addresses are
  not the audited artifact; the tag above is.

Running the tests:

```bash
forge build --sizes
forge test                                                        # 254 unit, scenario, fuzz and invariant tests pass; the 12 fork tests are skipped (266 in 15 suites)
BASE_RPC_URL=<Base RPC> forge test --match-path 'test/fork/*' -vv # the 12 fork tests on a pinned Base mainnet fork (block 52,269,000):
                                                                  # real USDC, real Safe v1.5.0 proxies created in the fork, and a full
                                                                  # deployment rehearsal in the order of FINDINGS.md
```

Scenario tests (`test/Scenarios.t.sol`) are named after the rows of the scenario catalog in `SPEC.md`:
`test_D1_…` deposits, `test_W…` withdrawals, `test_K…` keys and addresses, `test_O…` operations.
`test/Invariants.t.sol` holds the fuzzed invariants of §2 above. Passkey signatures in the tests are real
P-256 signatures (`vm.signP256`) wrapped in complete WebAuthn assertions.

## 8. What we would like back

1. Findings with severity, a reproduction (a forge test is ideal) and a recommended fix, submitted through
   the program as you find them, not only at the end; we fix in parallel and ask for a re-check.
2. An explicit verdict on each of the seven properties in §2: holds, holds with conditions, or does not
   hold.
3. A review of the test suite's coverage against those properties: what is not tested that should be.
4. A statement on the two cryptographic paths (WebAuthn assertion and EIP-712 co-signature), including the
   precompile and fallback agreement.
5. A final report on the fixed commit, naming its hash, suitable for publication alongside the verified
   source.

## 9. Timeline and contacts

- The competition runs on Immunefi: program page `<Immunefi program link, to be announced>`. Its rules on
  scope, severity and rewards apply; findings are submitted there, never as GitHub issues.
- Code freeze and artifact hand-over: `<to be announced>`.
- Review window: `<to be announced>`; we answer questions through the program on the same day.
- Fix round and re-check: `<to be announced>`.
- The soft-launch deployment with small caps runs during the review; the final stack is deployed only after
  the final report.
- Outside the competition, or after it closes: `info@whitebeard.ai` (the `@custom:security-contact` in every
  source file); see `SECURITY.md`.
