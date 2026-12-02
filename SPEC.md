# WhiteBeard client contracts: specification

WhiteBeard is an FX and CFD broker. Its clients (quantitative traders, brokers, introducing brokers) fund a trading account (MetaTrader 5, "MT5") with USDC on Base. Instead of sending the USDC to WhiteBeard, every client holds it in a contract of their own, `WhiteBeard`, deployed for them when their onboarding completes (at KYC approval for traders, at the owner's first passkey for brokers). The contract knows the client's passkey, knows one payout address the client registered, and keeps two counters that say how much of its balance backs the client's trading-account balance. WhiteBeard may move the backing into its own allowlisted addresses; the client may take out only what is not backing, and only to the registered address; nobody can send the USDC anywhere else.

One registry, one factory per code version, one payout vault and one dividend pool are shared by every client contract. A set of legacy contracts (`WhiteBeardOwner`, `WhiteBeardWallet`, a separate codebase kept under `legacy/`, outside `src/`) is already live on Base for a few earlier brokers; the new stack does not read them.

Three Safes appear throughout: **the admin Safe** (a Safe multisig held by WhiteBeard's principals, the only party that proposes changes), **the guardian Safe** (a separate Safe with its own signers, which can only stop things) and **the treasury Safe** (where fees and the vault's surplus end up; it holds no role). WhiteBeard's automated off-chain service (**the Controller**) holds the operator key and relays client-signed transactions. WhiteBeard's back office holds the freezer and activator keys. The onboarding service holds the deployer key.

Section numbers follow the internal specification that the tests cite (`test/Scenarios.t.sol` is named after the rows of §10). The pre-audit findings `F1` to `F41` are defined in `FINDINGS.md`.

## 1. The property the system is built for

If every WhiteBeard credential is compromised at once (servers, database, API, Safe signers, operator and relayer keys), the attacker can disrupt service but **cannot redirect a client's USDC anywhere the client has not registered**. In the same breath: the client cannot take out money that backs their trading-account balance, and compliance can freeze. These are the contracts' rules, not the application's. A corollary, §2.11: no WhiteBeard key can keep a client's money from them for more than 30 days.

## 2. The client contract: model and rules

Each control below lives inside every client's own `WhiteBeard` and guards only that client's balance. For each: what it is, how the contract enforces it, who can change it and how slowly, and what it protects against.

### 2.1 The registered payout address

The contract stores exactly one address, `withdrawalAddress`. The one function that sends USDC out on the client's behalf, `exit`, takes no destination: it reads the address from storage. (The forced exit of §2.11 pays the same address.) The address is set, and later changed, only by an instruction signed by the client's own passkey, and a change never takes effect immediately: the new address sits as `pendingWithdrawalAddress` for **24 hours** (`ADDRESS_CHANGE_DELAY`) and is in force only once that time has passed. The application screens the address with a wallet-screening provider before it is ever submitted, and shows the client the full address and network before they sign. Protects against: anyone, WhiteBeard included, redirecting a client's money; and against a stolen passkey draining a client quickly, because the 24-hour wait is a 24-hour alarm the owner can answer with a freeze and a cancellation signed by the same key.

Maturity is computed, not stored: `activeWithdrawalAddress()` counts a matured pending address from its first second, and every money function promotes it into storage before acting (`_syncWithdrawalAddress`). A pending **replacement** of an address in force never matures while either freeze is set. The **first** address, when none is in force, matures under a client or admin freeze and is held only by a compliance hold (F34): otherwise a freeze inside those first 24 hours would leave a funded client with no address for the forced exit to pay.

### 2.1a Who sets the key, and what a stolen passkey can and cannot do

**Setting the key.** The contract is deployed with the owner's passkey public key in its constructor (§3.2), so there is no function that sets an initial key and no window in which a wrong key could be installed. Later changes are signed by the current client key (`rotateClientKey`, 24 hours) or made by the admin Safe (`recoverClientKey`, **72 hours**), and the current key can cancel either at any time, frozen or not. The application compares the key it enrolled with the key the factory emitted and freezes the client on any mismatch.

**Freeze is a one-click, stop-only action.** The operator or the admin Safe may call `clientFreeze` (never unfreeze), so a "this was not me" link in every security notification and a button in the dashboard freeze the client's contract at once, with no human in the loop. An attacker gains nothing by clicking it. The back office's freezer key, the guardian and the admin Safe can `adminFreeze`; only the admin Safe unfreezes.

**Attack paths with a stolen passkey.** "Stolen" means the attacker can produce signatures with the client's key.

| What the attacker holds | What they can do | What stops them | Loss |
| --- | --- | --- | --- |
| Passkey only | Record withdrawals of trading-account money into the contract; `exit` **to the client's own registered address**; start a 24-hour address change; start a 24-hour key rotation | The registered address is the client's; the change and the rotation wait 24 hours and are announced; the owner freezes, then cancels with the same key or asks for a Safe recovery | None, if the owner reacts within 24 hours |
| Passkey + the client's registered wallet | Exit everything withdrawable to a wallet they control | Nothing on-chain: this is the client's own authorized destination | Up to the withdrawable amount; the one path with no delay, and it needs two independent compromises of the client |
| Passkey + the client's email | As above, plus silencing email notifications | Notifications on a second channel; the 24-hour waits still run; the owner can still freeze from any session or through support | None if the second channel reaches the owner within 24 hours |
| Passkey, and the owner has lost theirs | The owner cannot cancel on-chain | The owner freezes through the application; the Safe recovers the key after 72 hours; the attacker's pending address change is dropped when the freeze is cleared | None, if the freeze lands within 24 hours of the address change |
| Passkey shared by attacker and owner, both acting | Each can cancel the other's rotation and each can cancel a Safe recovery: a stalemate on the old key | Money can only ever go to the registered address. The owner freezes; support verifies identity; the Safe clears the freeze and the owner exits everything to the registered address; the owner enrolls a new passkey, the Safe deploys a fresh contract for the same client id with that key (`factory.deploySuccessor`) and the owner signs `acceptFreshStart` on the old contract (§2.9). No on-chain rule lets the Safe override the key (§1) | None |

The one scenario that loses money quickly is the attacker holding the client's passkey and the client's registered wallet at the same time; both are the client's own security, and the contract has done what it can by refusing every other destination. Everything else gives the owner at least 24 hours and a one-click stop.

### 2.2 The client's approval passkey, verified by the contract

The public key of the owner's approval passkey (a P-256 key, the kind every phone, laptop and security key produces by default) is stored as `clientKeyX` / `clientKeyY`. Every instruction that acts for the client (recording a deposit or a withdrawal, exiting, changing the payout address, rotating the key, canceling a recovery or a migration, requesting or canceling the forced exit, accepting a migration or a fresh start) carries a WebAuthn assertion made by the device holding that key, and the contract verifies it itself: the EIP-712 digest of the instruction is the WebAuthn challenge, the assertion must carry the relying-party-ID hash the registry holds (`registry.rpIdHash()`, checked by the client contract) with the user-present and user-verified flags, and the P-256 signature is checked through the shared verifier (§3.2b: the RIP-7212 precompile, with a Solidity fallback). Keys are checked to be on the curve when installed (F19). Protects against: a compromised WhiteBeard server pretending the client approved something. Without the client's device, no instruction in the client's name is valid, whatever the database says.

### 2.3 WhiteBeard's co-signature on withdrawals

A withdrawal from the trading account is money the client takes out of MT5, so the contract does not act on the client's signature alone: `recordWithdrawalToWallet` and `exit` also need a co-signature by the registry's `operator`, a plain ECDSA signature over the same EIP-712 digest, or the admin Safe as `msg.sender`. Both signatures on a withdrawal record cover `mt5Ref`, the hash of the operation reference the MT5 debit carries as its comment: the client signs before the debit exists, the operator signs once the debit with that comment has happened. The operator is an automated key because the contract only ever pays the client's own registered address: the worst a stolen operator key can do is co-sign payouts of clients' own money without an MT5 debit, which the daily reconciliation flags and the daily cap bounds. The operator is set by the admin Safe with a **48-hour** delay and removed at once. Protects against: a client withdrawing without the MT5 debit having happened, and a stolen operator key being swapped for an attacker's key without a two-day warning.

### 2.4 Sweeping only into WhiteBeard's own allowlisted addresses

WhiteBeard moves the USDC that backs clients' trading balances into its own hands (liquidity providers, operations) with `sweep(amount, to)`: only up to `backing()`, and only to an address on the registry's settlement allowlist (`isSettlement`). Because a sweep can only move money that is already WhiteBeard's into WhiteBeard's own addresses, it is safe to automate: the operator may sweep up to a daily total set in the registry (`operatorDailySweepCap`, charged through `registry.consumeOperatorSweepAllowance`), `registry.sweepMany` batches clients into one transaction, and the admin Safe sweeps above the total. Adding a settlement address is a Safe proposal with a 48-hour delay that the guardian may veto; removing one is immediate. The admin Safe itself can never be a settlement address, a payee or a role holder (F37). Protects against: a compromised Safe sending client money to an outside address (it cannot) or taking a client's undeposited funds (it cannot: `backing` excludes them).

### 2.5 No replay, no reuse, no stale instructions

Every client instruction is an EIP-712 typed message under the contract's own domain (name `WhiteBeard`, version `1`, the chain id, the contract's address) carrying a `nonce` the contract increments on use and an `expiresAt`. A signature can be used once, on one contract, on one chain, within its window. Order of checks, the same everywhere: liveness (not retired), then the pause, freeze and state preconditions, then nonce and expiry (`_consume`), then the amount bounds, then the signatures; so on a live, unfrozen contract a replay fails as `BadNonce` and a stale signature as `Expired`, whatever else is wrong with it. A revert leaves the nonce untouched, so an instruction whose transfer failed can be relayed again with the same signature.

### 2.6 The daily cap and the Safe above it

The registry holds a per-client daily payout cap, `dailyWithdrawalCap`. Up to the cap the operator's co-signature is enough and exits are fast; above it the co-signer must be the admin Safe itself (human signatures). The cap is counted per contract in a **fixed 24-hour window** that opens with the first payout and resets 24 hours later (F1), the same shape as the operator's sweep total, the billing allowance and the vault caps; the worst case over any one day is therefore twice the cap, which bounds a stolen-key loss and never what an honest client can do. Safe-co-signed exits do not consume the window. Raising a cap waits 48 hours under the guardian's veto; lowering is immediate and drops a pending raise (F4).

### 2.7 Pause and the two freezes

`paused` is one flag in the registry. When set, every client contract refuses `recordDeposit`, `recordWithdrawalToWallet`, `exit`, `sweep`, `topUp`, `settleInvoice`, `changeWithdrawalAddress` and `rotateClientKey`; the vault refuses `topUp` and the pool refuses `disburse`. USDC still arrives; cancellations, freezes, `recoverClientKey`, `reverseDeposit`, migrations, the fresh start and the forced exit still run. The admin Safe or the guardian may pause; only the admin Safe unpauses.

Two per-client freezes exist because they serve different parties. **`clientFrozen`** is the client's own stop, set by the operator (on the client's request) or the Safe: it blocks everything an attacker holding the client's key could do (`recordWithdrawalToWallet`, `exit`, `changeWithdrawalAddress`, `rotateClientKey`, `acceptMigration`) and blocks `topUp` into the contract (F24: WhiteBeard places no money into a contract whose key is in doubt); sweeps, deposits and billing continue. It is cleared by the admin Safe only (`clearClientFreeze`, after identity verification or as part of a recovery), never by the client's key, which may be in an attacker's hands; clearing it drops any pending address change and any pending client rotation (an attacker's change "expires behind the freeze") and lands a Safe recovery that matured meanwhile. **`adminFrozen`** is WhiteBeard's hold, set by the admin Safe, the guardian or the freezer, for compliance or an incident: it blocks everything above plus sweeps, deposits, billing and top-ups, and is cleared by the admin Safe only (`clearAdminFreeze`, which discards nothing). A freeze set by the guardian or the freezer also records a **compliance hold** (`complianceHold`), which a later Safe freeze never downgrades, which the Safe's `clearAdminFreeze` clears together with the freeze, and which the guardian alone may release without lifting the freeze (`releaseComplianceHold`, F26). The hold is the only state the forced exit respects (§2.11).

Both freeze functions write any already-matured key or address into storage before setting the flag (F25), so a freeze holds a change that is still waiting and never reverses one already in force.

### 2.8 No arbitrary power anywhere

The contract has no function that takes an address and sends USDC to it, no `execute`, no `delegatecall`, no `selfdestruct`, no owner who can transfer tokens, no emergency withdrawal, no `receive` or `fallback` (ETH cannot get stuck), and no setting that changes where money can go without a delay. `rescueToken(token)` moves a non-USDC ERC-20 to the admin Safe and refuses USDC. Everything the Safe can do is a named function with named bounds. Protects against: the honeypot. If no function can send the aggregate balance to an attacker, there is no aggregate balance to steal.

### 2.9 Migration, slow and cancellable; the fresh start

The only way USDC leaves a client contract other than to the registered address, a settlement address, the treasury Safe or the dividend pool is `migrate`: the admin Safe names a successor that a **registered factory** deployed (audited code only) with the same `clientId` and the same client key, not retired and never migrated into; the contract waits **7 days**, during which the client can cancel with their passkey; then **only the client** completes it with `acceptMigration(successor)`, naming the successor (F39), refused under either freeze (F3). Nobody completes a migration for the client (F30): a proposal has no deadline, waits until the client accepts or cancels, and the Safe may re-propose (a new proposal replaces the pending one). New code is a successor from a later factory, which the Safe registers with a 7-day delay (§3.1): the response to a defect is pause, audit the fix, register the factory, propose migrations, each client accepts, unpause; a client who never answers keeps the old contract. A hostile Safe that registers a malicious factory gains nothing: no client moves without signing.

The successor is read through `IClientSuccessor` (`clientId()`, `retired()`, `clientKeyX()`, `clientKeyY()`, `migratedFrom()`, `receiveMigration(deposited, swept, withdrawalAddress)`), which every future version keeps. The key is checked at the proposal and again at execution, after promoting any matured key or address (F28): a stale proposal reverts `KeyMismatch` and stands until the Safe re-proposes. On execution the contract is retired, the successor receives the counters (added, not overwritten) and the payout address in force (F29; a pending address does not travel; a successor with its own address keeps it), the registry's pointer `currentOf[clientId]` moves (`recordMigration`, refused unless the caller is the id's current contract), and the whole balance follows. Freezes do not travel: the successor starts unfrozen. A retired contract accepts nothing but views, freezes, `rescueToken` and `forwardToCurrent`, which sends USDC mistakenly sent to it to the client's current contract (F35).

**The fresh start** (F36) is for a compromised key, which no migration can cure (a successor must carry the same key) and a shared key can stalemate (every Safe recovery vetoed). The client exits their balance to the registered address, which the thief can never change; the Safe deploys a contract with the client's **new** key (`deploySuccessor`, Safe-only for a new key); the client signs `acceptFreshStart(successor)` on the old contract with the **old** key, at once, frozen or not, under pause. The registry pointer moves, no funds move, the old contract is not retired. Only the client moves the pointer: the off-chain service treats `currentOf` as the truth of which contract is the client's, so a Safe-only pointer move would let a stolen Safe redirect a client's future deposits. A thief with the old key gains nothing: the successor must carry a different key (`SameKey`), and only the Safe deploys new-key contracts.

### 2.10 Deposit and sweep bookkeeping on-chain: the counters, deposits, withdrawals and top-ups

The contract keeps two counters: `deposited`, raised by the client's signed `recordDeposit` and lowered by `recordWithdrawalToWallet` (and by the Safe's `reverseDeposit`, and by the forced exit), and `swept`, raised by each sweep and lowered by top-ups. Derived on-chain: `backing = max(0, deposited − swept)` (what WhiteBeard may still sweep), `owed = max(0, swept − deposited)` (what WhiteBeard must return, having swept more than the backing that remains), `free = balance − backing` (what the client may deposit further or exit). Because these live in the contract, "the client cannot take out money that backs their trading balance" and "WhiteBeard cannot take money the client never deposited" are enforced by code; the application's ledger mirrors the chain.

**Deposit** = outside wallet → the client's contract (a plain USDC transfer) → `recordDeposit(amount ≤ free)` → the off-chain service credits the trading account only after the event is confirmed. A deposit is refused until a payout address is registered or at least pending (F27): money in the trading account comes back only through that address, so no client ever holds a balance with no way out.

**Withdrawal is always two instructions** (F21), and USDC leaves to the client only through `exit` (F22): trading-account debit → `recordWithdrawalToWallet(amount ≤ deposited, mt5Ref)`, which moves no USDC but lowers `deposited` so the funds become `free` → `exit(amount ≤ free)` to the registered address. Each instruction has one bound and one job, and the state is settled and visible between the two steps.

**Money WhiteBeard puts into a client contract is always backing, never the client's free funds.** `topUp(amount)`, callable by the registry's `vault` or by a settlement address (checked on `msg.sender`, which approves and is pulled with `transferFrom`), repays `swept` first and books any excess by raising `deposited`, so `backing` rises by the full amount and `free` is unchanged. Worked example: deposited 1,000, swept 100 (backing 900, balance 900); the client made 100 and withdraws 1,100. The vault tops up 200: `swept` falls to 0 and `deposited` rises to 1,100 (backing 1,100, free 0). MT5 is debited 1,100 and `recordWithdrawalToWallet(1,100)` lowers `deposited` to 0: backing 0, free 1,100; `exit(1,100)` pays the registered address. Operational rule: WhiteBeard never sends USDC to a client contract by a plain transfer, which would be booked as the client's free funds. `topUp` is refused under pause and under either freeze (F24).

**`reverseDeposit(amount ≤ deposited)`** is Safe-only (F6): it lowers the counter when a recorded deposit was never credited to the trading account (a refused or absent credit). With the operator key alone, a thief who is also a client could exit backed money within the cap, or zero every client's backing with no way back.

**The nightly settlement** (not a contract rule, but the shape the counters are built for): once a day the Controller reads every trading account and makes each contract's `backing` equal `registry.backingBpsOf(clientId)` of the lower of the account's balance and equity: clients who lost are swept into the payout vault (a settlement destination) with `sweepMany`, clients who gained are topped up from it with `vault.topUpMany`, all sweeps first. After it, backing never exceeds the trading-account balance.

### 2.11 The forced exit: no WhiteBeard key can keep a client's money for more than 30 days

Every payout needs WhiteBeard's co-signature, so whoever holds WhiteBeard's top key could trap every client's money by refusing to co-sign: a hacked admin Safe removes the operator with one call and then does nothing. No key may be given the power to break that trap without becoming a new single point of failure, so the remedy is time. The client signs `requestForcedExit`; if WhiteBeard co-signs none of their instructions for **30 days** (`FORCED_EXIT_DELAY`), anyone may call `executeForcedExit` and the **entire balance** goes to the registered address with no co-signature and no daily cap. Any co-signed `recordWithdrawalToWallet` or `exit` clears the request, so in normal life the switch never fires. It ignores the registry pause, the client's own freeze and an admin freeze set by the admin Safe (a hostile Safe holds all three), and respects only a **compliance hold** (an admin freeze set by the guardian or the freezer, which a hostile Safe does not hold). Blocking a client's exit for good therefore takes two parties: one of the compliance keys to set the hold, and the guardian not to release it. `deposited` falls by the backing returned (`ForcedExited.backingReturned`), and the Controller debits the trading account by that figure. Billing is neither blocked nor cleared by a pending request (a client must not dodge fees by pulling the switch); if nothing remains on day 30 the call reverts `NoBalance` and the request stays pending.

### 2.12 Billing

`settleInvoice(invoiceId, volumeUsd, feeUsd, amountUsd)`, callable by the registry's `billing` role, takes `amountUsd ≤ free` (never backing) from the client's contract and pays `amountUsd × dividendBps / 10,000` to the dividend pool and the remainder to the treasury Safe, both read from the registry at execution time, nowhere else. It is refused under pause and admin freeze (not under the client's own freeze), refused while the pool is unset with a non-zero split, and bounded to **`registry.dailyBillingCap` per client per 24-hour window** (F41), charged in the registry by `consumeBillingAllowance`, which only a client contract may call and only for its own window. Traders pay trading fees inside MT5 as a matter of policy, so billing is used on broker contracts, but the function exists on every contract. With the billing key and the distributor key both stolen, money ends only where WhiteBeard chose in advance: a refund, never a loss.

## 3. Components

### 3.1 `WhiteBeardRegistry` (one, immutable code, timelocked settings)

Holds what all client contracts share, so configuration never touches every contract. Three tiers of authority: the admin Safe proposes and removes; the activator or the guardian applies a matured proposal (never the Safe itself, F18: a stolen Safe quorum can propose but cannot complete anything, and a lost activator never blocks a change); the guardian may veto any pending proposal. Every delay runs one way: installing or widening waits, stopping or narrowing is immediate.

| Role or setting | Who holds it | Powers | Change |
| --- | --- | --- | --- |
| `safe` | the admin Safe | every `onlySafe` function; co-signer of any amount as `msg.sender` | `proposeSafe` (7 days, guardian may cancel), then the **new** Safe calls `acceptSafe` itself. The new Safe may hold no role, settlement or payee slot (F37) |
| `guardian` | the guardian Safe | `pause`, `adminFreeze` (a compliance hold), `releaseComplianceHold`, `vault.withdrawToTreasury`, apply any matured proposal, cancel any pending proposal (the veto), including its own replacement and the Safe's | replaced by role proposal (48 h), never removed |
| `operator` | the Controller (automated) | co-sign `recordWithdrawalToWallet` and `exit` within the cap; `sweep` / `sweepMany` within the daily total; `clientFreeze`; `vault.topUp` / `topUpMany`; `deploySuccessor` with the client's current key only | install 48 h with veto; remove at once. While zero, the Safe is the only co-signer and sweeper |
| `freezer` | the back office | `adminFreeze` only (a compliance hold) | 48 h / at once |
| `activator` | the back office | every `activate*` in the registry and the vault's `activateCaps`, on or after the proposal's date | 48 h / at once |
| `deployer` | the onboarding service | `factory.deploy` only (a client's first contract) | 48 h / at once. While zero, the Safe deploys. The key that funds contracts (operator) is never the key that creates them (F32) |
| `vault` | the payout vault contract | recognized by client contracts as a `topUp` caller | 48 h / at once |
| `billing` | the invoice service (automated) | `settleInvoice`, within `dailyBillingCap` | 48 h / at once |
| `treasury` | the treasury Safe | receives fees, vault withdrawals, pool withdrawals; never the admin Safe | replaced (48 h), never removed |
| `dividend` | the dividend pool contract | receives the dividend share of every invoice | 48 h / at once |
| `distributor` | the dividend service (automated) | `disburse` / `disburseMany` to payees | 48 h / at once |
| `isSettlement` | WhiteBeard's own addresses | where sweeps and vault withdrawals may go; the vault itself is one | add 48 h with veto; remove at once; never the Safe |
| `isPayee` | shareholder addresses | where the pool may pay | add 48 h with veto; remove at once; never the Safe |
| `factories` | audited code versions | every factory ever registered, oldest first, never removed; `factory()` is the newest | first `setFactory` once, no delay; then `proposeFactory` 7 days with veto |
| `dailyWithdrawalCap`, `operatorDailySweepCap` | | the per-client payout cap; the operator's sweep total | raise 48 h with veto (`proposeCaps`), lower at once (`lowerCaps`, drops a pending raise) |
| `dailyBillingCap` | | per client per window; zero at deployment | raise 12 h with veto (`proposeBillingCap`), lower at once |
| `dividendBps` | | the pool's share of every invoice, 0 to 10,000 | any change 48 h with veto |
| `minBackingBps`, `backingBps`, `clientBackingBps` | | the floor, the global dial and a client's own dial of the backing ratio the settlement applies (`backingBpsOf`: the client's own if set, else the global, never below the floor); informational to the contracts, binding on the Controller | floor: lower 48 h with veto, raise at once (lifting the dial with it); dials: Safe, at once, floor ≤ bps ≤ 10,000 (F31) |
| `paused` | | blocks the outflows of §2.7 everywhere; never blocks receiving | Safe or guardian set; Safe clears |
| `usdc`, `verifier`, `rpIdHash` | | immutable | never |

Removing a role drops a pending proposal for that role, so a key proposed before an incident never installs itself during it (F4). A registered factory records each contract it deploys with `registerClient`, so `factoryOf[a]` is one mapping read and `isClient(a)` is `factoryOf[a] != 0`; `currentOf[clientId]` is the client's current contract, set by the first deployment and moved only by that contract itself (`recordMigration`, from a completed migration or an accepted fresh start), never by the Safe. `sweepMany` refuses an entry that is not a client contract (F7) and exposes the initiator to each contract through `currentSweeper()`.

### 3.2 `WhiteBeardFactory` (CREATE2, one per code version)

`deploy(clientId, keyX, keyY)`: deployer or Safe; refused if the id already has a current contract in any factory; CREATE2 with `clientId` as the salt, so the address is computable before deployment (`computeAddress`); the constructor rejects a key off the curve; the factory calls `registry.registerClient` and emits `ClientDeployed`. By convention `clientId` is the client's database id, a random UUID placed in the low 16 bytes of the `bytes32`. `deploySuccessor(clientId, keyX, keyY, salt)`: the Safe with any key; the operator only with the current contract's active key, so a code upgrade across many clients can be staged by the automated service while every `migrate` stays the Safe's decision and every acceptance the client's. Nothing is deployed before onboarding completes, so no deposit address exists before screening can run.

### 3.2a `WhiteBeardPayoutVault` (one, immutable code)

WhiteBeard's float for paying profit above what a client deposited, and the nightly settlement's clearing house. State: `registry`, `usdc`, `perClientDailyCap`, `totalDailyCap` (constructor arguments), fixed 24-hour windows. `topUp(client, amount)` and `topUpMany`: operator only, `registry.isClient(client)`, bounded by both caps and the vault's balance, refused under pause; the vault approves the client contract and calls its `topUp`. `refill` is a plain USDC transfer in. `withdraw(amount, to)`: Safe only, `to` on the settlement allowlist. `withdrawToTreasury(amount)`: guardian or Safe, to the treasury Safe only (F17: a lost admin Safe could sweep every client's backing into the vault and refuse to withdraw it; the guardian moves it to the treasury Safe and nowhere else). Caps: raise 48 h (`proposeCaps`, applied by the activator or the guardian, F38 the guardian may cancel), lower at once (`lowerCaps`, at most the current caps, drops a pending raise). A compromised operator can at most move float into clients' own contracts.

### 3.2b `WhiteBeardWebAuthnVerifier` (one, stateless, ownerless)

The P-256 / WebAuthn check (Coinbase's `webauthn-sol`: the RIP-7212 precompile with the FreshCryptoLib fallback) is a sizeable body of curve arithmetic, so it lives in one contract deployed once. The registry holds its address as an immutable and every client contract copies it into its own immutable at construction. Its only function is the view `verify(challenge, auth, x, y)`, which requires user verification. The client contract checks the relying-party-ID hash itself before calling it.

### 3.2c `WhiteBeardDividend` (one, immutable code)

The dividend pool. Every invoice's dividend share lands here. `disburse(to, amount)` and `disburseMany`: the registry's `distributor` only, to addresses on the payee allowlist only, refused under pause. `withdraw(amount)`: the admin Safe, to the treasury Safe only. No owner, no emergency withdrawal, no other exit.

### 3.3 `WhiteBeard` (one per client, immutable code)

```
registry, verifier, usdc, clientId                      (immutable)
clientKeyX, clientKeyY, pendingKeyX, pendingKeyY, keyActiveFrom, pendingKeyBySafe
withdrawalAddress, pendingWithdrawalAddress, withdrawalActiveFrom
deposited, swept, nonce                                  (6-decimal USDC amounts)
clientFrozen, adminFrozen, complianceHold, retired
pendingMigration, migrationActiveFrom, migratedFrom
forcedExitRequestedAt, capWindowStart, withdrawnInWindow
```

Views: `balance()`, `backing()`, `owed()`, `free()`, `activeWithdrawalAddress()`, `activeClientKey()`, `domainSeparator()`, `hashTypedData(structHash)`. The client's true available figure is `free + owed`.

## 4. Functions and who may call them

Every client instruction is an EIP-712 struct carrying `nonce` and `expiresAt`, signed by the client's passkey (a WebAuthn assertion whose challenge is the EIP-712 digest) and submitted by anyone (WhiteBeard's relayer pays gas). "Operator" means the registry's current operator's ECDSA signature over the same digest; "Safe" means `msg.sender == registry.safe()`. The exact type strings (domain `WhiteBeard`, version `1`, the chain id, the client contract's address; an application must sign them character for character):

```
RecordDeposit(uint256 amount,uint256 nonce,uint256 expiresAt)
RecordWithdrawalToWallet(uint256 amount,bytes32 mt5Ref,uint256 nonce,uint256 expiresAt)
Exit(uint256 amount,uint256 nonce,uint256 expiresAt)
ChangeWithdrawalAddress(address newAddress,uint256 nonce,uint256 expiresAt)
CancelWithdrawalAddressChange(uint256 nonce,uint256 expiresAt)
RotateClientKey(uint256 keyX,uint256 keyY,uint256 nonce,uint256 expiresAt)
CancelKeyChange(uint256 nonce,uint256 expiresAt)
CancelMigration(uint256 nonce,uint256 expiresAt)
AcceptMigration(address successor,uint256 nonce,uint256 expiresAt)
AcceptFreshStart(address successor,uint256 nonce,uint256 expiresAt)
RequestForcedExit(uint256 nonce,uint256 expiresAt)
CancelForcedExit(uint256 nonce,uint256 expiresAt)
```

| Function | Needs | Effect | Bounds |
| --- | --- | --- | --- |
| `recordDeposit(amount)` | client | `deposited += amount`; the application credits the trading account only after the event is confirmed | `amount ≤ free`; a payout address registered or pending (F27); not admin-frozen; not paused; allowed under the client's own freeze |
| `recordWithdrawalToWallet(amount, mt5Ref)` | client + operator (or Safe as sender), both over `mt5Ref` | `deposited −= amount`; moves no USDC; clears a pending forced exit | `amount ≤ deposited`; not frozen; not paused |
| `exit(amount)` | client + operator (or Safe as sender) | `USDC.transfer(activeWithdrawalAddress, amount)`; clears a pending forced exit; the only payout to the client short of the forced exit (F21) | address in force (hold passed); `amount ≤ free`; `amount` within the 24-hour cap unless the Safe is the sender; not frozen; not paused |
| `reverseDeposit(amount)` | Safe | `deposited −= amount`; no USDC moves (F6) | `amount ≤ deposited`; not retired (F23) |
| `sweep(amount, to)` | Safe, or operator within the daily sweep total (directly or through `registry.sweepMany`) | `USDC.transfer(to, amount)`, `swept += amount` | `to` on the settlement allowlist; `amount ≤ backing`; not paused; not admin-frozen |
| `registry.sweepMany(contracts[], amounts[], to)` | Safe or operator | calls `sweep` on each contract | same bounds per contract; every entry must be a client contract; the operator's total applies to the sum |
| `topUp(amount)` | `registry.vault()` or a settlement address, as `msg.sender` | pulls `amount` with `transferFrom`; `swept −= min(amount, swept)`, `deposited += amount − repaid` | not paused; not frozen (either freeze, F24); not retired |
| `changeWithdrawalAddress(addr)` | client | pending; in force after 24 h | one pending at a time; non-zero; not frozen; not paused |
| `cancelWithdrawalAddressChange()` | client | drops the pending address | allowed frozen or paused |
| `rotateClientKey(x, y)` | client (current key) | pending; in force after 24 h; never matures while frozen | one pending at a time; key on the curve; not frozen; not paused |
| `recoverClientKey(x, y)` | Safe | pending; in force after **72 h**, frozen or not; first promotes a matured key or address and keeps it (F33); drops a pending client rotation (with its cancel event) and a pending address change | key on the curve; the client may cancel with the current key at any time, frozen or not: the client's veto over the Safe |
| `cancelKeyChange()` | client (current key) | discards a pending rotation or recovery | `NothingPending` otherwise; allowed frozen or paused |
| `syncWithdrawalAddress()` / `syncClientKey()` | anyone | writes a matured pending value into storage; housekeeping | no effect unless matured and not held behind a freeze |
| `clientFreeze()` | operator or Safe | the client's stop (§2.7); promotes any matured key or address first (F25) | |
| `clearClientFreeze()` | Safe | clears the flag; lands a matured Safe recovery; drops a pending address change and a pending client rotation | reverts when not frozen |
| `adminFreeze()` | Safe, guardian or freezer | WhiteBeard's hold (§2.7); a guardian or freezer call also sets the compliance hold; promotes matured values first | |
| `clearAdminFreeze()` | Safe | clears the freeze and the hold; discards nothing | |
| `releaseComplianceHold()` | guardian | clears the hold only; the freeze stays | reverts when there is no hold |
| `requestForcedExit()` | client | starts the 30-day clock | one request at a time; allowed under pause and any freeze |
| `cancelForcedExit()` | client | clears the request | |
| `executeForcedExit()` | anyone, after 30 days | the entire balance to the registered address, no co-signature, no cap; `deposited −= min(backing, balance)` | address in force; no compliance hold; balance > 0; ignores pause, the client freeze and a Safe-set admin freeze |
| `migrate(successor)` | Safe | pending 7 days; re-proposal replaces it | successor a registered client contract, same `clientId`, same active key, not retired, never migrated into, not this contract; allowed under pause and freezes |
| `cancelMigration()` | client | drops the proposal | allowed frozen or paused |
| `acceptMigration(successor)` | client, after the delay | retires this contract, hands counters, address and balance to the successor, moves `currentOf` | `successor == pendingMigration`; key re-checked (F28); not frozen (F3); allowed under pause |
| `acceptFreshStart(successor)` | client (the OLD key) | moves `registry.currentOf` to a Safe-deployed contract with the NEW key; no funds move, nothing retires (F36) | successor registered, same `clientId`, not retired, never migrated into, a different key; this contract must be the id's current one; allowed frozen, paused |
| `receiveMigration(deposited, swept, address)` | a registered client contract of the same `clientId` (F40) | adds the counters; takes the address in force unless it has its own (F29) | once in a lifetime (`migratedFrom` set once) |
| `settleInvoice(invoiceId, volumeUsd, feeUsd, amountUsd)` | `registry.billing` | pays the dividend share to the pool and the rest to the treasury Safe | `amountUsd ≤ free`; within `dailyBillingCap` per client per window (F41); not paused; not admin-frozen; treasury set; pool set when the share is non-zero |
| `forwardToCurrent()` | anyone | on a RETIRED contract only: its whole USDC balance to `registry.currentOf(clientId)` (F35) | retired; a live, different current contract exists; balance > 0; counters untouched |
| `rescueToken(token)` | Safe | a non-USDC ERC-20 to the Safe | `token != usdc` |
| `registry.proposeRole / activateRole / cancelRoleProposal / removeRole` | Safe (activate: activator or guardian; cancel: Safe or guardian) | the ten roles | install 48 h; the Safe never a role holder; guardian and treasury never zero |
| `registry.proposeSafe / acceptSafe / cancelSafeProposal` | Safe (accept: the pending Safe itself; cancel: Safe or guardian) | the admin Safe's replacement after 7 days | the new Safe holds nothing (F37), re-checked at acceptance |
| `registry.proposeSettlement / activateSettlement / cancelSettlementProposal / removeSettlement`, likewise `*Payee` | Safe (activate: activator or guardian; cancel: Safe or guardian) | the two allowlists | add 48 h; remove at once; never the Safe |
| `registry.proposeCaps / activateCaps / lowerCaps / cancelCapsProposal` | Safe (activate: activator or guardian; cancel: Safe or guardian) | the payout cap and the operator's sweep total | raise 48 h; lower at once, drops a pending raise |
| `registry.proposeBillingCap / activateBillingCap / lowerBillingCap / cancelBillingCapProposal` | same pattern | the per-client billing cap | raise **12 h**; lower at once |
| `registry.proposeDividendBps / activateDividendBps / cancelDividendBpsProposal` | same pattern | the pool's share | 48 h; ≤ 10,000 |
| `registry.proposeMinBackingBps / activateMinBackingBps / raiseMinBackingBps / cancelMinBackingBpsProposal` | same pattern | the backing floor | lower 48 h; raise at once (the dial follows); ≤ 10,000 |
| `registry.setBackingBps(bps)` / `setClientBackingBps(clientId, bps)` | Safe | the global and a client's dial, at once | floor ≤ bps ≤ 10,000; zero clears the client's own |
| `registry.setFactory / proposeFactory / activateFactory / cancelFactoryProposal` | Safe (activate: activator or guardian; cancel: Safe or guardian) | the code versions | first at once, then 7 days |
| `registry.pause()` / `unpause()` | Safe or guardian / Safe | | |
| `registry.consumeOperatorSweepAllowance(amount)` / `consumeBillingAllowance(amount)` | a client contract only | charges the operator's 24-hour sweep total; the caller's own 24-hour billing window | revert above the cap |
| `factory.deploy(clientId, x, y)` / `deploySuccessor(clientId, x, y, salt)` | deployer or Safe / Safe, or operator with the current key | a client's first contract / a successor | one first contract per id across all factories; keys non-zero and on the curve |
| `vault.topUp / topUpMany` | operator | float into a client contract | `isClient`; both caps; the vault's balance; not paused |
| `vault.withdraw(amount, to)` / `withdrawToTreasury(amount)` | Safe / guardian or Safe | float out | `to` on the settlement allowlist / the treasury Safe only |
| `vault.proposeCaps / activateCaps / lowerCaps / cancelCapsProposal` | Safe (activate: activator or guardian; cancel: Safe or guardian, F38) | the vault's two caps | raise 48 h; lower at most to the current caps |
| `dividendPool.disburse / disburseMany` | `registry.distributor` | pays payees | allowlisted payees only; not paused |
| `dividendPool.withdraw(amount)` | Safe | to the treasury Safe only | |

What does not exist anywhere: `emergencyWithdrawToken`, `execute`, `delegatecall`, `selfdestruct`, `renounce`, an owner that can transfer USDC, a setter that changes where money can go without a delay, a function that completes a migration without the client's signature, a Safe-only move of the client pointer.

## 5. What each party can and cannot do

| Party compromised | Can | Cannot |
| --- | --- | --- |
| Website, database, API | mis-credit the trading account (bounded by the inflow rule and the daily reconciliation); spam proposals through the Safe's delegate | move any USDC |
| Relayer key | pay gas for validly signed instructions | sign anything |
| Operator key (automated) | co-sign a client's withdrawal record and exit to the client's own registered address, within the cap; deploy same-key successors; set the client's own freeze; sweep backing to the allowlist within the daily total; move vault float into client contracts within the vault caps | redirect funds; sweep above backing or outside the allowlist; reverse a deposit counter; change addresses or keys; clear a freeze; move float anywhere but a client contract; create a client's first contract (F32) |
| Deployer key | deploy a client's first contract, with whatever key it is given | fund it, co-sign, sweep, freeze, deploy a successor; a contract it creates obeys only the key inside it, so a stolen deployer makes empty contracts nobody funds |
| Freezer key | admin-freeze a client (a compliance hold) | anything else; the admin Safe clears the freeze, the guardian the hold |
| Activator key | apply a proposal the admin Safe made, once its delay has passed | propose, cancel, remove, pause, freeze or move anything; apply anything early or anything not proposed |
| Billing key (automated) | invoice any client's free funds to the treasury Safe and the dividend pool, up to the billing cap per client per window | reach backing; pay anyone else; survive `removeRole(ROLE_BILLING)` for one more block |
| Distributor key (automated) | pay the pool out to allowlisted payees | pay anyone else; touch a client contract |
| Admin Safe (quorum) | sweep backing to WhiteBeard's allowlisted addresses (never itself); reverse a deposit counter; freeze; remove the operator and refuse to co-sign, which delays every client by at most 30 days; start a 72-hour recovery or a 7-day migration the client sees and can cancel; propose a new operator, settlement address, factory or Safe, applied after the delay by the activator or the guardian unless vetoed; `rescueToken` | send USDC to a non-allowlisted address; take a client's free funds; shorten any timelock; complete a migration or move the client pointer; apply its own proposals |
| Guardian Safe | pause; admin-freeze (a compliance hold); veto any pending proposal, including its own and the Safe's replacement; move the vault's balance to the treasury Safe; release a compliance hold; apply a matured proposal | unpause; unfreeze; propose anything; move USDC anywhere but from the vault to the treasury Safe |
| Client's passkey | deposit; withdraw to the contract and exit to the registered address; change that address after 24 h; rotate the key after 24 h; cancel a recovery or a migration; pull the 30-day switch; accept a migration or a fresh start | take backing out from under the trading balance; bypass a freeze; move anything to an unregistered address |

The residual the chain cannot cover: a fully compromised WhiteBeard that waits out the 48-hour operator change and then co-signs exits **to clients' own registered addresses** without debiting their trading accounts. That pays clients, not the attacker. Every timelock start is an event, so a 48-hour or 7-day delay is a 48-hour or 7-day alarm.

### 5a. Lost passkey

The owner recovers dashboard access through an emailed one-time link and enrolls a new passkey. After identity verification the admin Safe calls `recoverClientKey(newKey)`; the contract waits **72 hours**, during which the current key can always cancel (an attacker's "I lost my passkey" looks the same as a real one, and a hostile Safe's recovery looks the same as a legitimate one: the key's veto answers both); then the new key is live. If someone keeps canceling, the owner has not lost the key after all, or shares it with a thief: the fresh start of §2.9.

### 5b. Operator key incident, the on-chain sequence

1. The reconciliation finds a payout, sweep or top-up with no legitimate cause; the affected clients are blocked off-chain.
2. The guardian pauses if it looks like a pattern.
3. The admin Safe calls `removeRole(ROLE_OPERATOR)`, no delay: the stolen key signs nothing the contracts accept from that block.
4. The pause is lifted; with no operator every payout needs the Safe as co-signer, so withdrawals continue, slower, for the next 48 hours.
5. The Safe calls `proposeRole(ROLE_OPERATOR, new)`; after 48 hours the activator or the guardian calls `activateRole`; automation resumes.
6. A payout without a debit leaves the trading balance overstated by that amount; it is debited with notice.

## 6. Every value and timelock: constants and launch values

| Constant | Where | Value |
| --- | --- | --- |
| `ADDRESS_CHANGE_DELAY`, `KEY_ROTATION_DELAY` | `WhiteBeard` | 24 hours |
| `KEY_RECOVERY_DELAY` | `WhiteBeard` | 72 hours |
| `MIGRATION_DELAY` | `WhiteBeard` | 7 days |
| `FORCED_EXIT_DELAY` | `WhiteBeard` | 30 days |
| `WINDOW` | `WhiteBeard`, registry, vault | 24 hours, fixed windows (F1) |
| `SAFE_TRANSFER_DELAY`, `FACTORY_DELAY` | registry | 7 days |
| `ROLE_DELAY`, `SETTLEMENT_DELAY`, `CAP_RAISE_DELAY` | registry (also the vault's `CAP_RAISE_DELAY`) | 48 hours |
| `BILLING_CAP_RAISE_DELAY` | registry | 12 hours |
| `BPS_DENOMINATOR` | registry | 10,000 |
| `dailyWithdrawalCap` | registry constructor | launch value 10,000 USDC per client per window |
| `operatorDailySweepCap` | registry constructor | launch value 1,000,000 USDC per window |
| `dailyBillingCap` | registry, by proposal | 0 at deployment: no invoice settles until a raise matures |
| `minBackingBps`, `backingBps` | registry constructor | launch value 0 and 0, raised later by the rules above |
| `dividendBps` | registry constructor or proposal | the pool's share of every invoice (the test fixtures use 4,500) |
| `perClientDailyCap`, `totalDailyCap` | vault constructor | set at deployment |
| `rpIdHash` | registry constructor | `sha256` of the relying-party ID, WhiteBeard's web domain |
| `operator`, `freezer`, `activator`, `deployer`, `dividend` | registry constructor | may be zero at deployment; `vault`, `billing`, `distributor` are installed by role proposal |

## 10. Scenario catalog

Every row is a test in `test/Scenarios.t.sol` where the contracts decide the outcome. Legend: **C** what the contract enforces, **A** what WhiteBeard's off-chain service and dashboard do, **N** who is told. Any outcome that is not the normal path opens an operations case and sends the client a plain-language notice.

### Deposits

- **D1. A clean deposit.** The client sends 10,000 USDC to their contract; the dashboard shows it as free funds "available to deposit once checked". The sender is screened once (cached 90 days). The owner signs `RecordDeposit{10,000}`; the relayer submits it. **C**: `amount ≤ free`, a payout address on file, not paused, not admin-frozen; `deposited` becomes 10,000. **A**: waits for confirmations, checks the inflow bound of D11, makes exactly one trading-account credit. **N**: client.
- **D2. Part of the money is from a sender under review.** 8,000 cleared, 2,000 flagged. **A**: depositable is 8,000; the client deposits 8,000 with a fresh passkey or requests a review; nothing is lowered silently. **C**: only what is signed is recorded. **N**: client, operations.
- **D3. Dust spam.** Hundreds of sub-10 USDC transfers from random addresses. **A**: small transfers are cleared at ingestion until a structuring guard trips, then recorded uncleared for an operator. **C**: nothing deposits itself; `free` rises, `deposited` does not. **N**: operations when the guard trips.
- **D4. `recordDeposit` landed, the credit timed out.** **A**: stop, never a second call; an operator looks for the operation's comment in the deal history; found, the operation completes; absent, the counter is reversed as in D5. **N**: operations.
- **D5. The trading server refuses the credit.** The counter is up, no credit happened. **A**: proposes `reverseDeposit(amount)` to the admin Safe; a signer approves; the counter falls back and the funds are free again; until then the contract is excluded from the settlement and from sweeps. **C**: Safe-only (F6), `amount ≤ deposited`. **N**: client, operations.
- **D6. A reorg drops the `recordDeposit` transaction after the credit.** **A**: if the nonce is still unused on the new chain, the same signed instruction is re-submitted; if a later instruction consumed it, the old one can never replay and the credit is reversed in the trading account. **C**: one nonce, one acceptance. **N**: operations, client.
- **D7. A second operation while one is in flight.** **A**: refused at the gate, one operation per client at a time. **C**: the nonce orders instructions; the second of two signed over the same nonce reverts `BadNonce`. **N**: client.
- **D8. The client is blocked mid-operation.** **A**: the service re-checks the client's status immediately before the credit, stops, and the counter is reversed as in D5. **N**: operations.
- **D9. The client sends a token other than USDC, or ETH.** **C**: ETH is refused (no `receive` or `fallback`); other ERC-20s sit until `rescueToken` moves them to the admin Safe, which refuses USDC. **A**: the public rule is "send only USDC on Base; anything else cannot be recovered"; `rescueToken` is an unadvertised capability for a genuine mistake through a support case. **N**: nobody automatically.
- **D10. USDC on the wrong chain.** Nothing arrives: the contract exists only on Base. **N**: client.
- **D11. Deposit credits would exceed cleared inflows.** **A**: before every credit the service checks that the sum of credits for the contract does not exceed the cleared USDC that ever arrived in it; refused, the client blocked, an alert raised. **N**: operations.

### Withdrawals

- **W1. Own wallet, flat account.** Quote = balance − credit, valid two minutes. **A**: re-reads the account, debits it with the operation's comment, co-signs, relays `recordWithdrawalToWallet(5,000)`. Before the debit it checks what the contract would owe afterward and that the vault can cover it (W4a); if not, the client is offered the largest fully backed amount, which completes entirely; the rest stays tradable and is requested afresh later, never queued. **C**: `deposited −= 5,000`; no USDC moves. Invariant: after any completed withdrawal, "available" is real USDC in the contract. **N**: nobody.
- **W2. Own wallet, positions open.** Quote = 50 percent of free margin; repeats allowed, each halving what remains; the trading server's stop-out is the backstop. **C**: as W1.
- **W3. To the registered address, within the daily cap.** Two instructions: W1, then `exit(5,000)` with the operator's co-signature. **C**: address in force, `amount ≤ free`, within the window's cap, not frozen, not paused. **N**: nobody.
- **W4. To the registered address, above the daily cap.** W1 completes (the record has no cap). **C**: `exit` refuses the operator as co-signer above the cap; the Safe as `msg.sender` co-signs any amount and does not consume the window. **A**: builds the exact Safe transaction with the client's assertion and proposes it as a delegate. **N**: client, Safe signers.
- **W4a. Own-wallet withdrawal where WhiteBeard had swept below the entitlement.** Deposited 1,000, swept 600, balance 400; the client asks for 700. **A**: checks the vault can cover the 300 owed before debiting; if yes, debit 700 and `vault.topUp(300)` in the same step; if no, offers 400 now. **C**: `topUp` repays `swept` first; without the top-up `owed()` shows 300 on chain. **N**: client; operations in the second case.
- **W5. Profit above deposits, vault can cover.** Deposited 10,000, trading balance 11,500. **A**: `vault.topUp(1,500)` first (`deposited` 11,500), then the debit and `recordWithdrawalToWallet(11,500)`; an `exit` above the cap needs the Safe (W4). **C**: the vault's caps and balance; `amount ≤ deposited` tested against the raised counter. **N**: nobody.
- **W5a. Vault below the policy level.** Not a client event; finance refills. **N**: finance.
- **W5b. Profit above deposits, vault cannot cover.** **A**: the liquidity check fails before any debit; the client is offered the largest payable amount; the rest stays tradable. **C**: the contract pays only what it holds. **N**: client, operations.
- **W5c. Vault drained between the check and the debit.** The only way to reach "debited but unpaid". **A**: the operation keeps its payable, the Safe tops up, the same signed instruction is retried; never a second debit. **C**: the nonce is untouched by the revert. **N**: operations, client.
- **W6. Withdrawal address changed three hours ago.** **C**: `exit` reverts `NoWithdrawalAddress` or pays the old address in force until the new one matures (a replacement waits 24 hours). **A**: refuses at request time and shows the unlock time; the own-wallet withdrawal is unaffected. **N**: client.
- **W7. Admin freeze.** Set by the guardian, the admin Safe or the freezer. **C**: every outflow, sweep, deposit, top-up and invoice reverts. **N**: client, operations.
- **W7a. The client froze themselves.** **C**: their outflows and key or address changes revert; sweeps and deposits continue; top-ups are refused (F24). **A**: identity is verified before the admin Safe clears. **N**: client, operations.
- **W7b. The angry client.** Lost in trading, freezes repeatedly to stop WhiteBeard taking the backing. **C**: the client freeze never blocks sweeps. Nothing to do.
- **W8. Registry paused.** **C**: the outflows of §2.7 revert everywhere; migrations and the forced exit still run; USDC still arrives. **N**: all clients by notice.
- **W9. The same signed instruction submitted twice.** **C**: the nonce was consumed; the second reverts `BadNonce`. **A**: idempotent. **N**: nobody.
- **W10. Signature submitted after it expired.** **C**: `Expired`. **A**: a fresh quote and passkey. **N**: client.
- **W11. Key rotated between signing and relay.** **C**: the assertion no longer verifies against the active key; `BadClientSignature`. **A**: re-sign. **N**: client.
- **W12. Pre-debit re-check shows a lower maximum.** **A**: cancels before the debit; nothing moved. **N**: client.
- **W13. Debit succeeded, relay failed.** **A**: retries the same signed instruction; the debit stands; never a second debit. **N**: operations after an hour.
- **W14. Debit outcome unknown.** **A**: stop; an operator reconciles by comment in the deal history. **N**: operations.
- **W15. Two withdrawals at once from two devices.** Both signed over the same nonce. **C**: one accepted, the other reverts `BadNonce`. **N**: client.
- **W16. Payout event with no matching trading-account debit.** A payout was co-signed without a debit: the operator key is suspect. **A**: the client is blocked and §5b runs: pause if a pattern, `removeRole(ROLE_OPERATOR)` at once, payouts through the Safe meanwhile, a new key after 48 hours, the missing debit applied with notice. **C**: `removeRole` is immediate; with no operator the Safe is the only co-signer; `activateRole` only after the delay. **N**: operations.
- **W17. USDC blacklists the registered address.** **C**: the `exit` transfer reverts; the funds stay free; the nonce is untouched. **A**: the client registers a new address (24 hours). **N**: client, operations.
- **W18. USDC blacklists the client contract.** Nothing can move. **A**: admin freeze, legal and compliance case. **N**: operations.
- **O5a. Operator key compromised, vault drained into client contracts.** **C**: float moves only into factory-deployed contracts, within the vault caps and balance; clients' backing rose, nothing left WhiteBeard. **A**: pause, rotate the operator, reconcile. **N**: operations.

### Keys and addresses

- **K1. First passkey, then KYC, then the contract.** The dashboard requires an ES256 (P-256) credential for owners. **C**: the factory deploys with the key in the constructor and emits it in `ClientDeployed`; no function sets an initial key. **A**: compares the key it holds with the emitted key and freezes on any difference; shows the deposit address for the first time. **N**: client.
- **K2. The owner adds another login passkey.** Login passkeys live in the database; the contract knows one approval key and this does not change it. **A**: every money action states which device holds the approval key. Nothing on-chain.
- **K3. The owner rotates the approval key.** **C**: `rotateClientKey` signed by the current key; pending 24 hours; the old key can cancel; a freeze holds it. **A**: pauses withdrawals for the same 24 hours and notifies every device. **N**: owner.
- **K4. The owner loses the only passkey.** **A**: recovers dashboard access by one-time link, enrolls a new passkey, passes an identity check; the admin Safe calls `recoverClientKey(newKey)`. **C**: 72 hours, during which the old key can cancel; matures frozen or not; drops a pending client rotation and address change. **N**: owner, Safe signers.
- **K5. An attacker with the owner's mailbox tries K4.** **C**: the owner cancels with the existing key at any point in the 72 hours; nothing on-chain changed. **N**: owner, operations.
- **K6. An attacker with the owner's passkey changes the withdrawal address.** **C**: accepted but in force only after 24 hours; the owner freezes (the operator calls `clientFreeze`), then cancels with the same key, or, if the key is shared and both sides fight, the Safe recovery settles it; any exit meanwhile can only go to the old registered address. **N**: owner, operations.
- **K7. The owner registers an address that fails screening.** **A**: not submitted to the contract at all. **N**: client, operations.
- **K8. The owner wants two withdrawal addresses.** **C**: the contract holds one; changing it is the 24-hour `changeWithdrawalAddress`. **N**: client.
- **K9. The authenticator produces an RSA key.** **C**: the contract verifies P-256 only. **A**: enrollment refuses anything but ES256. **N**: client.

### Brokers (one contract for every client type)

- **B1. A broker's life on the new contract.** The broker is invited off-chain; at the owner's first passkey the deployer deploys `WhiteBeard` with that key. The broker funds it; `backing` is 0 for ever, everything is free. The invoice service calls `settleInvoice`: with a 45 percent dividend share, 450 of a 1,000 invoice reaches the pool and 550 the treasury Safe. The broker registers a payout address (24 hours) and takes the rest back with `exit`, co-signed by the operator. **C**: free only, two fee destinations only, the registered address only. **A**: never offers a deposit to a broker.
- **B2. The billing key is stolen.** **C**: `amountUsd ≤ free`, `dailyBillingCap` per client per window (F41), two destinations only; backing out of reach. **A**: an `InvoiceSettled` with no matching invoice pages at once; the admin Safe removes `ROLE_BILLING` (immediate), pauses if the pattern continues; each client is refunded from the treasury Safe; the key is rotated and reinstalled after 48 hours. A refund, not a loss. **N**: operations, affected clients.
- **B3. Billing and distributor keys both stolen.** **C**: `disburse` pays allowlisted payees only, so the worst case is shareholders paid early from money that should go back to clients. **A**: remove both roles, refund, recover from the shareholders. **N**: operations, shareholders, affected clients.

### Settlement

- **S1. The nightly settlement.** Once a day the service reads every trading account. **C**: losses are swept into the vault (`sweepMany`, the vault being a settlement destination, each contract bounded by its backing), gains are topped up from it (`vault.topUpMany`, within the caps); all sweeps first, then the top-ups. Afterward every contract's backing equals the ratio `backingBpsOf(clientId)` of its trading balance (the whole balance at a 100 percent ratio), nobody gained free funds, and the vault netted the day's P&L. **N**: finance.

### WhiteBeard operations

- **O1. The nightly sweep.** **A**: computes each client's loss sweep (backing above the ratio's share of the settlement figure, always taken) and any working-capital sweep, executes through `sweepMany` within the operator's daily total, largest first when the total truncates the list. **C**: each contract checks `amount ≤ backing`, `to` on the allowlist, not paused, not admin-frozen; `consumeOperatorSweepAllowance` charges the total. **N**: finance.
- **O1a. The need exceeds the daily total.** **A**: executes up to the total and hands the remainder to the Safe as one `sweepMany` proposal. **C**: the Safe's sweeps are not charged against the operator's total. **N**: Safe signers.
- **O1b. A compromised operator sweeps everything it can.** **C**: only backing, only to WhiteBeard's own allowlisted addresses, only up to the daily total. **A**: guardian pause, §5b. **N**: operations.
- **O2. The Safe tries to sweep more than backing, or to a new address.** **C**: `ExceedsBacking` / `NotSettlement`, for the Safe as for the operator. There is no override.
- **O3. Adding a settlement address.** **C**: `proposeSettlement`, usable after 48 hours, the guardian may cancel; `removeSettlement` is immediate. **N**: operations.
- **O4. Planned operator rotation.** **C**: `proposeRole(ROLE_OPERATOR, new)`; after 48 hours `activateRole` by the activator or the guardian; the contracts accept the new key. No client notices.
- **O4a. Operator revoked in an incident.** **C**: `removeRole(ROLE_OPERATOR)` takes effect at once; the Safe is the only co-signer and sweeper until a replacement matures (§5b).
- **O5. Operator key compromised.** **C**: can co-sign payouts to clients' own registered addresses within each cap, move vault float into client contracts within the vault caps, sweep backing to allowlisted addresses within the daily total; nothing to any other address. **A**: W16's reconciliation detects; §5b responds.
- **O6. Relayer key compromised.** **C**: the relayer signs nothing the contracts rely on; it can burn gas and nothing else. **A**: rotate it.
- **O7. Website compromised.** The website holds no key that moves USDC. What it can do is ask the service to credit trading accounts, bounded by D11 and the reconciliation. **N**: operations.
- **O8. One admin Safe signer compromised.** One key below the threshold does nothing alone; the remaining signers replace it by a Safe transaction. Nothing on-chain in the registry changes. **N**: operations.
- **O8a. Planned admin Safe replacement.** **C**: `proposeSafe(newSafe)` (the new Safe holds no role or slot, F37); the guardian keeps its veto for 7 days; on day 7 the **new** Safe calls `acceptSafe` itself, proving it can transact; from that transaction every `onlySafe` check reads the new address. **A**: the new Safe immediately reviews every pending proposal in the registry and the vault, since anything the old quorum left pending now belongs to it; the same review follows every emergency role removal (F4).
- **O9. The admin Safe's quorum compromised.** **C**: the attacker can sweep backing to allowlisted addresses, pause, admin-freeze, start 72-hour recoveries and 7-day migrations, propose a new operator, settlement address, factory or Safe; it cannot apply its own proposals, pay any address outside the allowlist or the clients' registered addresses, take a client's free funds, or shorten a timelock. Every timelock start is an event, so a compromised quorum announces itself at least 48 hours before it can do anything new. **A**: the guardian pauses and vetoes; the honest signers rotate the Safe's owners. **N**: operations.
- **O9a. The hacked Safe traps.** The attacker removes the operator, refuses to co-sign, pauses, freezes. **C**: no payout is possible, nothing is stolen; each client signs `requestForcedExit` (allowed under pause and every freeze); 30 days later `executeForcedExit`, callable by anyone, sends their entire balance to their registered address; `deposited` falls by `backingReturned`. **A**: the trading accounts are debited by that figure, the stack is rebuilt and clients re-onboard. **N**: every client, the regulator, the auditor.
- **O9b. The hacked Safe tries to make theft possible.** It proposes its own settlement address, operator, factory, Safe and guardian replacement. **C**: each is a timelocked proposal (48 h, 48 h, 7 d, 7 d, 48 h) with an event; the guardian cancels every one before it activates, its own replacement included; the attacker's only possible sweep goes to a legitimate settlement address. **A**: the service pages the guardian signers on any `*Proposed` event it did not itself prepare. **N**: operations; clients once the trap of O9a is confirmed.
- **O9c. The hacked Safe and the guardian lock horns.** The thief holds a quorum and keeps proposing; the guardian keeps canceling. Stage 1, before the stalemate: a Safe's owners are changed by Safe transactions, so if the honest signers still form a quorum, whoever executes first wins the Safe itself; a prepared owner-swap transaction is the response. Stage 2, if the thief ejected the honest owners first, the registry's Safe can never be recovered (`proposeSafe` and `acceptSafe` both need the Safe). **C**: the thief can propose (vetoed each time), remove the operator, pause and unpause, freeze, sweep backing to existing settlement addresses, `reverseDeposit`, and withdraw the vault to those same addresses; it cannot reach any other address, take a client's money, block the forced exit (a Safe-set freeze is not a compliance hold; pause does not stop it), or recover a client key against the client's cancel. **A**: the guardian calls `vault.withdrawToTreasury` for the whole vault at once and again whenever the thief sweeps more into it; vetoes every proposal; every client is told to `requestForcedExit`; as exits land the trading accounts are debited by `backingReturned`; the stack is rebuilt; the pool is paid out by the distributor key, which is WhiteBeard's. The thief steals nothing in either stage. **N**: operations, every client, the regulator, the auditor.
- **O10. Guardian compromised.** **C**: can pause, admin-freeze, veto every pending proposal, release a compliance hold, move the vault to the treasury Safe and apply matured proposals; cannot unpause, unfreeze, propose or pay anyone else. A nuisance: the admin Safe unpauses and clears freezes, and the guardian is replaced by role proposal. **N**: operations.
- **O11. A defect is found in the contract code.** **A**: pause if exploitable; a fixed successor version is audited and registered as a new factory (7 days); for each client the admin Safe calls `migrate(successor)`. **C**: the client can cancel at any time, then accepts with their key after 7 days (not frozen); nobody completes it for them (F30); counters, address and balance move, the old contract is retired; a client who never answers keeps the old contract. **N**: all clients.
- **O12. Base sequencer outage.** Nothing executes on-chain; trading continues. **A**: a debit already made stays a payable until the same instruction is relayed; no second debit, no refund. **N**: operations.
- **O13. Gas spike.** **A**: the relayer re-submits with a higher fee and identical calldata. **C**: the contract sees the same instruction once (the nonce). **N**: nobody.
- **O14. Relayer nonce stuck.** **A**: a replacement at the stuck nonce, or a second relayer key, which changes nothing on-chain because relayers sign nothing of consequence. **N**: operations.
- **O15. The daily solvency check finds assets below obligations.** **A**: the report is published as it is, with the shortfall and its source lines; the Safe tops up the vault or the settlement balance. **N**: operations, finance.
