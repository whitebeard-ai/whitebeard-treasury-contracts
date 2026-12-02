# WhiteBeard contracts

WhiteBeard is an FX and CFD broker for systematic traders. Each client funds a trading account by depositing
USDC on Base into a contract of their own; the contract holds the client's money, mirrors what the trading
account owes them, and lets WhiteBeard take only what the client has lost or been invoiced. This repository is the
Solidity side of that model, a Foundry project (it is also the `contracts/` folder of WhiteBeard's application
repository, from which each tagged release is exported). The contract specification is `SPEC.md`, the audit brief is
`AUDIT.md`, and the findings of the pre-audit review (`F1`, `F2`, … as referenced in the sources and the tests)
are in `FINDINGS.md`; all three sit next to this file.

| Contract | Role |
| --- | --- |
| `WhiteBeardRegistry` | One per deployment. The admin Safe, guardian, operator, freezer, activator, deployer, vault, the billing, treasury, dividend and distributor roles, the list of factories (each an audited client-contract version; later ones after 7 days), settlement allowlist, payee allowlist, `dividendBps`, the backing floor, the global dial and the per-client dial (`clientBackingBps`, read as `backingBpsOf`), caps and pause. Every setting that changes where money can go is timelocked and the guardian may veto it before it lands; a matured proposal is applied by the activator or the guardian, never by the Safe itself; every stop is immediate. |
| `WhiteBeardFactory` | Deploys one `WhiteBeard` per client with CREATE2, at the owner's first passkey (brokers) or at KYC approval (quants, traders), client passkey in the constructor, called by the registry's deployer key or the admin Safe, never the operator (F32). A registered factory is the only caller that can register an address as a client contract in the registry (`registerClient` → `factoryOf`); a later factory carries a new version, reached by client-accepted migration. |
| `WhiteBeard` | One per client of any type (broker, quant, trader). Holds the client's USDC; pays only the client's registered address, WhiteBeard's allowlisted settlement addresses (sweeps, within `deposited` / `swept` bookkeeping) or the treasury Safe and dividend pool (`settleInvoice`, free funds only). Verifies the client's passkey on-chain. A 30-day forced exit guarantees no WhiteBeard key can trap the funds. |
| `WhiteBeardDividend` | The dividend pool: every invoice's dividend share lands here; the distributor key pays allowlisted shareholders; the admin Safe may move it to the treasury Safe only. |
| `WhiteBeardPayoutVault` | WhiteBeard's float and the nightly settlement's clearing house: losses are swept into it, gains topped up from it (`topUpMany`), so each client contract's backing equals the client's trading-account balance. Leaves only into factory-deployed client contracts (operator, capped), to settlement addresses (Safe) or to the treasury Safe (`withdrawToTreasury`, guardian or Safe, to the treasury Safe only). |
| `WhiteBeardWebAuthnVerifier` | Stateless P-256 / WebAuthn verifier (RIP-7212 precompile with the FreshCryptoLib fallback), deployed once and held as an immutable by every client contract so the curve arithmetic is not repeated 100,000 times. |
| `legacy/` (outside `src/`, not part of the stack) | Three earlier broker-side contracts (`WhiteBeardOwner`, `WhiteBeardWallet` and an earlier `WhiteBeardDividend`), live on Base and serving only the brokers already on them. The new stack reads none of them. They are here because the hand-over rehearsal test deploys a wallet and moves the owner contract to the admin Safe; they are out of the audit's scope. |

## Toolchain

Foundry `v1.4.4`, solc `0.8.26`, EVM `cancun`, optimizer 200 runs, via-IR. Dependencies are git submodules at
fixed tags: OpenZeppelin `v5.1.0`, Coinbase `webauthn-sol` `v1.0.0` (which vendors FreshCryptoLib and solady),
forge-std `v1.17.0`. After cloning: `git submodule update --init --recursive`.

```bash
forge build --sizes        # the factory embeds the client contract's initcode: watch its margin
forge test                 # 254 unit, scenario, fuzz and invariant tests (12 fork tests skipped without BASE_RPC_URL, among them the hand-over rehearsal)
BASE_RPC_URL=<Base RPC> forge test --match-path 'test/fork/*' -vv   # pinned Base mainnet fork, real USDC
sh scripts/runtime-hashes.sh --check   # the runtime code, metadata stripped, against the record in code-hashes.json
```

`code-hashes.json` is the record of the audited build: per contract, the keccak256 of the runtime bytecode as the
compiler emits it (immutable slots zeroed, their byte ranges listed) and the SHA-256 of the same code with the
trailing CBOR metadata removed. The second figure does not depend on the metadata hash, so it reproduces on any
platform from these sources with the toolchain above; CI checks it on every push.

## Tests

- `test/WhiteBeardRegistry.t.sol`, `WhiteBeardFactory.t.sol`, `WhiteBeard.t.sol`,
  `WhiteBeardPayoutVault.t.sol`, `WhiteBeardDividend.t.sol`: one group per row of the function table (SPEC.md
  section 4) and the party table (section 5). A comment that names a finding (`F<n>`) points at `FINDINGS.md`.
- `test/Scenarios.t.sol`: every row of the scenario catalog (SPEC.md section 10) that the contracts decide,
  numbered as there (D1…, W1…, K1…, O1…, B1…). `test/Smoke.t.sol`: the whole stack deployed and exercised end to end.
- `test/Invariants.t.sol`: a handler drives one client contract with every party acting at random; the
  invariants are the property of SPEC.md section 1: USDC only ever leaves to the registered address, a settlement
  address, the treasury Safe, the dividend pool or a successor, WhiteBeard never sweeps more than the client
  deposited, the derived figures agree, one nonce per accepted instruction, the automated keys stay inside their
  windows.
- `test/fork/BaseFork.t.sol`: the stack on a pinned Base mainnet fork (block 52,269,000) with the real
  USDC and the live `WhiteBeardOwner` in view. No testnet, by decision. `test/fork/SafeFork.t.sol`: real Safe
  proxies created in the fork act on the registry and a client contract. `test/fork/Phase3Rehearsal.t.sol`:
  the hand-over of the legacy contracts' ownership from their EOA to the admin Safe, transaction by transaction,
  with the real Safe proxy factory. The Safe compositions in these tests are fixtures; the production Safes'
  compositions are not part of this repository.

Passkey signatures in tests are real: `vm.signP256` / `vm.publicKeyP256` produce P-256 keys and the fixture
builds a complete WebAuthn assertion (`authenticatorData` with the RP ID hash and the UP+UV flags,
`clientDataJSON` with the base64url challenge). Forge's local EVM has no RIP-7212 precompile, so the test
suites exercise the FreshCryptoLib fallback; `script/PrecompileCheck.s.sol` broadcasts a passkey-signed
instruction to an `anvil --optimism --fork-url <Base>` node, whose precompile verified it (gas 104,898
against about 443,000 on the fallback). Live Base answers the RIP-7212 test vector with `1` too.

## Deployment

Nothing from `src/` is deployed yet. The commit under review is the one `AUDIT.md` names. `deployments/base.json`
is the manifest WhiteBeard's application reads; its addresses are null until the mainnet deployment fills them.
No key is ever in this repository. The deployment order is in `FINDINGS.md` ("The deployment order"): the full
scenario catalog on the fork, the audit, then mainnet.

## License and security contact

The contracts are released under the MIT License (SPDX identifier in every file). Security reports go to the
address in each contract's `@custom:security-contact` tag: info@whitebeard.ai.
