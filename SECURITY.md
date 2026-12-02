# Security policy

These contracts hold client funds. If you find a vulnerability, please report it privately before anything else.

- **Audit competition.** While the Immunefi competition is open, submit findings through the program page; its
  rules on scope, severity and rewards apply. Findings are triaged there, not in GitHub issues.
- **Outside the competition.** Write to `info@whitebeard.ai` with a description, the affected contract and
  function, and a reproduction (a Foundry test is ideal). We acknowledge within two business days and keep
  you informed until the issue is resolved. Please give us a reasonable time to fix before any disclosure.
- **Please do not** open a public issue for a vulnerability, test against the deployed contracts with real
  funds, or attempt to access data or accounts that are not yours.

## Scope

`src/*.sol` of the tagged release. The vendored libraries under `lib/` (OpenZeppelin, `webauthn-sol`,
FreshCryptoLib, solady, forge-std) are in scope only for the way this code uses them. The off-chain services,
the website and the trading server are out of scope here.

## Known issues

Design decisions already taken and findings already fixed or accepted are listed in `FINDINGS.md` and in
`AUDIT.md` ("Known deviations and decisions already taken"). A report that restates one of them is not a new
finding.
