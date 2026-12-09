# Changelog

## 0.3.0 (9 December 2026)

- `hashward account` now reads controllers: balance, live main and backup keys, the call delay and recovery delay, any recovery in progress, and every call still queued with when it can run (waiting, ready or expired). Before, it printed only a link.
- New `readController(client, address)` in the library returns the same state, with queued calls rebuilt from `Scheduled` events and checked against `etaOf`, so cancelled, run and voided calls are left out.
- The end-to-end test now also creates a controller on a local chain, schedules a call with the main key, and checks what `hashward account` reports.

Keys, digests and signing are unchanged.

## 0.2.0 (8 December 2026)

- `hashward account` now reads agent accounts: balance, cap, live key, and every agent with its expiry, today's ETH left, per-call limit, allowed (contract, function) pairs and token budgets. Before, an agent account was reported as a controller.
- `hashward version` (or `--version`) prints the installed version and says when a newer release is out on GitHub.
- The library exports `VERSION` and `REPO`.
- The end-to-end test now also creates an agent account on a local chain, signs one owner action that starts a session, and checks what `hashward account` reports.

Nothing changed in key derivation, digests or signing: words, keys and signatures from 0.1.0 work unchanged.

## 0.1.0 (7 December 2026)

First release: Lamport keys and contract digests, `detect`, `send`, `verifyTx`, agent calls, and the `hashward` command line.
