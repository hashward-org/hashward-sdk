# @hashward/sdk

TypeScript library and command line for [Hashward](https://www.hashward.org): vaults, controllers and agent accounts on Robinhood Chain that answer only to Lamport one-time signatures.

It derives the keys from your 24 words, computes the exact digest each contract signs, checks it against the contract's own `digest()`, signs, simulates and relays. It is the same code the web app signs with, and the Solidity tests check a signature it produced, so a digest is identical everywhere.

- Words never leave the process. The gas key only relays: no ECDSA key can move vault funds.
- A one-time key is never asked to sign two different messages. The CLI records each digest in `~/.hashward/keys.json` and refuses a second one.
- `verify` checks any Hashward signature from chain data alone, including old transactions public RPCs no longer serve state for.

> The contracts are unaudited; every vault holds at most 0.1 ETH until an outside review is done. See [hashward-contracts](https://github.com/hashward-org/hashward-contracts).

## Install

Not on npm yet. Install from GitHub (needs Node 20 or later):

```sh
npm install -g github:hashward-org/hashward-sdk#v0.2.0      # the hashward command
npm install github:hashward-org/hashward-sdk#v0.2.0         # the library
```

To update, run the same command with the newer tag. Releases and what changed: [CHANGELOG.md](CHANGELOG.md).

## Command line

```sh
hashward words                                  # 24 new words; write them down
hashward account 0x57c6EC5ABB676f0213549FF9a54CEDa7Ffb4A736   # vault, v2 vault, controller or agent account
hashward verify 0xe363ae45accf3523634e23385540cfaa305a9b35c7f3f7f9f271579bb94b0e75

export HASHWARD_GAS_KEY=0x…                     # a wallet with a little ETH for gas
hashward send 0xYourVault --to 0xBob --amount 0.01 --words-file ./words.txt
hashward send 0xYourVault --to 0xBob --amount 5 --token 0xToken --words-file ./words.txt
hashward send 0xYourV2Vault --to 0xA --amount 0.01 --to 0xB --amount 0.02 --words-file ./words.txt
hashward queue 0xYourV2Vault
hashward execute 0xYourV2Vault 0xBatchId
hashward inspect 0xAnyContract --chain ethereum
hashward version                                # and whether a newer release is out
```

Words come from `--words-file` or `HASHWARD_WORDS`, never from the command line itself, which shell history keeps. `--json` gives machine-readable output; `--rpc <url>` or `HASHWARD_RPC` picks another endpoint.

A v2 vault decides for itself: a send inside today's allowance goes out at once; anything else waits in public, then anyone can run it with `hashward execute`.

## Library

```ts
import { privateKeyToAccount } from "viem/accounts";
import { MemoryKeyGuard, detect, send, transferCall, verifyTx } from "@hashward/sdk";

await detect("0xYourVault");                    // "vault" | "vault2" | "controller" | "agent" | "none", by exact code hash

const r = await send({
  vault: "0xYourVault",
  words,                                         // the 24 words, in memory only
  gas: privateKeyToAccount(process.env.GAS_KEY as `0x${string}`),
  calls: [transferCall("0xBob", 10n ** 16n)],
  guard: new MemoryKeyGuard(),                   // persist this in real use: see KeyGuard
});
r.outcome;                                       // "sent" (v1) | "ran" | "queued" | "failed" (v2)

(await verifyTx(r.hash)).valid;                  // the revealed values rebuild the vault's key
```

For an agent's own code:

```ts
import { agentCall } from "@hashward/sdk";

await agentCall({ account: "0xAgentAccount", agent: privateKeyToAccount(AGENT_KEY), target: "0xShop", value: 10n ** 15n });
```

Lower level: `pkh`, `sign`, `verify`, `rebuildCommitment`, `vaultDigest`, `v2Digest`, `controllerDigest`, `agentDigest`, `encodeCalls`, `runsNow`, `setupCalls`, every ABI, and `ADDRESSES`, `FROM_BLOCKS` and `CODEHASH` for the mainnet deployment.

## Read API

No key needed, CORS open, documented at [hashward.org/developers](https://www.hashward.org/developers):

- `GET https://www.hashward.org/api/account?address=0x…`
- `GET https://www.hashward.org/api/inspect?chain=ethereum&address=0x…`
- `GET https://www.hashward.org/api/evidence`
- `GET https://www.hashward.org/api/chains`

## Development

```sh
npm install
npm test             # builds, then runs the tests
```

The end-to-end test runs the built `hashward` command against real contracts on a local chain. It needs [anvil](https://getfoundry.sh) running and a built checkout of [hashward-contracts](https://github.com/hashward-org/hashward-contracts) next to this one (or `HASHWARD_CONTRACTS=/path/to/it`); without them it's skipped.

## License

[MIT](LICENSE)
