#!/usr/bin/env node
/**
 * hashward: the command line for Hashward vaults, controllers and agent accounts on Robinhood Chain.
 * Words are read from a file or HASHWARD_WORDS, never from the command line (shell history keeps arguments).
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { formatEther, isAddress, isHex, parseEther, parseUnits, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  API, REPO, RPC, VERSION, fromBlock, readAgentAccount, readController, describeV2Call, detect, executeQueued, isSeedWords, newSeedWords, publicClient, readV2Queue, readV2State, send, transferCall,
  verifyTx, vaultAbi, type KeyGuard,
} from "./index";

const HELP = `hashward ${VERSION}: Lamport one-time-key vaults on Robinhood Chain

  hashward words                         make 24 new words (print once, write them down)
  hashward account <address>             what an address is, and its live state
  hashward queue <vault>                 a v2 vault's queued batches
  hashward send <vault> --to <0x> --amount <n> [--token <0x>] [--to … --amount …]
                                         sign with the live one-time key and relay; several
                                         --to/--amount pairs make one all-or-nothing v2 batch
  hashward execute <vault> <id>          run a v2 batch whose public wait is over
  hashward verify <txhash>               check the Lamport signature in any Hashward transaction
  hashward inspect <address> [--chain robinhood]
                                         who controls any contract, via ${API}/inspect
  hashward version                       this version, and whether a newer release is out

  Words:   --words-file <path>, or HASHWARD_WORDS
  Gas:     HASHWARD_GAS_KEY (relays and pays gas; it gets no rights over the vault)
  Options: --rpc <url> (default ${RPC}), --json, --yes (send without asking)
  One-time keys used by this machine are recorded in ~/.hashward/keys.json; a key is never asked
  to sign two different messages.`;

/* ------------------------------------------------------------------ args */

const argv = process.argv.slice(2);
const flags: Record<string, string[]> = {};
const pos: string[] = [];
for (let i = 0; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith("--")) {
    const k = a.slice(2);
    const boolean = ["json", "yes", "help", "version"].includes(k);
    (flags[k] ??= []).push(boolean ? "true" : (argv[++i] ?? ""));
  } else pos.push(a);
}
const flag = (k: string) => flags[k]?.[0];
const json = !!flag("json");
const rpc = flag("rpc") ?? process.env.HASHWARD_RPC ?? RPC;
const c = publicClient(rpc);
const out = (human: string, data: unknown) => console.log(json ? JSON.stringify(data, (_, v) => (typeof v === "bigint" ? v.toString() : v), 2) : human);
const fail = (m: string): never => {
  console.error(`hashward: ${m}`);
  process.exit(1);
};
const addr = (v: string | undefined, what: string): Address => (v && isAddress(v) ? v : fail(`${what} must be a 0x address.`));

function words(): string {
  const f = flag("words-file");
  const w = f ? readFileSync(f, "utf8") : process.env.HASHWARD_WORDS;
  if (!w) fail("Give the vault's words with --words-file <path> or HASHWARD_WORDS.");
  if (!isSeedWords(w!)) fail("Those aren't 24 valid words.");
  return w!;
}

function gas() {
  const k = process.env.HASHWARD_GAS_KEY;
  if (!k || !isHex(k) || k.length !== 66) fail("Set HASHWARD_GAS_KEY to the private key of a wallet with a little ETH for gas.");
  return privateKeyToAccount(k as Hex);
}

/** ~/.hashward/keys.json: every digest each one-time key has been asked to sign on this machine */
class FileKeyGuard implements KeyGuard {
  private file = join(process.env.HASHWARD_HOME ?? join(homedir(), ".hashward"), "keys.json");
  claim(id: string, digest: Hex) {
    const dir = join(this.file, "..");
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
    const seen: Record<string, Hex> = existsSync(this.file) ? JSON.parse(readFileSync(this.file, "utf8")) : {};
    if (seen[id] && seen[id] !== digest) fail(`One-time key ${id} already signed a different message on this machine. Re-send that one, or wait for it to confirm.`);
    seen[id] = digest;
    writeFileSync(this.file, JSON.stringify(seen, null, 2), { mode: 0o600 });
  }
}

async function confirm(q: string) {
  if (flag("yes")) return;
  if (!process.stdin.isTTY) fail("Not a terminal: add --yes to send without asking.");
  process.stdout.write(`${q} [y/N] `);
  const a = await new Promise<string>((r) => process.stdin.once("data", (d) => r(String(d).trim())));
  if (!/^y(es)?$/i.test(a)) fail("Not sent.");
}

async function decimalsOf(token: Address) {
  return c.readContract({ address: token, abi: [{ type: "function", name: "decimals", stateMutability: "view", inputs: [], outputs: [{ type: "uint8" }] }], functionName: "decimals" });
}

/* ------------------------------------------------------------------ commands */

async function main() {
  const [cmd, a1, a2] = pos;
  if (flag("version") || cmd === "version") {
    const latest = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, { headers: { accept: "application/vnd.github+json" }, signal: AbortSignal.timeout(5000) })
      .then((r) => (r.ok ? (r.json() as Promise<{ tag_name?: string }>) : ({} as { tag_name?: string })))
      .then((r) => r.tag_name?.replace(/^v/, ""))
      .catch(() => undefined);
    const newer = latest && latest !== VERSION && latest.localeCompare(VERSION, undefined, { numeric: true }) > 0;
    return out(
      newer
        ? `hashward ${VERSION}\n  ${latest} is out: npm install -g github:${REPO}#v${latest}\n  https://github.com/${REPO}/releases`
        : `hashward ${VERSION}${latest ? " (latest)" : ""}`,
      { version: VERSION, latest: latest ?? null, updateAvailable: !!newer },
    );
  }
  if (!cmd || flag("help") || cmd === "help") return console.log(HELP);

  if (cmd === "words") {
    const w = newSeedWords();
    return out(`${w}\n\nWrite these down, in order. Anyone with them controls what they sign for.`, { words: w });
  }

  if (cmd === "account") {
    const a = addr(a1, "The address");
    const kind = await detect(a, c);
    if (kind === "none") return out(`${a} is not a Hashward vault, controller or agent account (its code matches none of ours).`, { address: a, kind });
    if (kind === "vault") {
      const [bal, nonce, cap] = await Promise.all([
        c.getBalance({ address: a }),
        c.readContract({ address: a, abi: vaultAbi, functionName: "nonce" }),
        c.readContract({ address: a, abi: vaultAbi, functionName: "cap" }),
      ]);
      return out(`Hashward vault (v1) ${a}\n  balance  ${formatEther(bal)} ETH (cap ${formatEther(cap)})\n  live key ${nonce}`, { address: a, kind, balance: bal, cap, nonce });
    }
    if (kind === "vault2") {
      const s = await readV2State(c, a, fromBlock(await c.getChainId(), "vault2"));
      const eth = s.limits["0x0000000000000000000000000000000000000000"];
      const locked = Number(s.lockedUntil) > Date.now() / 1000;
      return out(
        [
          `Hashward vault v2 ${a}`,
          `  balance   ${formatEther(s.balance)} ETH (cap ${formatEther(s.cap)})`,
          `  live key  ${s.nonce}`,
          `  send now  ${locked ? "locked by guardians" : `${formatEther(eth?.left ?? 0n)} of ${formatEther(eth?.perDay ?? 0n)} ETH today`}`,
          `  waits     ${Number(s.delay) / 3600} h for everything else`,
          `  guardians ${s.guardians.length ? `${s.threshold} of ${s.guardians.length}: ${s.guardians.join(", ")}` : "none"}`,
        ].join("\n"),
        { address: a, kind, ...s },
      );
    }
    if (kind === "agent") {
      const s = await readAgentAccount(c, a, fromBlock(await c.getChainId(), "agent"));
      const now = BigInt(Math.floor(Date.now() / 1000));
      const agents = s.agents.map((g) =>
        [
          `  agent     ${g.agent} ${g.active ? `active until ${new Date(Number(g.expiry) * 1000).toISOString()}` : g.expiry <= now ? "expired" : "revoked"}`,
          `            ${formatEther(g.ethLeft)} of ${formatEther(g.perDay)} ETH left today, at most ${formatEther(g.perCall)} a call`,
          ...g.rules.map((r) => `            may call ${r.selector} on ${r.target}`),
          ...g.budgets.map((b) => `            token ${b.token}: ${b.left} of ${b.perDay} left today`),
        ].join("\n"),
      );
      return out(
        [
          `Hashward agent account ${a}`,
          `  balance   ${formatEther(s.balance)} ETH (cap ${formatEther(s.cap)})`,
          `  live key  ${s.nonce}`,
          ...(agents.length ? agents : ["  agents    none"]),
        ].join("\n"),
        { address: a, kind, ...s },
      );
    }
    const s = await readController(c, a, fromBlock(await c.getChainId(), "controller"));
    const t = (x: bigint) => new Date(Number(x) * 1000).toISOString();
    const hours = (x: bigint) => `${Number(x) / 3600} h`;
    return out(
      [
        `Hashward controller ${a}`,
        `  balance   ${formatEther(s.balance)} ETH`,
        `  main key  ${s.nonce} live; every call waits ${hours(s.delay)}`,
        `  backup    key ${s.backupNonce} live; a recovery waits ${hours(s.recoveryDelay)}`,
        `  recovery  ${s.recovery ? `started: the main key is replaced from ${t(s.recovery.eta)} unless it cancels first` : "none"}`,
        ...(s.queued.length
          ? s.queued.map((q) => `  queued    ${q.id} ${q.status === "waiting" ? `runs from ${t(q.eta)}` : q.status}: ${formatEther(q.value)} ETH to ${q.target}${q.data !== "0x" ? ` with ${q.data.slice(0, 10)}` : ""}`)
          : ["  queued    nothing"]),
      ].join("\n"),
      { address: a, kind, ...s },
    );
  }

  if (cmd === "queue") {
    const v = addr(a1, "The vault");
    if ((await detect(v, c)) !== "vault2") fail("Only v2 vaults have a queue.");
    const q = await readV2Queue(c, v, fromBlock(await c.getChainId(), "vault2"));
    return out(
      q.length
        ? q.map((x) => `${x.id}  ${x.status.padEnd(9)} ${x.status === "queued" ? `from ${new Date(Number(x.liveEta) * 1000).toISOString()}  ` : ""}${x.calls.map((k) => describeV2Call(k, v)).join("; ")}`).join("\n")
        : "Nothing has been queued.",
      q,
    );
  }

  if (cmd === "send") {
    const v = addr(a1, "The vault");
    const tos = flags.to ?? [];
    const amts = flags.amount ?? [];
    const tokens = flags.token ?? [];
    if (!tos.length || tos.length !== amts.length) fail("Give one --amount for each --to.");
    if (tokens.length > 1 && tokens.length !== tos.length) fail("Give one --token for each --to, or one for all of them.");
    const calls = await Promise.all(
      tos.map(async (t, i) => {
        const to = addr(t, "--to");
        const token = tokens[i] ?? tokens[0];
        if (!token) return transferCall(to, parseEther(amts[i]));
        const tk = addr(token, "--token");
        return transferCall(to, parseUnits(amts[i], await decimalsOf(tk)), tk);
      }),
    );
    const w = words();
    const g = gas();
    await confirm(`Sign ${calls.length} call${calls.length > 1 ? "s" : ""} from ${v} with its next one-time key, gas paid by ${g.address}?`);
    const r = await send({ vault: v, words: w, gas: g, calls, guard: new FileKeyGuard(), rpc });
    const receipt = await c.waitForTransactionReceipt({ hash: r.hash });
    const what = { sent: "Sent.", ran: "Inside today's allowance: sent.", queued: "Queued: it waits in public, then anyone can run it.", failed: "The call failed; nothing moved.", nothing: "Nothing to do." }[r.outcome];
    return out(`${what} Key ${r.key} is spent; key ${r.key + 1} is live.\n  ${r.hash} (${receipt.status})`, { ...r, status: receipt.status });
  }

  if (cmd === "execute") {
    const v = addr(a1, "The vault");
    if (!a2 || !isHex(a2)) fail("Give the batch id from `hashward queue`.");
    const h = await executeQueued({ vault: v, id: a2 as Hex, gas: gas(), rpc });
    const r = await c.waitForTransactionReceipt({ hash: h });
    return out(`Ran it. ${h} (${r.status})`, { hash: h, status: r.status });
  }

  if (cmd === "verify") {
    if (!a1 || !isHex(a1) || a1.length !== 66) fail("Give a transaction hash.");
    const v = await verifyTx(a1 as Hex, c);
    return out(
      [
        `${v.valid === true ? "VALID" : v.valid === false ? "INVALID" : "UNDECIDED"}  ${v.note}`,
        `  account   ${v.account} (${v.kind})`,
        `  key       ${v.key}`,
        `  digest    ${v.digest}`,
        `  rebuilt   ${v.rebuilt}`,
        `  expected  ${v.expected ?? "unavailable"}`,
      ].join("\n"),
      v,
    );
  }

  if (cmd === "inspect") {
    const a = addr(a1, "The address");
    const chain = flag("chain") ?? "robinhood";
    const r = (await (await fetch(`${API}/inspect?chain=${chain}&address=${a}`)).json()) as { verdict?: { text: string }; classical?: number; exposed?: number; postQuantum?: number; unknown?: number; error?: string };
    if (r.error) fail(r.error);
    return out(
      `${r.verdict?.text}\n  classical ${r.classical} · exposed ${r.exposed} · post-quantum ${r.postQuantum} · check by hand ${r.unknown}\n  https://www.hashward.org/inspect/${chain}/${a}`,
      r,
    );
  }

  fail(`Unknown command "${cmd}". Run hashward help.`);
}

main().then(
  () => process.exit(0),
  (e) => fail(e instanceof Error ? (e as { shortMessage?: string }).shortMessage ?? e.message.split("\n")[0] : String(e)),
);

