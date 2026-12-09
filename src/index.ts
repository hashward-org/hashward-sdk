/**
 * @hashward/sdk: Lamport one-time-key vaults and controllers on Robinhood Chain.
 *
 * Everything that touches a digest or a key is the same module the web app at www.hashward.org runs, so a
 * signature made here, in the browser or in the Foundry tests is byte-for-byte the same thing.
 *
 * Words never leave the process. The gas key only relays: no ECDSA key can move vault funds.
 */
import {
  createPublicClient, createWalletClient, decodeFunctionData, encodeFunctionData, erc20Abi as erc20, formatEther, http, keccak256, parseAbiItem, toBytes,
  type Account, type Address, type Hex, type PublicClient,
} from "viem";
import { pkh, rebuildCommitment, seedFromWords, sign, type Signature } from "./lib/lamport";
import { robinhood, vaultAbi, vaultDigest } from "./lib/vault";
import { RESULT, V2, encodeCalls, readV2Queue, readV2State, v2Digest, v2Seed, vault2Abi, type Call } from "./lib/vaultV2";
import { controllerAbi, controllerDigest, findKeyIndex, mainSeed, backupSeed } from "./lib/controller";
import { agentAbi, agentDigest, agentSeed } from "./lib/agent";

/** This package's version; a test keeps it equal to package.json. */
export const VERSION = "0.2.0";

/** Where releases are published. */
export const REPO = "hashward-org/hashward-sdk";

export * from "./lib/lamport";
export { robinhood, vaultAbi, factoryAbi as vaultFactoryAbi, vaultDigest, DOMAIN as VAULT_DOMAIN } from "./lib/vault";
export {
  V2, G, RESULT, V2_DOMAIN, WINDOW, LOCK_TIME, GRACE, MAX_GUARDIANS, SIGN_IN_PLACEHOLDER, v2Seed, encodeCalls, decodeCalls, vault2Abi, vault2FactoryAbi,
  v2Digest, v2OpId, signInHash, allowanceOf, runsNow, describeV2Call, readV2State, readV2Queue, type Call, type Config as V2Config, type V2State, type V2Queued,
} from "./lib/vaultV2";
export {
  agentAbi, agentFactoryAbi, agentDigest, agentSeed, selectorOf, setupCalls, revokeCall, revokeAllCall, readAgentAccount, ETH_SEND, AGENT_DOMAIN,
  type AgentSetup, type AgentRule, type AgentView, type AgentAccountState,
} from "./lib/agent";
export { ACTION as CONTROLLER_ACTION, controllerAbi, controllerFactoryAbi, controllerDigest, backupDigest, mainSeed, backupSeed, findKeyIndex, opId, readController,
  type ControllerState, type ControllerQueued } from "./lib/controller";

/** Hashward's contracts on Robinhood Chain mainnet (chain 4663), all verified on Sourcify. */
export const ADDRESSES = {
  vaultFactory: "0x3045e852c33708c4BEd402c7cf37672DcD561EEc",
  vault2Factory: "0x6708159f16e98a9fD15C403e77a2f5dAEE890Eb2",
  controllerFactory: "0x3BcfaF8EECB0f554A472647789Bf51fF88e19B58",
  agentFactory: "0x66142Fc50580DCD83fc3ECe2DA3B2a60B53C11BF",
  proofVault: "0x9303b0c612B71981d7C705fe18A919B1bd98a29D",
  proofVault2: "0x57c6EC5ABB676f0213549FF9a54CEDa7Ffb4A736",
} as const satisfies Record<string, Address>;

/** Blocks the factories were deployed in: history is read from here. */
export const FROM_BLOCKS = { vault: 129951445n, vault2: 132270653n, controller: 132211019n, agent: 132316751n } as const;

/** Where to read an account's history from: the factory block on mainnet, the start on any other chain. */
export const fromBlock = (chainId: number, kind: keyof typeof FROM_BLOCKS) => (chainId === robinhood.id ? FROM_BLOCKS[kind] : 0n);

/** Runtime code hashes: an address is a Hashward account only if its code hashes to one of these. */
export const CODEHASH = {
  vault: "0xc738fb9761497c61983d92a3f2acd9658d83094907537e7473c1478be10b76ed",
  vault2: "0xa24035af042888962e7425170965cedd9f234e3dd3074d1c70cfa8031afb8a9d",
  controller: "0x0222ea14ff587b5dff2c878d34066740fe00c825ef483bbcf961d9fdb46cac03",
  agent: "0x28ab4b9702dd6dcd15bd350a5b0b12663abcf602ea892b4e8f87931236d94c4f",
} as const;

export const API = "https://www.hashward.org/api";
export const RPC = "https://rpc.mainnet.chain.robinhood.com";

/** Which seed signs for what. The same 24 words give unrelated keys in each, so no key is ever shared. */
export const seeds = {
  vault: (words: string) => seedFromWords(words),
  vault2: (words: string) => v2Seed(seedFromWords(words)),
  controllerMain: (words: string) => mainSeed(seedFromWords(words)),
  controllerBackup: (words: string) => backupSeed(seedFromWords(words)),
  agentOwner: (words: string) => agentSeed(seedFromWords(words)),
};

export function publicClient(rpc = RPC): PublicClient {
  return createPublicClient({ chain: robinhood, transport: http(rpc, { timeout: 20_000, retryCount: 2 }) }) as PublicClient;
}

export type Kind = "vault" | "vault2" | "controller" | "agent" | "none";

/** What a Hashward address is, by its exact runtime code. Never trusts a name or an interface probe. */
export async function detect(address: Address, c: PublicClient = publicClient()): Promise<Kind> {
  const code = await c.getCode({ address });
  if (!code || code === "0x") return "none";
  const h = keccak256(code);
  return h === CODEHASH.vault ? "vault" : h === CODEHASH.vault2 ? "vault2" : h === CODEHASH.controller ? "controller" : h === CODEHASH.agent ? "agent" : "none";
}

/* ------------------------------------------------------------------ one key, one message */

/**
 * A one-time key must never sign two different messages. A guard remembers what each key signed and refuses a
 * different digest for the same key; re-sending the same one is fine. The CLI keeps it in ~/.hashward.
 */
export interface KeyGuard {
  claim(id: string, digest: Hex): void | Promise<void>;
}

export class MemoryKeyGuard implements KeyGuard {
  private seen = new Map<string, Hex>();
  claim(id: string, digest: Hex) {
    const prev = this.seen.get(id);
    if (prev && prev !== digest) throw new Error(`One-time key ${id} already signed a different message. Signing a second one would weaken it.`);
    this.seen.set(id, digest);
  }
}

/* ------------------------------------------------------------------ send */

export type SendOptions = {
  vault: Address;
  words: string;
  /** the wallet that relays and pays gas; it gets no rights over the vault */
  gas: Account;
  /** for a v1 vault, exactly one call; for a v2 vault, a batch that runs all or nothing */
  calls: Call[];
  guard: KeyGuard;
  rpc?: string;
  /** a fresh one per v2 batch so the same batch can be queued again later */
  salt?: Hex;
};

export type SendResult = { hash: Hex; kind: "vault" | "vault2"; key: number; outcome: "sent" | "ran" | "queued" | "failed" | "nothing" };

/** Sign with the vault's live one-time key, check the digest against the chain, simulate, then relay. */
export async function send(o: SendOptions): Promise<SendResult> {
  const c = publicClient(o.rpc);
  const w = createWalletClient({ account: o.gas, chain: { ...robinhood, id: await c.getChainId() }, transport: http(o.rpc ?? RPC) });
  const kind = await detect(o.vault, c);
  const chainId = await c.getChainId();

  if (kind === "vault") {
    if (o.calls.length !== 1) throw new Error("A v1 vault runs one call per signature.");
    const [{ to, value, data }] = o.calls;
    const seed = seeds.vault(o.words);
    const [cur, nonce] = await Promise.all([
      c.readContract({ address: o.vault, abi: vaultAbi, functionName: "pkh" }),
      c.readContract({ address: o.vault, abi: vaultAbi, functionName: "nonce" }),
    ]);
    const n = findKeyIndex(seed, cur, Number(nonce));
    if (n === null) throw new Error("These words don't control this vault.");
    const next = pkh(seed, n + 1);
    const m = vaultDigest(chainId, o.vault, nonce, to, value, data, next);
    if (m !== (await c.readContract({ address: o.vault, abi: vaultAbi, functionName: "digest", args: [to, value, data, next] })))
      throw new Error("The vault computed a different message. Nothing was signed.");
    await o.guard.claim(`${chainId}:${o.vault.toLowerCase()}:v1:${n}`, m);
    const args = [to, value, data, next, sign(seed, n, m) as never] as const;
    await c.simulateContract({ address: o.vault, abi: vaultAbi, functionName: "execute", args, account: o.gas });
    const hash = await w.writeContract({ address: o.vault, abi: vaultAbi, functionName: "execute", args });
    return { hash, kind, key: n, outcome: "sent" };
  }

  if (kind === "vault2") {
    const seed = seeds.vault2(o.words);
    const st = await readV2State(c, o.vault, fromBlock(chainId, "vault2"));
    const n = findKeyIndex(seed, st.pkh, Number(st.nonce)) ?? findKeyIndex(seed, st.pkh, 0);
    if (n === null) throw new Error("These words don't control this vault.");
    const data = encodeCalls(o.calls);
    const salt = o.salt ?? keccak256(`0x${Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex")}`);
    const next = pkh(seed, n + 1);
    const m = v2Digest(chainId, o.vault, st.nonce, V2.CALL, data, salt, next);
    if (m !== (await c.readContract({ address: o.vault, abi: vault2Abi, functionName: "digest", args: [V2.CALL, data, salt, next] })))
      throw new Error("The vault computed a different message. Nothing was signed.");
    await o.guard.claim(`${chainId}:${o.vault.toLowerCase()}:v2:${n}`, m);
    const args = [V2.CALL, data, salt, next, sign(seed, n, m) as never] as const;
    const { result } = await c.simulateContract({ address: o.vault, abi: vault2Abi, functionName: "act", args, account: o.gas });
    const hash = await w.writeContract({ address: o.vault, abi: vault2Abi, functionName: "act", args });
    const outcome = result === RESULT.RAN ? "ran" : result === RESULT.QUEUED ? "queued" : result === RESULT.FAILED ? "failed" : "nothing";
    return { hash, kind, key: n, outcome };
  }

  throw new Error("That address isn't a Hashward vault (its code matches neither v1 nor v2).");
}

/** An ETH send, or an ERC-20 transfer when `token` is given (amount in the token's smallest unit). */
export function transferCall(to: Address, amount: bigint, token?: Address): Call {
  return token ? { to: token, value: 0n, data: encodeFunctionData({ abi: erc20, functionName: "transfer", args: [to, amount] }) } : { to, value: amount, data: "0x" };
}

/** Run a v2 batch whose public wait is over. Anyone may; the signature was the authorisation. */
export async function executeQueued(o: { vault: Address; id: Hex; gas: Account; rpc?: string }): Promise<Hex> {
  const c = publicClient(o.rpc);
  const q = (await readV2Queue(c, o.vault, fromBlock(await c.getChainId(), "vault2"))).find((x) => x.id.toLowerCase() === o.id.toLowerCase());
  if (!q) throw new Error("No queued batch with that id.");
  if (q.status !== "ready") throw new Error(`That batch is ${q.status}${q.status === "queued" ? ` until ${new Date(Number(q.liveEta) * 1000).toISOString()}` : ""}.`);
  const w = createWalletClient({ account: o.gas, chain: { ...robinhood, id: await c.getChainId() }, transport: http(o.rpc ?? RPC) });
  await c.simulateContract({ address: o.vault, abi: vault2Abi, functionName: "execute", args: [q.data, q.salt], account: o.gas });
  return w.writeContract({ address: o.vault, abi: vault2Abi, functionName: "execute", args: [q.data, q.salt] });
}

/* ------------------------------------------------------------------ agents */

/**
 * For the agent's own code: one call through an agent account, signed with the agent's ordinary key. It is
 * simulated first, so a call outside the agent's rules fails here with the contract's reason and costs nothing.
 */
export async function agentCall(o: { account: Address; agent: Account; target: Address; value?: bigint; data?: Hex; rpc?: string }): Promise<Hex> {
  const c = publicClient(o.rpc);
  const w = createWalletClient({ account: o.agent, chain: { ...robinhood, id: await c.getChainId() }, transport: http(o.rpc ?? RPC) });
  const args = [o.target, o.value ?? 0n, o.data ?? "0x"] as const;
  await c.simulateContract({ address: o.account, abi: agentAbi, functionName: "agentCall", args, account: o.agent });
  return w.writeContract({ address: o.account, abi: agentAbi, functionName: "agentCall", args });
}

/* ------------------------------------------------------------------ verify */

export type Verdict = {
  tx: Hex;
  account: Address;
  kind: Kind;
  key: number;
  digest: Hex;
  /** the commitment the signature rebuilds, and the one the account held just before the transaction */
  rebuilt: Hex;
  expected: Hex | null;
  valid: boolean | null;
  /** a reverted transaction still published its signature without spending the key */
  reverted: boolean;
  note: string;
};

/**
 * Check the Lamport signature in any Hashward transaction, from the chain alone: decode it, recompute the digest,
 * rebuild the key commitment from the 512 revealed values, and compare it with the account's key just before.
 */
export async function verifyTx(hash: Hex, c: PublicClient = publicClient()): Promise<Verdict> {
  const [tx, r] = await Promise.all([c.getTransaction({ hash }), c.getTransactionReceipt({ hash })]);
  if (!tx.to) throw new Error("A contract creation carries no Lamport signature.");
  const account = tx.to;
  const kind = await detect(account, c);
  if (kind === "none") throw new Error("The transaction isn't sent to a Hashward vault or controller.");
  const chainId = await c.getChainId();
  const abi = (kind === "vault" ? vaultAbi : kind === "vault2" ? vault2Abi : kind === "agent" ? agentAbi : controllerAbi) as readonly unknown[];
  const state = async <T,>(fn: string, blockNumber?: bigint) =>
    (await c.readContract({ address: account, abi: abi as never, functionName: fn as never, blockNumber }).catch(() => null)) as T | null;

  // which key signed: the transaction's own log says, else the state just before, else (a reverted one) the live key
  const own = r.logs.find((l) => l.address.toLowerCase() === account.toLowerCase() && l.topics[0] === SPENT_TOPIC[kind]);
  const nonce = own?.topics[1] ? BigInt(own.topics[1]) : ((await state<bigint>("nonce", r.blockNumber - 1n)) ?? (await state<bigint>("nonce")) ?? 0n);

  let digest: Hex, sig: Signature;
  if (kind === "vault") {
    const { functionName, args } = decodeFunctionData({ abi: vaultAbi, data: tx.input });
    if (functionName !== "execute") throw new Error(`${functionName} carries no signature.`);
    const [to, value, data, next, s] = args as unknown as [Address, bigint, Hex, Hex, Signature];
    digest = vaultDigest(chainId, account, nonce, to, value, data, next);
    sig = s;
  } else if (kind === "vault2") {
    const { functionName, args } = decodeFunctionData({ abi: vault2Abi, data: tx.input });
    if (functionName !== "act") throw new Error(`${functionName} carries no signature.`);
    const [action, data, arg, next, s] = args as unknown as [number, Hex, Hex, Hex, Signature];
    digest = v2Digest(chainId, account, nonce, action, data, arg, next);
    sig = s;
  } else if (kind === "agent") {
    const { functionName, args } = decodeFunctionData({ abi: agentAbi, data: tx.input });
    if (functionName !== "act") throw new Error(`${functionName} is not an owner action (agent calls carry no Lamport signature).`);
    const [data, next, s] = args as unknown as [Hex, Hex, Signature];
    digest = agentDigest(chainId, account, nonce, data, next);
    sig = s;
  } else {
    const { functionName, args } = decodeFunctionData({ abi: controllerAbi, data: tx.input });
    if (functionName !== "act") throw new Error(`${functionName} is not a main-key action.`);
    const [action, target, value, data, arg, next, s] = args as unknown as [number, Address, bigint, Hex, Hex, Hex, Signature];
    digest = controllerDigest(chainId, account, nonce, action, target, value, data, arg, next);
    sig = s;
  }

  // the key it had to match: state at the block before, else rebuilt from the chain's own history
  const expected = (await state<Hex>("pkh", r.blockNumber - 1n)) ?? (await commitmentFromLogs(c, kind, account, nonce, r.blockNumber));
  const rebuilt = rebuildCommitment(digest, sig);
  const valid = expected ? rebuilt === expected : null;
  const reverted = r.status !== "success";
  return {
    tx: hash, account, kind, key: Number(nonce), digest, rebuilt, expected, valid, reverted,
    note:
      valid === null
        ? "Couldn't read the key the account held before this transaction; try an archive RPC with --rpc."
        : valid
          ? reverted
            ? "Valid signature, but the transaction reverted: the key was revealed without being spent. Never sign a different message with it."
            : "Valid: the 512 revealed values rebuild exactly the key the account held."
          : "Invalid: the signature does not rebuild the account's key.",
  };
}

/** topic of the event each contract emits when a one-time key is spent (its nonce is the first indexed topic) */
const SPENT_TOPIC: Record<Exclude<Kind, "none">, Hex> = {
  vault: keccak256(toBytes("Executed(uint256,address,uint256,bool,bytes32)")),
  vault2: keccak256(toBytes("Acted(uint256,uint8,uint8,bytes32)")),
  controller: keccak256(toBytes("Acted(uint256,uint8,bool,bytes32)")),
  agent: keccak256(toBytes("Acted(uint256,bool,bytes32)")),
};

/**
 * Key n's commitment from events alone: key 0 is in the factory's creation event; key n is the next key the
 * action signed by key n - 1 committed to. Returns null after a recovery replaced the key (state read needed).
 */
async function commitmentFromLogs(c: PublicClient, kind: Kind, account: Address, n: bigint, before: bigint): Promise<Hex | null> {
  try {
    if (n === 0n) {
      const [factory, event, fromBlock] =
        kind === "vault"
          ? [ADDRESSES.vaultFactory, parseAbiItem("event VaultCreated(address indexed vault, bytes32 indexed pkh0)"), FROM_BLOCKS.vault]
          : kind === "vault2"
            ? [ADDRESSES.vault2Factory, parseAbiItem("event VaultCreated(address indexed vault, bytes32 indexed pkh0, (uint256 delay, uint256 recoveryDelay, address[] guardians, uint256 threshold, uint256 ethPerDay) cfg)"), FROM_BLOCKS.vault2]
            : kind === "agent"
              ? [ADDRESSES.agentFactory, parseAbiItem("event AccountCreated(address indexed account, bytes32 indexed pkh0)"), FROM_BLOCKS.agent]
              : [ADDRESSES.controllerFactory, parseAbiItem("event ControllerCreated(address indexed controller, bytes32 indexed pkh0, bytes32 backupPkh0, uint256 delay, uint256 recoveryDelay)"), FROM_BLOCKS.controller];
      const logs = (await c.getLogs({ address: factory, event: event as never, fromBlock: (await c.getChainId()) === robinhood.id ? fromBlock : 0n, toBlock: before })) as unknown as { topics: Hex[] }[];
      const hit = logs.find((l) => `0x${(l.topics[1] ?? "").slice(26)}`.toLowerCase() === account.toLowerCase());
      return (hit?.topics[2] as Hex | undefined) ?? null;
    }
    if (kind === "none") return null;
    const topic0 = SPENT_TOPIC[kind];
    const chainId = await c.getChainId();
    const logs = await c.getLogs({ address: account, fromBlock: fromBlock(chainId, kind), toBlock: before } as never);
    const prev = (logs as { topics: Hex[]; data: Hex }[]).filter((l) => l.topics[0] === topic0 && BigInt(l.topics[1]) === n - 1n).pop();
    if (!prev) return null;
    // nextPkh is the last 32-byte word of the event data in all three contracts
    return `0x${prev.data.slice(-64)}` as Hex;
  } catch {
    return null;
  }
}

/* ------------------------------------------------------------------ read API */

/** Who controls any contract on seven networks, followed to the keys at the end. Calls www.hashward.org. */
export async function inspect(address: Address, chain = "robinhood"): Promise<unknown> {
  const r = await fetch(`${API}/inspect?chain=${encodeURIComponent(chain)}&address=${address}`);
  return r.json();
}

/** A Hashward account's state, signed actions and queue, as the public API serves them. */
export async function account(address: Address): Promise<unknown> {
  return (await fetch(`${API}/account?address=${address}`)).json();
}

export const fmtEth = (v: bigint) => `${formatEther(v)} ETH`;
