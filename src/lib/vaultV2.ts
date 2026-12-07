/** Hashward Vault v2: ABIs, digests, batches and reads, mirrored from contracts/src/HashwardVaultV2.sol. */
import {
  concat, decodeAbiParameters, decodeFunctionData, encodeAbiParameters, formatEther, formatUnits, hashMessage, keccak256, parseAbi, parseAbiItem, toHex,
  type Address, type Hex, type PublicClient,
} from "viem";

export const VAULT2_FACTORY = "0x6708159f16e98a9fD15C403e77a2f5dAEE890Eb2" as Address;
export const VAULT2_FROM_BLOCK = 132270653n;
export const V2_DOMAIN = keccak256(toHex("HASHWARD_VAULT_V2"));

export const V2 = { CALL: 1, CANCEL: 2, CANCEL_ALL: 3, CANCEL_RECOVERY: 4, SIGN_MESSAGE: 5 } as const;
export const G = { CANCEL: 1, LOCK: 2, RECOVER: 3 } as const;
export const RESULT = { NONE: 0, RAN: 1, QUEUED: 2, FAILED: 3, DONE: 4 } as const;
export const WINDOW = 86400;
export const LOCK_TIME = 7 * 86400;
export const GRACE = 14 * 86400;
export const MAX_GUARDIANS = 8;
const TRANSFER = "0xa9059cbb";

/**
 * v2 keys come from the same 24 words as a v1 vault, run through a domain tag first: a v1 owner keeps
 * their words, and no one-time key is ever used by both vaults.
 */
export const v2Seed = (wordsSeed: Hex): Hex => keccak256(concat([wordsSeed, toHex("HASHWARD_VAULT_V2")]));

export type Call = { to: Address; value: bigint; data: Hex };
export type Config = { delay: bigint; recoveryDelay: bigint; guardians: Address[]; threshold: bigint; ethPerDay: bigint };

const CALLS = [{ type: "tuple[]", components: [{ name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" }] }] as const;
export const encodeCalls = (calls: Call[]): Hex => encodeAbiParameters(CALLS, [calls]);
export const decodeCalls = (data: Hex): Call[] => [...decodeAbiParameters(CALLS, data)[0]].map((c) => ({ to: c.to, value: c.value, data: c.data }));

export const vault2FactoryAbi = parseAbi([
  "struct Config { uint256 delay; uint256 recoveryDelay; address[] guardians; uint256 threshold; uint256 ethPerDay; }",
  "function cap() view returns (uint256)",
  "function create(bytes32 pkh0, Config cfg) payable returns (address)",
  "function vaultAddress(bytes32 pkh0, Config cfg) view returns (address)",
  "event VaultCreated(address indexed vault, bytes32 indexed pkh0, Config cfg)",
]);

export const vault2Abi = parseAbi([
  "function pkh() view returns (bytes32)",
  "function nonce() view returns (uint256)",
  "function cap() view returns (uint256)",
  "function delay() view returns (uint256)",
  "function recoveryDelay() view returns (uint256)",
  "function epoch() view returns (uint256)",
  "function lockedUntil() view returns (uint256)",
  "function threshold() view returns (uint256)",
  "function guardianEpoch() view returns (uint256)",
  "function guardians() view returns (address[])",
  "function isGuardian(address) view returns (bool)",
  "function recovery() view returns (bytes32 newPkh, uint64 eta)",
  "function limits(address) view returns (uint128 perDay, uint128 spent, uint64 windowStart)",
  "function available(address asset) view returns (uint256)",
  "function etaOf(bytes32 id) view returns (uint256)",
  "function signedHashes(bytes32) view returns (bool)",
  "function supportOf(bytes32) view returns (uint256)",
  "function supported(bytes32, address) view returns (bool)",
  "function proposalId(uint8 kind, bytes32 arg) view returns (bytes32)",
  "function personalHash(bytes message) pure returns (bytes32)",
  "function isValidSignature(bytes32 hash, bytes sig) view returns (bytes4)",
  "function digest(uint8 action, bytes data, bytes32 arg, bytes32 nextPkh) view returns (bytes32)",
  "function opId(bytes data, bytes32 salt) pure returns (bytes32)",
  "function act(uint8 action, bytes data, bytes32 arg, bytes32 nextPkh, bytes32[2][256] sig) returns (uint8 result)",
  "function execute(bytes data, bytes32 salt)",
  "function propose(uint8 kind, bytes32 arg) returns (bool passed)",
  "function finishRecovery()",
  "function setLimit(address asset, uint256 perDay)",
  "function setDelay(uint256 d)",
  "function setRecoveryDelay(uint256 d)",
  "function setGuardians(address[] g, uint256 t)",
  "function approveHash(bytes32 h, bool approved)",
  "error OverCap(uint256 balance, uint256 cap)",
  "error BadSignature()",
  "error BadNextKey()",
  "error BadDelay()",
  "error BadGuardians()",
  "error BadLimit()",
  "error NotInstant()",
  "error NotReady()",
  "error Expired()",
  "error NotQueued()",
  "error OnlySelf()",
  "error NotGuardian()",
  "error AlreadySupported()",
  "error CallFailed(uint256 index, bytes ret)",
  "error OutOfGas()",
]);

export const ev2 = {
  deposited: parseAbiItem("event Deposited(address indexed from, uint256 amount, uint256 balance)"),
  acted: parseAbiItem("event Acted(uint256 indexed nonce, uint8 indexed action, uint8 result, bytes32 nextPkh)"),
  ran: parseAbiItem("event Ran(bytes32 indexed id)"),
  runFailed: parseAbiItem("event RunFailed(bytes32 indexed id, bytes reason)"),
  scheduled: parseAbiItem("event Scheduled(bytes32 indexed id, bytes data, bytes32 salt, uint256 eta)"),
  cancelled: parseAbiItem("event Cancelled(bytes32 indexed id)"),
  executed: parseAbiItem("event Executed(bytes32 indexed id)"),
  messageSigned: parseAbiItem("event MessageSigned(bytes32 indexed hash)"),
  supported: parseAbiItem("event Supported(address indexed guardian, uint8 indexed kind, bytes32 arg, uint256 support)"),
  limitChanged: parseAbiItem("event LimitChanged(address indexed asset, uint256 perDay)"),
};

/** HashwardVaultV2.digest(), computed locally and checked against the chain before signing. */
export function v2Digest(chainId: number, vault: Address, nonce: bigint, action: number, data: Hex, arg: Hex, nextPkh: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "uint8" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }],
      [V2_DOMAIN, BigInt(chainId), vault, nonce, action, keccak256(data), arg, nextPkh],
    ),
  );
}

export const v2OpId = (data: Hex, salt: Hex): Hex => keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [keccak256(data), salt]));

/** The EIP-191 hash a plain-text sign-in message is checked against (what `personal_sign` signs). */
export const signInHash = (message: string): Hex => hashMessage(message);
/**
 * What to hand an app as "the signature". The vault ignores the bytes and answers ERC-1271 from its on-chain
 * record, but common verifiers (viem's ERC-6492 validator, among others) refuse an empty signature, so give them
 * the 65 bytes an ordinary wallet would.
 */
export const SIGN_IN_PLACEHOLDER = `0x${"00".repeat(65)}` as Hex;

/**
 * Which daily allowance a call would draw on, mirroring the contract: a plain ETH send draws on ETH, an
 * ERC-20 `transfer` on that token; anything else always waits. null = always waits.
 */
export function allowanceOf(c: Call, vault: Address): { asset: Address; amount: bigint } | null {
  if (c.to.toLowerCase() === vault.toLowerCase()) return null;
  if (c.data === "0x") return { asset: "0x0000000000000000000000000000000000000000", amount: c.value };
  if (c.value === 0n && c.data.length === 2 + 68 * 2 && c.data.slice(0, 10).toLowerCase() === TRANSFER) return { asset: c.to, amount: BigInt(`0x${c.data.slice(74)}`) };
  return null;
}

/** Would this batch run now, given what's left of today's allowances? Mirrors runNow(). */
export function runsNow(calls: Call[], vault: Address, left: Record<string, bigint>, locked: boolean): boolean {
  if (locked || calls.length === 0) return false;
  const need: Record<string, bigint> = {};
  for (const c of calls) {
    const a = allowanceOf(c, vault);
    if (!a) return false;
    const k = a.asset.toLowerCase();
    need[k] = (need[k] ?? 0n) + a.amount;
  }
  return Object.entries(need).every(([k, v]) => (left[k] ?? 0n) > 0n && v <= left[k]);
}

/* ------------------------------------------------------------------ reads */

export type V2State = {
  pkh: Hex; nonce: bigint; cap: bigint; delay: bigint; recoveryDelay: bigint; epoch: bigint; lockedUntil: bigint;
  threshold: bigint; guardians: Address[]; guardianEpoch: bigint; recovery: { newPkh: Hex; eta: bigint }; balance: bigint;
  /** per asset (lowercase; 0x0…0 = ETH): daily limit and what's left now */
  limits: Record<string, { perDay: bigint; left: bigint }>;
};

export async function readV2State(c: PublicClient, a: Address, fromBlock = VAULT2_FROM_BLOCK): Promise<V2State> {
  const r = <T,>(functionName: string, args: unknown[] = []) => c.readContract({ address: a, abi: vault2Abi, functionName: functionName as never, args: args as never }) as Promise<T>;
  const [pkh, nonce, cap, delay, recoveryDelay, epoch, lockedUntil, threshold, guardians, guardianEpoch, rec, balance, logs] = await Promise.all([
    r<Hex>("pkh"), r<bigint>("nonce"), r<bigint>("cap"), r<bigint>("delay"), r<bigint>("recoveryDelay"), r<bigint>("epoch"), r<bigint>("lockedUntil"),
    r<bigint>("threshold"), r<Address[]>("guardians"), r<bigint>("guardianEpoch"), r<[Hex, bigint]>("recovery"), c.getBalance({ address: a }),
    c.getLogs({ address: a, event: ev2.limitChanged, fromBlock }),
  ]);
  const assets = new Set<string>(["0x0000000000000000000000000000000000000000", ...logs.map((l) => l.args.asset!.toLowerCase())]);
  const limits: V2State["limits"] = {};
  await Promise.all(
    [...assets].map(async (asset) => {
      const [[perDay], left] = await Promise.all([r<[bigint, bigint, bigint]>("limits", [asset]), r<bigint>("available", [asset])]);
      if (perDay > 0n || asset === "0x0000000000000000000000000000000000000000") limits[asset] = { perDay, left };
    }),
  );
  return {
    pkh, nonce, cap, delay, recoveryDelay, epoch, lockedUntil, threshold, guardians: [...guardians], guardianEpoch,
    recovery: { newPkh: rec[0], eta: BigInt(rec[1]) }, balance, limits,
  };
}

export type V2Queued = {
  id: Hex; calls: Call[]; data: Hex; salt: Hex; eta: bigint; liveEta: bigint;
  status: "queued" | "ready" | "expired" | "executed" | "cancelled"; scheduledTx: Hex; doneTx?: Hex;
};

export async function readV2Queue(c: PublicClient, a: Address, fromBlock = VAULT2_FROM_BLOCK): Promise<V2Queued[]> {
  const [sch, exe, can, now] = await Promise.all([
    c.getLogs({ address: a, event: ev2.scheduled, fromBlock }),
    c.getLogs({ address: a, event: ev2.executed, fromBlock }),
    c.getLogs({ address: a, event: ev2.cancelled, fromBlock }),
    c.getBlock().then((b) => b.timestamp),
  ]);
  const out = await Promise.all(
    sch.map(async (l) => {
      const id = l.args.id!;
      const liveEta = await c.readContract({ address: a, abi: vault2Abi, functionName: "etaOf", args: [id] });
      const done = exe.find((x) => x.args.id === id && x.blockNumber >= l.blockNumber);
      const cancelled = can.find((x) => x.args.id === id && x.blockNumber >= l.blockNumber);
      let calls: Call[] = [];
      try {
        calls = decodeCalls(l.args.data!);
      } catch {
        /* not a batch */
      }
      const status: V2Queued["status"] = done ? "executed" : liveEta === 0n ? "cancelled" : now > liveEta + BigInt(GRACE) ? "expired" : now >= liveEta ? "ready" : "queued";
      return { id, calls, data: l.args.data!, salt: l.args.salt!, eta: l.args.eta!, liveEta, status, scheduledTx: l.transactionHash, doneTx: done?.transactionHash ?? cancelled?.transactionHash };
    }),
  );
  return out.reverse();
}

/* ------------------------------------------------------------------ words for people */

const SELF_FNS = parseAbi([
  "function setLimit(address asset, uint256 perDay)",
  "function setDelay(uint256 d)",
  "function setRecoveryDelay(uint256 d)",
  "function setGuardians(address[] g, uint256 t)",
  "function approveHash(bytes32 h, bool approved)",
  "function transfer(address to, uint256 amount)",
  "function approve(address spender, uint256 amount)",
]);

const sh = (a: string) => `${a.slice(0, 6)}…${a.slice(-4)}`;

/** One call in plain words: "Send 0.1 ETH to 0x12…ab", "Set the daily limit of 0x… to 50". */
export function describeV2Call(c: Call, vault: Address, tokens: Record<string, { symbol: string; decimals: number }> = {}): string {
  const tok = tokens[c.to.toLowerCase()];
  const amt = (v: bigint) => (tok ? `${formatUnits(v, tok.decimals)} ${tok.symbol}` : `${v.toString()} units of ${sh(c.to)}`);
  if (c.data === "0x") return `Send ${formatEther(c.value)} ETH to ${sh(c.to)}`;
  try {
    const { functionName, args: a } = decodeFunctionData({ abi: SELF_FNS, data: c.data });
    const args = a as readonly unknown[];
    const self = c.to.toLowerCase() === vault.toLowerCase();
    if (functionName === "transfer") return `Send ${amt(args[1] as bigint)} to ${sh(args[0] as string)}`;
    if (functionName === "approve") return `Let ${sh(args[0] as string)} spend ${amt(args[1] as bigint)}`;
    if (self && functionName === "setLimit") {
      const asset = (args[0] as string).toLowerCase();
      const t = tokens[asset];
      const v = args[1] as bigint;
      const what = asset === "0x0000000000000000000000000000000000000000" ? "ETH" : t ? t.symbol : sh(asset);
      const n = asset === "0x0000000000000000000000000000000000000000" ? formatEther(v) : t ? formatUnits(v, t.decimals) : v.toString();
      return v === 0n ? `Remove the instant allowance for ${what}` : `Set the daily instant allowance for ${what} to ${n}`;
    }
    if (self && functionName === "setDelay") return `Change the wait on large moves to ${Number(args[0]) / 3600} h`;
    if (self && functionName === "setRecoveryDelay") return `Change the recovery delay to ${Number(args[0]) / 3600} h`;
    if (self && functionName === "setGuardians") {
      const g = args[0] as string[];
      return g.length ? `Set guardians to ${g.map(sh).join(", ")}, ${args[1]} needed` : "Remove every guardian";
    }
    if (self && functionName === "approveHash") return `${args[1] ? "Approve" : "Withdraw"} signature ${(args[0] as string).slice(0, 10)}…`;
  } catch {
    /* fall through */
  }
  return `Call ${c.data.slice(0, 10)} on ${sh(c.to)}${c.value > 0n ? ` with ${formatEther(c.value)} ETH` : ""}`;
}
