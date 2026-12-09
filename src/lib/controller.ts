/** Hashward Controller: ABIs, digests and key handling, mirrored from contracts/src/HashwardController.sol. */
import { concat, encodeAbiParameters, keccak256, parseAbiItem, toHex, type Address, type Hex, type PublicClient } from "viem";
import { pkh } from "./lamport";

export const CONTROLLER_FACTORY = "0x3BcfaF8EECB0f554A472647789Bf51fF88e19B58" as Address;
export const CONTROLLER_FROM_BLOCK = 132211019n;
export const CTRL_DOMAIN = keccak256(toHex("HASHWARD_CONTROLLER_V1"));

export const ACTION = { SCHEDULE: 1, CANCEL: 2, CANCEL_ALL: 3, CANCEL_RECOVERY: 4, RECOVER: 5 } as const;
export const GRACE = 14 * 24 * 3600;

/**
 * Controller keys never share a seed with a vault: the words are run through a domain tag first, so even if
 * someone reuses vault words here, no one-time key is ever used by two contracts.
 */
export const mainSeed = (wordsSeed: Hex): Hex => keccak256(concat([wordsSeed, toHex("HASHWARD_CONTROLLER_MAIN")]));
export const backupSeed = (wordsSeed: Hex): Hex => keccak256(concat([wordsSeed, toHex("HASHWARD_CONTROLLER_BACKUP")]));

/** Which key index of a seed matches a live commitment (after a recovery the index restarts at 0). */
export function findKeyIndex(seed: Hex, commitment: Hex, guess: number, span = 64): number | null {
  const tried = new Set<number>();
  for (let d = 0; d <= span; d++) {
    for (const n of [guess + d, guess - d]) {
      if (n < 0 || tried.has(n)) continue;
      tried.add(n);
      if (pkh(seed, n) === commitment) return n;
    }
  }
  return null;
}

export const controllerFactoryAbi = [
  {
    type: "function", name: "create", stateMutability: "nonpayable",
    inputs: [{ name: "pkh0", type: "bytes32" }, { name: "backupPkh0", type: "bytes32" }, { name: "delay", type: "uint256" }, { name: "recoveryDelay", type: "uint256" }],
    outputs: [{ type: "address" }],
  },
  {
    type: "function", name: "controllerAddress", stateMutability: "view",
    inputs: [{ name: "pkh0", type: "bytes32" }, { name: "backupPkh0", type: "bytes32" }, { name: "delay", type: "uint256" }, { name: "recoveryDelay", type: "uint256" }],
    outputs: [{ type: "address" }],
  },
] as const;

const sig = { name: "sig", type: "bytes32[2][256]" } as const;
export const controllerAbi = [
  ...(["pkh", "backupPkh"] as const).map((name) => ({ type: "function", name, stateMutability: "view", inputs: [], outputs: [{ type: "bytes32" }] }) as const),
  ...(["nonce", "backupNonce", "delay", "recoveryDelay", "epoch"] as const).map(
    (name) => ({ type: "function", name, stateMutability: "view", inputs: [], outputs: [{ type: "uint256" }] }) as const,
  ),
  { type: "function", name: "recovery", stateMutability: "view", inputs: [], outputs: [{ name: "newPkh", type: "bytes32" }, { name: "eta", type: "uint64" }] },
  { type: "function", name: "etaOf", stateMutability: "view", inputs: [{ name: "id", type: "bytes32" }], outputs: [{ type: "uint256" }] },
  {
    type: "function", name: "digest", stateMutability: "view",
    inputs: [
      { name: "action", type: "uint8" }, { name: "target", type: "address" }, { name: "value", type: "uint256" },
      { name: "data", type: "bytes" }, { name: "arg", type: "bytes32" }, { name: "nextPkh", type: "bytes32" },
    ],
    outputs: [{ type: "bytes32" }],
  },
  {
    type: "function", name: "act", stateMutability: "nonpayable",
    inputs: [
      { name: "action", type: "uint8" }, { name: "target", type: "address" }, { name: "value", type: "uint256" },
      { name: "data", type: "bytes" }, { name: "arg", type: "bytes32" }, { name: "nextPkh", type: "bytes32" }, sig,
    ],
    outputs: [{ name: "ok", type: "bool" }],
  },
  {
    type: "function", name: "execute", stateMutability: "payable",
    inputs: [{ name: "target", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" }, { name: "salt", type: "bytes32" }],
    outputs: [{ type: "bytes" }],
  },
  {
    type: "function", name: "backupDigest", stateMutability: "view",
    inputs: [{ name: "newPkh", type: "bytes32" }, { name: "nextBackupPkh", type: "bytes32" }], outputs: [{ type: "bytes32" }],
  },
  {
    type: "function", name: "startRecovery", stateMutability: "nonpayable",
    inputs: [{ name: "newPkh", type: "bytes32" }, { name: "nextBackupPkh", type: "bytes32" }, sig], outputs: [],
  },
  { type: "function", name: "finishRecovery", stateMutability: "nonpayable", inputs: [], outputs: [] },
  { type: "function", name: "setDelay", stateMutability: "nonpayable", inputs: [{ name: "d", type: "uint256" }], outputs: [] },
  { type: "function", name: "setRecoveryDelay", stateMutability: "nonpayable", inputs: [{ name: "d", type: "uint256" }], outputs: [] },
  { type: "function", name: "setBackup", stateMutability: "nonpayable", inputs: [{ name: "newBackupPkh", type: "bytes32" }], outputs: [] },
  { type: "error", name: "BadSignature", inputs: [] },
  { type: "error", name: "BadNextKey", inputs: [] },
  { type: "error", name: "BadDelay", inputs: [] },
  { type: "error", name: "NotReady", inputs: [] },
  { type: "error", name: "Expired", inputs: [] },
  { type: "error", name: "NotQueued", inputs: [] },
  { type: "error", name: "OnlySelf", inputs: [] },
  { type: "error", name: "CallFailed", inputs: [{ name: "ret", type: "bytes" }] },
] as const;

export const ev = {
  created: parseAbiItem("event ControllerCreated(address indexed controller, bytes32 indexed pkh0, bytes32 backupPkh0, uint256 delay, uint256 recoveryDelay)"),
  acted: parseAbiItem("event Acted(uint256 indexed nonce, uint8 indexed action, bool ok, bytes32 nextPkh)"),
  scheduled: parseAbiItem("event Scheduled(bytes32 indexed id, address indexed target, uint256 value, bytes data, bytes32 salt, uint256 eta)"),
  cancelled: parseAbiItem("event Cancelled(bytes32 indexed id)"),
  cancelledAll: parseAbiItem("event CancelledAll(uint256 epoch)"),
  executed: parseAbiItem("event Executed(bytes32 indexed id, address indexed target, uint256 value, bytes data)"),
  recoveryStarted: parseAbiItem("event RecoveryStarted(bytes32 newPkh, uint256 eta, uint256 backupNonce)"),
  recoveryCancelled: parseAbiItem("event RecoveryCancelled()"),
  recoveryFinished: parseAbiItem("event RecoveryFinished(bytes32 newPkh)"),
};

export function opId(target: Address, value: bigint, data: Hex, salt: Hex): Hex {
  return keccak256(encodeAbiParameters([{ type: "address" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }], [target, value, keccak256(data), salt]));
}

/** HashwardController.digest(), computed locally and checked against the chain before signing. */
export function controllerDigest(chainId: number, controller: Address, nonce: bigint, action: number, target: Address, value: bigint, data: Hex, arg: Hex, nextPkh: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "uint8" },
        { type: "address" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" },
      ],
      [CTRL_DOMAIN, BigInt(chainId), controller, nonce, action, target, value, keccak256(data), arg, nextPkh],
    ),
  );
}

export function backupDigest(chainId: number, controller: Address, backupNonce: bigint, newPkh: Hex, nextBackupPkh: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "uint8" }, { type: "bytes32" }, { type: "bytes32" }],
      [CTRL_DOMAIN, BigInt(chainId), controller, backupNonce, ACTION.RECOVER, newPkh, nextBackupPkh],
    ),
  );
}

export const ZERO32 = `0x${"0".repeat(64)}` as Hex;
export const ZERO_ADDR = "0x0000000000000000000000000000000000000000" as Address;

/* ------------------------------------------------------------------ reads */

export type ControllerQueued = { id: Hex; target: Address; value: bigint; data: Hex; salt: Hex; eta: bigint; status: "waiting" | "ready" | "expired" };
export type ControllerState = {
  pkh: Hex; backupPkh: Hex; nonce: bigint; backupNonce: bigint; delay: bigint; recoveryDelay: bigint; epoch: bigint; balance: bigint;
  recovery: { newPkh: Hex; eta: bigint } | null; queued: ControllerQueued[];
};

/** A controller's keys, delays, pending recovery and every call still queued (not run, cancelled or voided). */
export async function readController(c: PublicClient, a: Address, fromBlock = CONTROLLER_FROM_BLOCK): Promise<ControllerState> {
  const r = <T,>(functionName: string, args: unknown[] = []) => c.readContract({ address: a, abi: controllerAbi, functionName: functionName as never, args: args as never }) as Promise<T>;
  const [pkh_, backupPkh, nonce, backupNonce, delay, recoveryDelay, epoch, rec, balance, scheduled, block] = await Promise.all([
    r<Hex>("pkh"), r<Hex>("backupPkh"), r<bigint>("nonce"), r<bigint>("backupNonce"), r<bigint>("delay"), r<bigint>("recoveryDelay"), r<bigint>("epoch"),
    r<readonly [Hex, bigint]>("recovery"), c.getBalance({ address: a }), c.getLogs({ address: a, event: ev.scheduled, fromBlock }), c.getBlock(),
  ]);
  const ids = [...new Map(scheduled.map((l) => [l.args.id!, l])).values()];
  const etas = await Promise.all(ids.map((l) => r<bigint>("etaOf", [l.args.id!])));
  const now = block.timestamp;
  const queued = ids
    .map((l, i) => ({ l, eta: etas[i] }))
    .filter((x) => x.eta > 0n)
    .map(({ l, eta }): ControllerQueued => ({
      id: l.args.id!, target: l.args.target!, value: l.args.value!, data: l.args.data!, salt: l.args.salt!, eta,
      status: now < eta ? "waiting" : now > eta + BigInt(GRACE) ? "expired" : "ready",
    }));
  return {
    pkh: pkh_, backupPkh, nonce, backupNonce, delay, recoveryDelay, epoch, balance,
    recovery: rec[1] > 0n ? { newPkh: rec[0], eta: rec[1] } : null, queued,
  };
}
