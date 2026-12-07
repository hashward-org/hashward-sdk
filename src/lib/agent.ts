/** Hashward agent accounts: ABIs, digest, setup batches and reads, mirrored from contracts/src/HashwardAgentAccount.sol. */
import { concat, encodeAbiParameters, encodeFunctionData, keccak256, parseAbi, parseAbiItem, toFunctionSelector, toHex, type Address, type Hex, type PublicClient } from "viem";
import type { Call } from "./vaultV2";

export const AGENT_FACTORY = "0x66142Fc50580DCD83fc3ECe2DA3B2a60B53C11BF" as Address;
export const AGENT_FROM_BLOCK = 132316751n;
export const AGENT_DOMAIN = keccak256(toHex("HASHWARD_AGENT_V1"));
export const ETH_SEND = "0x00000000" as Hex;

/** Owner keys of an agent account derive through their own tag: the same words never share a key with a vault. */
export const agentSeed = (wordsSeed: Hex): Hex => keccak256(concat([wordsSeed, toHex("HASHWARD_AGENT")]));

export const agentFactoryAbi = parseAbi([
  "function cap() view returns (uint256)",
  "function create(bytes32 pkh0) payable returns (address)",
  "function accountAddress(bytes32 pkh0) view returns (address)",
  "event AccountCreated(address indexed account, bytes32 indexed pkh0)",
]);

export const agentAbi = parseAbi([
  "function pkh() view returns (bytes32)",
  "function nonce() view returns (uint256)",
  "function cap() view returns (uint256)",
  "function epoch() view returns (uint64)",
  "function sessions(address) view returns (uint64 expiry, uint64 epoch, uint128 perCall, uint128 perDay, uint128 spent, uint64 windowStart)",
  "function budgets(address, address) view returns (uint128 perDay, uint128 spent, uint64 windowStart)",
  "function isAllowed(address agent, address target, bytes4 selector) view returns (bool)",
  "function isActive(address agent) view returns (bool)",
  "function ethLeft(address agent) view returns (uint256)",
  "function budgetLeft(address agent, address token) view returns (uint256)",
  "function digest(bytes data, bytes32 nextPkh) view returns (bytes32)",
  "function act(bytes data, bytes32 nextPkh, bytes32[2][256] sig) returns (bool ok)",
  "function agentCall(address target, uint256 value, bytes data) returns (bytes)",
  "function resign()",
  "function setSession(address agent, uint64 expiry, uint128 perCall, uint128 perDay)",
  "function allow(address agent, address target, bytes4 selector, bool allowed)",
  "function setBudget(address agent, address token, uint128 perDay)",
  "function revoke(address agent)",
  "function revokeAll()",
  "error OverCap(uint256 balance, uint256 cap)",
  "error BadSignature()",
  "error BadNextKey()",
  "error OnlySelf()",
  "error NotAgent()",
  "error NotAllowed(address target, bytes4 selector)",
  "error OverPerCall()",
  "error OverPerDay()",
  "error OverBudget(address token)",
  "error BadSession()",
  "error CallFailed(uint256 index, bytes ret)",
  "error OutOfGas()",
]);

export const evAgent = {
  acted: parseAbiItem("event Acted(uint256 indexed nonce, bool ok, bytes32 nextPkh)"),
  sessionSet: parseAbiItem("event SessionSet(address indexed agent, uint256 expiry, uint256 perCall, uint256 perDay)"),
  allowed: parseAbiItem("event Allowed(address indexed agent, address indexed target, bytes4 indexed selector, bool allowed)"),
  budgetSet: parseAbiItem("event BudgetSet(address indexed agent, address indexed token, uint256 perDay)"),
  called: parseAbiItem("event AgentCalled(address indexed agent, address indexed target, bytes4 indexed selector, uint256 value)"),
};

/** HashwardAgentAccount.digest(), computed locally and checked against the chain before signing. */
export function agentDigest(chainId: number, account: Address, nonce: bigint, data: Hex, nextPkh: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }],
      [AGENT_DOMAIN, BigInt(chainId), account, nonce, keccak256(data), nextPkh],
    ),
  );
}

/** "buy(uint256)" or "function buy(uint256 n)" → its 4-byte selector; "" or "ETH" → a plain ETH send. */
export function selectorOf(sig: string): Hex {
  const s = sig.trim();
  if (!s || /^eth( send)?$/i.test(s)) return ETH_SEND;
  if (/^0x[0-9a-f]{8}$/i.test(s)) return s.toLowerCase() as Hex;
  return toFunctionSelector(s.startsWith("function ") ? s : `function ${s}`);
}

export type AgentRule = { target: Address; selector: Hex };
export type AgentSetup = { agent: Address; expiry: bigint; perCall: bigint; perDay: bigint; rules: AgentRule[]; budgets: { token: Address; perDay: bigint }[] };

/** One owner batch that starts a session, allows each (contract, function) and sets each token budget. */
export function setupCalls(account: Address, s: AgentSetup): Call[] {
  const self = (data: Hex): Call => ({ to: account, value: 0n, data });
  return [
    self(encodeFunctionData({ abi: agentAbi, functionName: "setSession", args: [s.agent, s.expiry, s.perCall, s.perDay] })),
    ...s.rules.map((r) => self(encodeFunctionData({ abi: agentAbi, functionName: "allow", args: [s.agent, r.target, r.selector, true] }))),
    ...s.budgets.map((b) => self(encodeFunctionData({ abi: agentAbi, functionName: "setBudget", args: [s.agent, b.token, b.perDay] }))),
  ];
}

export const revokeCall = (account: Address, agent: Address): Call => ({ to: account, value: 0n, data: encodeFunctionData({ abi: agentAbi, functionName: "revoke", args: [agent] }) });
export const revokeAllCall = (account: Address): Call => ({ to: account, value: 0n, data: encodeFunctionData({ abi: agentAbi, functionName: "revokeAll" }) });

/* ------------------------------------------------------------------ reads */

export type AgentView = {
  agent: Address; active: boolean; expiry: bigint; perCall: bigint; perDay: bigint; ethLeft: bigint;
  rules: AgentRule[]; budgets: { token: Address; perDay: bigint; left: bigint }[];
};

export type AgentAccountState = { pkh: Hex; nonce: bigint; cap: bigint; epoch: bigint; balance: bigint; agents: AgentView[] };

export async function readAgentAccount(c: PublicClient, a: Address, fromBlock = AGENT_FROM_BLOCK): Promise<AgentAccountState> {
  const r = <T,>(functionName: string, args: unknown[] = []) => c.readContract({ address: a, abi: agentAbi, functionName: functionName as never, args: args as never }) as Promise<T>;
  const [pkh, nonce, cap, epoch, balance, sessions, allows, budgets] = await Promise.all([
    r<Hex>("pkh"), r<bigint>("nonce"), r<bigint>("cap"), r<bigint>("epoch"), c.getBalance({ address: a }),
    c.getLogs({ address: a, event: evAgent.sessionSet, fromBlock }),
    c.getLogs({ address: a, event: evAgent.allowed, fromBlock }),
    c.getLogs({ address: a, event: evAgent.budgetSet, fromBlock }),
  ]);
  const agents = [...new Set(sessions.map((l) => l.args.agent!.toLowerCase()))] as Address[];
  const views = await Promise.all(
    agents.map(async (agent): Promise<AgentView> => {
      const [[expiry, , perCall, perDay], active, ethLeft] = await Promise.all([
        r<[bigint, bigint, bigint, bigint, bigint, bigint]>("sessions", [agent]), r<boolean>("isActive", [agent]), r<bigint>("ethLeft", [agent]),
      ]);
      const ruleSet = new Map<string, AgentRule>();
      for (const l of allows.filter((x) => x.args.agent!.toLowerCase() === agent)) ruleSet.set(`${l.args.target}${l.args.selector}`.toLowerCase(), { target: l.args.target!, selector: l.args.selector! });
      const rules = (await Promise.all([...ruleSet.values()].map(async (x) => ((await r<boolean>("isAllowed", [agent, x.target, x.selector])) ? x : null)))).filter(Boolean) as AgentRule[];
      const tokens = [...new Set(budgets.filter((x) => x.args.agent!.toLowerCase() === agent).map((x) => x.args.token!))];
      const bs = await Promise.all(
        tokens.map(async (token) => {
          const [[perDay], left] = await Promise.all([r<[bigint, bigint, bigint]>("budgets", [agent, token]), r<bigint>("budgetLeft", [agent, token])]);
          return { token, perDay, left };
        }),
      );
      return { agent, active, expiry, perCall, perDay, ethLeft, rules, budgets: bs.filter((b) => b.perDay > 0n) };
    }),
  );
  return { pkh, nonce, cap, epoch, balance, agents: views };
}
