/** Hashward Vault: contract addresses, ABIs and the digest the vault signs, mirrored from HashwardVault.sol. */
import { decodeFunctionData, defineChain, encodeAbiParameters, keccak256, toHex, type Address, type Hex } from "viem";
import { verify, type Signature } from "./lamport";

export const robinhood = defineChain({
  id: 4663,
  name: "Robinhood Chain",
  nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
  rpcUrls: { default: { http: ["https://rpc.mainnet.chain.robinhood.com"] } },
  blockExplorers: { default: { name: "Blockscout", url: "https://robinhoodchain.blockscout.com" } },
});

/** Robinhood Chain mainnet. */
export const VAULT_CHAIN = robinhood;
export const VAULT_RPCS = VAULT_CHAIN.id === robinhood.id ? ["https://rpc.mainnet.chain.robinhood.com"] : ["http://127.0.0.1:8545"];
export const EXPLORER = VAULT_CHAIN.id === robinhood.id ? "https://robinhoodchain.blockscout.com" : "";
export const FACTORY = "0x3045e852c33708c4BEd402c7cf37672DcD561EEc" as Address;
/** the block the factory was deployed in: vault history is read from here */
export const FROM_BLOCK = 129951445n;
export const DOMAIN = keccak256(toHex("HASHWARD_VAULT_V1"));

export const factoryAbi = [
  { type: "function", name: "cap", stateMutability: "view", inputs: [], outputs: [{ type: "uint256" }] },
  { type: "function", name: "create", stateMutability: "payable", inputs: [{ name: "pkh0", type: "bytes32" }], outputs: [{ type: "address" }] },
  { type: "function", name: "vaultAddress", stateMutability: "view", inputs: [{ name: "pkh0", type: "bytes32" }], outputs: [{ type: "address" }] },
  { type: "event", name: "VaultCreated", inputs: [{ name: "vault", type: "address", indexed: true }, { name: "pkh0", type: "bytes32", indexed: true }] },
] as const;

export const vaultAbi = [
  { type: "function", name: "pkh", stateMutability: "view", inputs: [], outputs: [{ type: "bytes32" }] },
  { type: "function", name: "nonce", stateMutability: "view", inputs: [], outputs: [{ type: "uint256" }] },
  { type: "function", name: "cap", stateMutability: "view", inputs: [], outputs: [{ type: "uint256" }] },
  {
    type: "function", name: "digest", stateMutability: "view",
    inputs: [{ name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" }, { name: "nextPkh", type: "bytes32" }],
    outputs: [{ type: "bytes32" }],
  },
  {
    type: "function", name: "execute", stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" }, { name: "value", type: "uint256" }, { name: "data", type: "bytes" },
      { name: "nextPkh", type: "bytes32" }, { name: "sig", type: "bytes32[2][256]" },
    ],
    outputs: [{ name: "success", type: "bool" }, { name: "ret", type: "bytes" }],
  },
  {
    type: "function", name: "verify", stateMutability: "pure",
    inputs: [{ name: "m", type: "bytes32" }, { name: "sig", type: "bytes32[2][256]" }, { name: "commitment", type: "bytes32" }],
    outputs: [{ type: "bool" }],
  },
  { type: "event", name: "Deposited", inputs: [{ name: "from", type: "address", indexed: true }, { name: "amount", type: "uint256" }, { name: "balance", type: "uint256" }] },
  {
    type: "event", name: "Executed",
    inputs: [{ name: "nonce", type: "uint256", indexed: true }, { name: "to", type: "address", indexed: true }, { name: "value", type: "uint256" }, { name: "success", type: "bool" }, { name: "nextPkh", type: "bytes32" }],
  },
  { type: "error", name: "OverCap", inputs: [{ type: "uint256" }, { type: "uint256" }] },
  { type: "error", name: "BadSignature", inputs: [] },
  { type: "error", name: "BadNextKey", inputs: [] },
] as const;

export const erc20Abi = [
  { type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ type: "address" }], outputs: [{ type: "uint256" }] },
  { type: "function", name: "transfer", stateMutability: "nonpayable", inputs: [{ type: "address" }, { type: "uint256" }], outputs: [{ type: "bool" }] },
  { type: "function", name: "decimals", stateMutability: "view", inputs: [], outputs: [{ type: "uint8" }] },
] as const;

/** The digest HashwardVault.digest() returns; computed locally and also checked against the chain before signing. */
export function vaultDigest(chainId: number, vault: Address, nonce: bigint, to: Address, value: bigint, data: Hex, nextPkh: Hex): Hex {
  return keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "address" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }],
      [DOMAIN, BigInt(chainId), vault, nonce, to, value, keccak256(data), nextPkh],
    ),
  );
}

/**
 * One-time keys must never sign two different messages. Each signed digest is remembered per vault and
 * key; signing a different message with a key already used is refused (re-sending the same one is fine).
 */
export function guardKeyUse(vault: Address, n: number, digest: Hex): { ok: true } | { ok: false; reason: string } {
  if (typeof localStorage === "undefined") return { ok: true };
  const k = `hashward:vault:${vault.toLowerCase()}:key:${n}`;
  const prev = localStorage.getItem(k);
  if (prev && prev !== digest)
    return { ok: false, reason: `Key ${n} already signed a different transaction in this browser. Wait for it to confirm or fail; signing a second message with a one-time key weakens it.` };
  localStorage.setItem(k, digest);
  return { ok: true };
}

/**
 * Has the current key already signed something that reached the chain and failed (from any device)?
 * A reverted execute leaves its signature public without spending the key, so a different message must
 * never be signed with it. Reads the vault's transactions from Blockscout and checks each failed execute's
 * signature against the current key. Returns the earlier transaction, null if none, or "unknown".
 */
export async function revealedByFailedTx(vault: Address, nonce: bigint, currentPkh: Hex, chainId: number) {
  if (!EXPLORER) return null;
  try {
    // every page of the vault's incoming transactions (Blockscout pages 50 at a time)
    let params = "";
    for (let page = 0; page < 20; page++) {
      const r = await fetch(`${EXPLORER}/api/v2/addresses/${vault}/transactions?filter=to${params}`, { signal: AbortSignal.timeout(8000) });
      if (!r.ok) return "unknown" as const;
      const body = (await r.json()) as { items: { hash: string; status: string; raw_input?: string }[]; next_page_params?: Record<string, string | number> | null };
      for (const t of body.items) {
        if (t.status === "ok" || !t.raw_input) continue;
        try {
          const { functionName, args } = decodeFunctionData({ abi: vaultAbi, data: t.raw_input as Hex });
          if (functionName !== "execute") continue;
          const [to, value, data, nextPkh, sig] = args as unknown as [Address, bigint, Hex, Hex, [Hex, Hex][]];
          const m = vaultDigest(chainId, vault, nonce, to, value, data, nextPkh);
          if (verify(m, sig as Signature, currentPkh)) return { hash: t.hash, to, value, data, digest: m };
        } catch {
          /* not an execute call */
        }
      }
      if (!body.next_page_params) return null;
      params = "&" + new URLSearchParams(Object.entries(body.next_page_params).map(([k, v]) => [k, String(v)])).toString();
    }
    return "unknown" as const; // more history than we read: don't claim it's clear
  } catch {
    return "unknown" as const;
  }
}
