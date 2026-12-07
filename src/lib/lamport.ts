/**
 * Lamport one-time signatures over keccak256, exactly as HashwardVault.sol verifies them.
 *
 *   sk(n, i, b) = keccak256(seed ‖ uint32 n ‖ uint16 i ‖ uint8 b)     key n, bit i, side b
 *   pub(n, i, b) = keccak256(sk(n, i, b))
 *   pkh(n)      = keccak256(pub(n,0,0) ‖ pub(n,0,1) ‖ … ‖ pub(n,255,1))
 *
 * A signature over a 256-bit digest m reveals sk(n, i, m_i) and pub(n, i, 1 - m_i) for every bit i,
 * most significant bit first. Security rests only on keccak256 being one-way, which Shor's
 * algorithm doesn't break. The seed is the vault's secret: 32 random bytes, kept as 24 words.
 */
import { generateMnemonic, mnemonicToEntropy, entropyToMnemonic, validateMnemonic } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { concat, keccak256, numberToHex, toHex, type Hex } from "viem";

export type Signature = [Hex, Hex][]; // 256 pairs: [revealed secret, other half's public hash]

export const newSeedWords = () => generateMnemonic(wordlist, 256);
export const isSeedWords = (w: string) => validateMnemonic(normalizeWords(w), wordlist);
export const normalizeWords = (w: string) => w.trim().toLowerCase().split(/\s+/).join(" ");
export const seedFromWords = (w: string): Hex => toHex(mnemonicToEntropy(normalizeWords(w), wordlist));
export const wordsFromSeed = (seed: Hex) => entropyToMnemonic(hexToBytes32(seed), wordlist);

function hexToBytes32(h: Hex) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = parseInt(h.slice(2 + i * 2, 4 + i * 2), 16);
  return out;
}

export function sk(seed: Hex, n: number, i: number, b: 0 | 1): Hex {
  return keccak256(concat([seed, numberToHex(n, { size: 4 }), numberToHex(i, { size: 2 }), numberToHex(b, { size: 1 })]));
}

/** the commitment to key n (what the vault stores) */
export function pkh(seed: Hex, n: number): Hex {
  const pubs: Hex[] = [];
  for (let i = 0; i < 256; i++) pubs.push(keccak256(sk(seed, n, i, 0)), keccak256(sk(seed, n, i, 1)));
  return keccak256(concat(pubs));
}

export function sign(seed: Hex, n: number, m: Hex): Signature {
  const bits = BigInt(m);
  const sig: Signature = [];
  for (let i = 0; i < 256; i++) {
    const b = Number((bits >> BigInt(255 - i)) & BigInt(1)) as 0 | 1;
    sig.push([sk(seed, n, i, b), keccak256(sk(seed, n, i, (1 - b) as 0 | 1))]);
  }
  return sig;
}

/** the same check the contract runs: rebuild every public hash and compare the commitment */
/** The key commitment a signature of m rebuilds to: the vault accepts it only if this equals its stored commitment. */
export function rebuildCommitment(m: Hex, sig: Signature): Hex {
  const bits = BigInt(m);
  const pubs: Hex[] = [];
  for (let i = 0; i < 256; i++) {
    const revealed = keccak256(sig[i][0]);
    if (((bits >> BigInt(255 - i)) & BigInt(1)) === BigInt(0)) pubs.push(revealed, sig[i][1]);
    else pubs.push(sig[i][1], revealed);
  }
  return keccak256(concat(pubs));
}

export function verify(m: Hex, sig: Signature, commitment: Hex): boolean {
  const bits = BigInt(m);
  const pubs: Hex[] = [];
  for (let i = 0; i < 256; i++) {
    const revealed = keccak256(sig[i][0]);
    if (((bits >> BigInt(255 - i)) & BigInt(1)) === BigInt(0)) pubs.push(revealed, sig[i][1]);
    else pubs.push(sig[i][1], revealed);
  }
  return keccak256(concat(pubs)) === commitment;
}
