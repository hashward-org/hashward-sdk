import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { getAddress, keccak256, toHex, type Hex } from "viem";
import { isSeedWords, newSeedWords, pkh, rebuildCommitment, seedFromWords, sign, verify, wordsFromSeed, type Signature } from "../src/lib/lamport";
import { allowanceOf, decodeCalls, encodeCalls, runsNow, v2Seed, type Call } from "../src/lib/vaultV2";
import { findKeyIndex, mainSeed, backupSeed } from "../src/lib/controller";
import { ETH_SEND, agentSeed, selectorOf } from "../src/lib/agent";
import { CODEHASH, VERSION, seeds } from "../src/index";

describe("Lamport one-time keys", () => {
  const seed = keccak256(toHex("hashward browser vector"));

  it("signs and verifies; a changed message, secret or key fails", () => {
    const m = keccak256(toHex("withdraw 0.01 ETH"));
    const sig = sign(seed, 0, m);
    expect(verify(m, sig, pkh(seed, 0))).toBe(true);
    expect(verify(keccak256(toHex("withdraw 9 ETH")), sig, pkh(seed, 0))).toBe(false);
    const forged = sig.map((p) => [...p] as typeof p);
    forged[17][0] = keccak256(toHex("guess"));
    expect(verify(m, forged, pkh(seed, 0))).toBe(false);
    expect(verify(m, sign(seed, 1, m), pkh(seed, 0))).toBe(false);
  });

  it("matches the vector the Solidity tests check", () => {
    const v = JSON.parse(readFileSync(join(import.meta.dirname, "vectors", "browser.json"), "utf8")) as { seed: Hex; pkh0: Hex; pkh1: Hex; message: Hex; sig: Hex[] };
    expect(pkh(v.seed, 0)).toBe(v.pkh0);
    expect(pkh(v.seed, 1)).toBe(v.pkh1);
    expect(sign(v.seed, 0, v.message).flat()).toEqual(v.sig);
    const pairs: Signature = [];
    for (let i = 0; i < 256; i++) pairs.push([v.sig[2 * i], v.sig[2 * i + 1]]);
    expect(rebuildCommitment(v.message, pairs)).toBe(v.pkh0);
  });

  it("24 words round-trip, and the checksum catches mistakes", () => {
    const w = newSeedWords();
    expect(w.split(" ")).toHaveLength(24);
    expect(wordsFromSeed(seedFromWords(w))).toBe(w);
    expect(isSeedWords(w.split(" ").reverse().join(" "))).toBe(false);
  });
});

describe("key derivation", () => {
  it("gives unrelated keys to each contract kind from the same words", () => {
    const w = newSeedWords();
    const raw = seedFromWords(w);
    const all = [raw, v2Seed(raw), mainSeed(raw), backupSeed(raw), agentSeed(raw)].map((s) => pkh(s, 0));
    expect(new Set(all).size).toBe(5);
    expect(seeds.vault2(w)).toBe(v2Seed(raw));
  });

  it("finds the live key index near a guess", () => {
    const s = keccak256(toHex("index"));
    expect(findKeyIndex(s, pkh(s, 3), 0, 5)).toBe(3);
    expect(findKeyIndex(s, pkh(s, 9), 0, 5)).toBe(null);
  });
});

describe("vault v2 helpers", () => {
  const vault = getAddress("0x00000000000000000000000000000000000000aa");
  const token = getAddress("0x00000000000000000000000000000000000000bb");
  const xfer = `0xa9059cbb${"0".repeat(24)}${"cc".repeat(20)}${(5n).toString(16).padStart(64, "0")}` as Hex;

  it("round-trips a batch", () => {
    const calls: Call[] = [{ to: vault, value: 1n, data: "0x" }, { to: token, value: 0n, data: "0x1234" }];
    expect(decodeCalls(encodeCalls(calls))).toEqual(calls);
  });

  it("predicts which batches run at once, as the contract does", () => {
    expect(allowanceOf({ to: token, value: 0n, data: xfer }, vault)).toEqual({ asset: token, amount: 5n });
    expect(allowanceOf({ to: vault, value: 1n, data: "0x" }, vault)).toBe(null);
    const left = { "0x0000000000000000000000000000000000000000": 10n, [token.toLowerCase()]: 5n };
    expect(runsNow([{ to: token, value: 0n, data: xfer }], vault, left, false)).toBe(true);
    expect(runsNow([{ to: token, value: 0n, data: xfer }, { to: token, value: 0n, data: xfer }], vault, left, false)).toBe(false);
    expect(runsNow([{ to: token, value: 1n, data: "0x" }], vault, left, true)).toBe(false);
  });
});

describe("agent accounts", () => {
  it("turns a function into its selector", () => {
    expect(selectorOf("transfer(address,uint256)")).toBe("0xa9059cbb");
    expect(selectorOf("function transfer(address to, uint256 amount)")).toBe("0xa9059cbb");
    expect(selectorOf("ETH")).toBe(ETH_SEND);
  });

  it("knows every deployed kind's code hash", () => {
    expect(Object.keys(CODEHASH).sort()).toEqual(["agent", "controller", "vault", "vault2"]);
  });
});

describe("package", () => {
  it("exports the version in package.json", () => {
    const pkg = JSON.parse(readFileSync(join(import.meta.dirname, "..", "package.json"), "utf8")) as { version: string };
    expect(VERSION).toBe(pkg.version);
  });
});
