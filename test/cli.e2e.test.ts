/**
 * The SDK and the `hashward` command line, end to end on a local chain (anvil): real v1 and v2 factories,
 * vaults made from one set of 24 words, sends inside and over the daily allowance, a batch, the queue, running a
 * matured batch, the one-key-one-message guard, signature verification, an agent account with a live session, and a controller with a queued call. Runs the built CLI (sdk/dist).
 * Needs anvil on 127.0.0.1:8545 and a built hashward-contracts checkout (HASHWARD_CONTRACTS, default
 * ../hashward-contracts); skipped otherwise.
 */
import { describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createPublicClient, createWalletClient, getAddress, http, parseEther, toHex, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { foundry } from "viem/chains";
import {
  CONTROLLER_ACTION, ETH_SEND, MemoryKeyGuard, controllerAbi, controllerDigest, controllerFactoryAbi, opId, agentAbi, agentDigest, agentFactoryAbi, detect, encodeCalls, factoryAbiV1, newSeedWords, pkh, seeds, send, setupCalls, sign, transferCall, vault2FactoryAbi, verifyTx,
} from "./sdk-under-test";

const RPC = "http://127.0.0.1:8545";
const CONTRACTS = process.env.HASHWARD_CONTRACTS ?? join(import.meta.dirname, "..", "..", "hashward-contracts");
const built = existsSync(join(CONTRACTS, "out", "HashwardVaultV2.sol"));
const up = built && await fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: '{"jsonrpc":"2.0","id":1,"method":"eth_chainId"}' })
  .then(() => true)
  .catch(() => false);
const rpc = (method: string, params: unknown[] = []) =>
  fetch(RPC, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });

const GAS_KEY = "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"; // anvil #4 (other e2e suites use #0 to #3)
const CLI = join(import.meta.dirname, "..", "dist", "cli.js");

describe.skipIf(!up)("hashward SDK and CLI on anvil", () => {
  it("sends, queues, runs, guards and verifies", async () => {
    const acct = privateKeyToAccount(GAS_KEY);
    const pub = createPublicClient({ chain: foundry, transport: http(RPC) });
    const wal = createWalletClient({ account: acct, chain: foundry, transport: http(RPC) });
    const deploy = async (path: string, args: unknown[]) => {
      const art = JSON.parse(readFileSync(join(CONTRACTS, path), "utf8"));
      const h = await wal.deployContract({ abi: art.abi, bytecode: art.bytecode.object as Hex, args });
      return getAddress((await pub.waitForTransactionReceipt({ hash: h })).contractAddress!);
    };

    // one set of words, a v2 vault and a v1 vault, both with the mainnet 0.1 ETH cap so the code hashes match
    const words = newSeedWords();
    const home = mkdtempSync(join(tmpdir(), "hashward-"));
    const wordsFile = join(home, "words.txt");
    writeFileSync(wordsFile, words, { mode: 0o600 });
    const f2 = await deploy("out/HashwardVaultV2.sol/HashwardVaultV2Factory.json", [parseEther("0.1")]);
    const cfg = { delay: 3600n, recoveryDelay: 3600n, guardians: [], threshold: 0n, ethPerDay: parseEther("0.01") };
    const p0 = pkh(seeds.vault2(words), 0);
    const v2 = await pub.readContract({ address: f2, abi: vault2FactoryAbi, functionName: "vaultAddress", args: [p0, cfg] });
    await pub.waitForTransactionReceipt({ hash: await wal.writeContract({ address: f2, abi: vault2FactoryAbi, functionName: "create", args: [p0, cfg], value: parseEther("0.05") }) });
    expect(await detect(v2, pub as never)).toBe("vault2");

    const env = { ...process.env, HASHWARD_RPC: RPC, HASHWARD_GAS_KEY: GAS_KEY, HASHWARD_HOME: home };
    const cli = (...args: string[]) => {
      const r = spawnSync("node", [CLI, ...args, "--json"], { env, encoding: "utf8" });
      if (r.status !== 0) throw new Error(r.stderr || r.stdout);
      return JSON.parse(r.stdout);
    };
    const bob = getAddress(toHex(crypto.getRandomValues(new Uint8Array(20))));

    expect(cli("account", v2).kind).toBe("vault2");

    // inside the allowance: sent at once
    const s1 = cli("send", v2, "--to", bob, "--amount", "0.004", "--words-file", wordsFile, "--yes");
    expect(s1.outcome).toBe("ran");
    expect(s1.status).toBe("success");
    expect(await pub.getBalance({ address: bob })).toBe(parseEther("0.004"));

    // a two-person batch over what's left: waits in the queue
    const s2 = cli("send", v2, "--to", bob, "--amount", "0.005", "--to", acct.address, "--amount", "0.005", "--words-file", wordsFile, "--yes");
    expect(s2.outcome).toBe("queued");
    const q = cli("queue", v2);
    expect(q[0].status).toBe("queued");
    expect(() => cli("execute", v2, q[0].id)).toThrow(/queued until/);
    await rpc("evm_increaseTime", [3601]);
    await rpc("evm_mine");
    expect(cli("execute", v2, q[0].id).status).toBe("success");
    expect(await pub.getBalance({ address: bob })).toBe(parseEther("0.009"));

    // the guard: the live key already promised to sign something else on this machine, so a different message is refused
    const guard = new MemoryKeyGuard();
    const live = Number(cli("account", v2).nonce);
    guard.claim(`${foundry.id}:${v2.toLowerCase()}:v2:${live}`, `0x${"ab".repeat(32)}`);
    await expect(send({ vault: v2, words, gas: acct, calls: [transferCall(bob, 1n)], guard, rpc: RPC })).rejects.toThrow(/already signed a different message/);

    // verification of a real transaction from the chain alone
    const v = cli("verify", s1.hash);
    expect(v.valid).toBe(true);
    expect(v.key).toBe(0);
    expect((await verifyTx(s2.hash, pub as never)).valid).toBe(true);

    // v1: the same words sign a v1 vault through the same command
    const f1 = await deploy("out/HashwardVault.sol/HashwardVaultFactory.json", [parseEther("0.1")]);
    const p1 = pkh(seeds.vault(words), 0);
    const v1 = await pub.readContract({ address: f1, abi: factoryAbiV1, functionName: "vaultAddress", args: [p1] });
    await pub.waitForTransactionReceipt({ hash: await wal.writeContract({ address: f1, abi: factoryAbiV1, functionName: "create", args: [p1], value: parseEther("0.02") }) });
    expect(cli("account", v1).kind).toBe("vault");
    const s3 = cli("send", v1, "--to", bob, "--amount", "0.01", "--words-file", wordsFile, "--yes");
    expect(s3.outcome).toBe("sent");
    expect(cli("verify", s3.hash).valid).toBe(true);
    expect(await pub.getBalance({ address: bob })).toBe(parseEther("0.019"));
    // agent account: one signed owner action starts a session; `hashward account` reports the agent and its limits
    const fa = await deploy("out/HashwardAgentAccount.sol/HashwardAgentAccountFactory.json", [parseEther("0.1")]);
    const aSeed = seeds.agentOwner(words);
    const a0 = pkh(aSeed, 0);
    const ag = await pub.readContract({ address: fa, abi: agentFactoryAbi, functionName: "accountAddress", args: [a0] });
    await pub.waitForTransactionReceipt({ hash: await wal.writeContract({ address: fa, abi: agentFactoryAbi, functionName: "create", args: [a0], value: parseEther("0.03") }) });
    expect(await detect(ag, pub as never)).toBe("agent");
    const bot = getAddress(toHex(crypto.getRandomValues(new Uint8Array(20))));
    const expiry = BigInt(Math.floor(Date.now() / 1000) + 86_400);
    const data = encodeCalls(setupCalls(ag, { agent: bot, expiry, perCall: parseEther("0.001"), perDay: parseEther("0.005"), rules: [{ target: bob, selector: ETH_SEND }], budgets: [] }));
    const next = pkh(aSeed, 1);
    const d = agentDigest(foundry.id, ag, 0n, data, next);
    expect(await pub.readContract({ address: ag, abi: agentAbi, functionName: "digest", args: [data, next] })).toBe(d);
    await pub.waitForTransactionReceipt({ hash: await wal.writeContract({ address: ag, abi: agentAbi, functionName: "act", args: [data, next, sign(aSeed, 0, d) as never] }) });
    const acc = cli("account", ag);
    expect(acc.kind).toBe("agent");
    expect(acc.nonce).toBe("1");
    expect(acc.agents).toHaveLength(1);
    expect(acc.agents[0].agent.toLowerCase()).toBe(bot.toLowerCase());
    expect(acc.agents[0].active).toBe(true);
    expect(acc.agents[0].ethLeft).toBe(parseEther("0.005").toString());
    expect(acc.agents[0].rules).toEqual([{ target: bob, selector: ETH_SEND }]);
    // controller: the main key schedules one call; `hashward account` shows the keys, the delay and the waiting call
    const fc = await deploy("out/HashwardController.sol/HashwardControllerFactory.json", []);
    const main = seeds.controllerMain(words);
    const backup = seeds.controllerBackup(words);
    const [m0, b0] = [pkh(main, 0), pkh(backup, 0)];
    const cargs = [m0, b0, 3600n, 7200n] as const;
    const ctl = await pub.readContract({ address: fc, abi: controllerFactoryAbi, functionName: "controllerAddress", args: cargs });
    await pub.waitForTransactionReceipt({ hash: await wal.writeContract({ address: fc, abi: controllerFactoryAbi, functionName: "create", args: cargs }) });
    expect(await detect(ctl, pub as never)).toBe("controller");
    const salt = toHex(1n, { size: 32 });
    const m1 = pkh(main, 1);
    const cd = controllerDigest(foundry.id, ctl, 0n, CONTROLLER_ACTION.SCHEDULE, bob, 0n, "0x", salt, m1);
    expect(await pub.readContract({ address: ctl, abi: controllerAbi, functionName: "digest", args: [CONTROLLER_ACTION.SCHEDULE, bob, 0n, "0x", salt, m1] })).toBe(cd);
    await pub.waitForTransactionReceipt({ hash: await wal.writeContract({ address: ctl, abi: controllerAbi, functionName: "act", args: [CONTROLLER_ACTION.SCHEDULE, bob, 0n, "0x", salt, m1, sign(main, 0, cd) as never] }) });
    const ca = cli("account", ctl);
    expect(ca.kind).toBe("controller");
    expect(ca.nonce).toBe("1");
    expect(ca.delay).toBe("3600");
    expect(ca.recovery).toBeNull();
    expect(ca.queued).toHaveLength(1);
    expect(ca.queued[0].id).toBe(opId(bob, 0n, "0x", salt));
    expect(ca.queued[0].status).toBe("waiting");
  }, 180_000);
});
