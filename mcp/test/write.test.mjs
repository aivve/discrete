// The state-changing tools against a mock walletd: permissions, limits, the
// two-step payment, the user's confirmation and unknown outcomes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { createInterface } from "node:readline";
import { spawn } from "node:child_process";
import { mkdtempSync, readdirSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { ElicitRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const ADDR = "tdisc1recipient";
const HASH = "c".repeat(64);

async function mock(opts = {}) {
  const calls = [];
  const srv = createServer(async (req, res) => {
    let body = "";
    for await (const c of req) body += c;
    const j = body ? JSON.parse(body) : {};
    const m = req.url === "/json_rpc" ? j.method : req.url;
    calls.push({ m, params: req.url === "/json_rpc" ? j.params : j });
    const r = (result) => res.end(JSON.stringify(req.url === "/json_rpc" ? { jsonrpc: "2.0", id: j.id, result } : result));
    const err = (message) => res.end(JSON.stringify({ jsonrpc: "2.0", id: j.id, error: { code: -32000, message } }));
    switch (m) {
      case "getStatus": return r({ blockCount: opts.syncing ? 50 : 200, knownBlockCount: 200, minimalFee: 1 });
      case "getDepositScheme": return r({ scheme: opts.scheme ?? "single-key-index", depositCount: opts.depositCount ?? 0, tracking: !!opts.tracking, depositPageId: opts.pageId });
      case "listDepositAddresses": return r(opts.list);
      case "listDepositAddressesPage": return opts.page ? r(opts.page) : err("Deposit registry changed");
      case "getAddress": return r({ address: opts.mainnet ? "disc1own" : "tdisc1own" });
      case "getAddressesCount": return r({ addressesCount: opts.addresses ?? 1 });
      case "getAccountStatus": return r({ registered: !!opts.account, accountNumber: opts.account });
      case "validateaddress": return r({ is_valid: /^tdisc1|^\d+(-\w+)+$/.test(j.params.address) });
      case "resolveaccountnumber": return r({ found: true, account_number: "101-1-GOOD-C" });
      case "prepareTransaction": return opts.poor ? err("Insufficient funds") : r({ transactionHash: HASH, transactionHex: "SIGNEDBYTES" });
      case "sendTransaction":
        if (opts.hang) { req.socket.destroy(); return; }
        return r({ transactionHash: HASH, paymentProofs: ["proof1"] });
      case "consolidateOutputs": return r({ transactionHash: HASH, inputs: 9, amount: 500, fee: 1 });
      case "registerAccount": setTimeout(() => r({ transactionHash: HASH }), opts.grindMs ?? 0); return;
      case "signMessage": return r({ address: "tdisc1own", signature: "sig" });
      case "createDepositAddress": return r({ address: "101-1-GOOD-7-C", index: 7 });
      case "/sendrawtransaction": return r({ status: "OK" });
      default: return err("Method not found");
    }
  });
  await new Promise((ok) => srv.listen(0, "127.0.0.1", ok));
  return { srv, calls, url: `http://127.0.0.1:${srv.address().port}`, count: (m) => calls.filter((c) => c.m === m).length };
}

/** answer: true/false = the user's reply to a confirmation; null = a client without elicitation. */
async function connect(m, env = {}, answer = true) {
  const asked = [];
  const c = new Client({ name: "t", version: "0" }, { capabilities: answer === null ? {} : { elicitation: {} } });
  if (answer !== null) {
    c.setRequestHandler(ElicitRequestSchema, async (q) => {
      asked.push(q.params.message);
      return answer ? { action: "accept", content: { approve: true } } : { action: "decline" };
    });
  }
  await c.connect(new StdioClientTransport({
    command: process.execPath, args: ["dist/index.js"], stderr: "ignore",
    env: {
      PATH: process.env.PATH, XDS_NETWORK: "testnet", XDS_NODE_URL: m.url, XDS_WALLETD_URL: m.url,
      XDS_MCP_PERMISSIONS: "manage,sign,send,broadcast", XDS_SEND_MAX_PER_PAYMENT: "10", XDS_SEND_MAX_PER_DAY: "15",
      XDS_MCP_STATE_DIR: mkdtempSync(join(tmpdir(), "xds-")), ...env,
    },
  }));
  const call = async (name, args = {}) => {
    const r = await c.callTool({ name, arguments: args });
    return { err: !!r.isError, text: r.content[0].text, data: r.structuredContent };
  };
  return { c, asked, call };
}
const pay = (amount_xds, address = ADDR, extra = {}) => ({ recipients: [{ address, amount_xds }], ...extra });

test("aggregated pages request only the issued range, including before registration", async (t) => {
  const opts = { scheme: "aggregated-multikey", depositCount: 50000, pageId: HASH };
  const m = await mock(opts);
  const { c, call } = await connect(m, { XDS_MCP_PERMISSIONS: "read" });
  t.after(async () => { await c.close(); m.srv.close(); });
  const args = { offset: 49999, limit: 20 };
  opts.page = { scheme: opts.scheme, tracking: false, offset: args.offset, depositCount: opts.depositCount,
    addresses: [ADDR], indices: [49999] };
  const last = await call("xds_wallet_deposits", args);
  assert.equal(last.err, false);
  assert.equal(last.data.account_number, null);
  assert.deepEqual(last.data.deposits, [{ index: 49999, address: ADDR }]);
  assert.deepEqual(m.calls.at(-1).params, { ...args, expectedDepositPageId: HASH, expectedDepositCount: 50000 });
  opts.account = "101-1-GOOD-C";
  opts.page = { ...opts.page, offset: 0, indices: [0] };
  const first = await call("xds_wallet_deposits", { limit: 1 });
  assert.equal(first.data.account_number, opts.account);
  assert.deepEqual(first.data.deposits, [{ index: 0, address: ADDR }]);
  assert.deepEqual((await call("xds_wallet_deposits", { offset: 50000 })).data.deposits, []);
  assert.equal(m.count("listDepositAddressesPage"), 2);
  assert.equal(m.count("listDepositAddresses"), 0);
});

test("a failed or inconsistent aggregated page never triggers a full list and can be retried", async (t) => {
  const opts = { scheme: "aggregated-multikey", depositCount: 1, pageId: HASH };
  const m = await mock(opts);
  const { c, call } = await connect(m);
  t.after(async () => { await c.close(); m.srv.close(); });
  const page = { scheme: opts.scheme, tracking: false, offset: 0, depositCount: 1, addresses: [ADDR], indices: [0] };
  assert.equal((await call("xds_wallet_deposits")).err, true);
  for (const bad of [{ depositCount: 2 }, { offset: 1 }, { scheme: "single-key-index" },
    { tracking: true }, { addresses: [] }, { indices: [1] }, { indices: [] }]) {
    opts.page = { ...page, ...bad };
    assert.equal((await call("xds_wallet_deposits")).err, true);
  }
  opts.page = page;
  assert.deepEqual((await call("xds_wallet_deposits")).data.deposits, [{ index: 0, address: ADDR }]);
  assert.equal(m.count("listDepositAddresses"), 0);
});

test("legacy walletd pages full aggregated addresses with or without registration", async (t) => {
  const list = { addresses: ["tdisc1" + "a".repeat(5038), "tdisc1" + "b".repeat(5038)], indices: [0, 1] };
  const opts = { scheme: "aggregated-multikey", depositCount: 2, list };
  const m = await mock(opts);
  const { c, call } = await connect(m, { XDS_MCP_PERMISSIONS: "read" });
  t.after(async () => { await c.close(); m.srv.close(); });
  const first = await call("xds_wallet_deposits", { limit: 1 });
  assert.equal(first.err, false);
  assert.equal(first.data.account_number, null);
  assert.deepEqual(first.data.deposits, [{ index: 0, address: list.addresses[0] }]);
  opts.account = "101-1-GOOD-C";
  const last = await call("xds_wallet_deposits", { offset: 1, limit: 3 });
  assert.equal(last.data.account_number, opts.account);
  assert.equal(last.data.deposit_count, 2);
  assert.equal(last.data.offset, 1);
  assert.deepEqual(last.data.deposits, [{ index: 1, address: list.addresses[1] }]);
  assert.deepEqual((await call("xds_wallet_deposits", { offset: 2 })).data.deposits, []);
  opts.depositCount = 0;
  assert.deepEqual((await call("xds_wallet_deposits")).data.deposits, []);
  assert.equal(m.count("listDepositAddresses"), 2);
  assert.equal(m.count("listDepositAddressesPage"), 0);
});

test("aggregated deposit listing rejects incomplete or stale results and can retry", async (t) => {
  const opts = { scheme: "aggregated-multikey", depositCount: 1, list: { addresses: [ADDR], indices: [] } };
  const m = await mock(opts);
  const { c, call } = await connect(m);
  t.after(async () => { await c.close(); m.srv.close(); });
  assert.equal((await call("xds_wallet_deposits")).err, true);
  opts.list = { addresses: [ADDR, ADDR], indices: [0, 1] };
  assert.equal((await call("xds_wallet_deposits")).err, true);
  opts.list = { addresses: [ADDR], indices: [0] };
  assert.deepEqual((await call("xds_wallet_deposits")).data.deposits, [{ index: 0, address: ADDR }]);
  opts.tracking = true;
  assert.match((await call("xds_wallet_deposits")).text, /view-only/);
  assert.equal(m.count("listDepositAddresses"), 3);
});

test("single-key deposits require registration and keep walletd's guarded page and indices", async (t) => {
  const opts = { scheme: "single-key-index", depositCount: 2 };
  const m = await mock(opts);
  const { c, call } = await connect(m, { XDS_MCP_PERMISSIONS: "read" });
  t.after(async () => { await c.close(); m.srv.close(); });
  const args = { offset: 1, limit: 1 };
  assert.deepEqual((await call("xds_wallet_deposits", args)).data.deposits, []);
  assert.equal(m.count("listDepositAddressesPage"), 0);
  opts.account = "101-1-GOOD-C";
  assert.equal((await call("xds_wallet_deposits", args)).err, true);
  opts.page = { accountNumber: opts.account, offset: 1, addresses: ["101-1-GOOD-2-C"], indices: [2] };
  const page = await call("xds_wallet_deposits", args);
  assert.deepEqual(page.data.deposits, [{ index: 2, address: opts.page.addresses[0] }]);
  assert.deepEqual(m.calls.at(-1).params, { ...args, expectedAccountNumber: opts.account, expectedDepositCount: 2 });
  assert.equal(m.count("listDepositAddresses"), 0);
});

test("each permission adds only its own tools, and none is the default", async () => {
  const m = await mock();
  const names = async (p) => {
    const { c } = await connect(m, { XDS_MCP_PERMISSIONS: p });
    const { tools } = await c.listTools();
    await c.close();
    return tools.filter((t) => !t.annotations.readOnlyHint).map((t) => t.name).sort();
  };
  assert.deepEqual(await names(""), []);
  assert.deepEqual(await names("sign"), ["xds_wallet_sign_message"]);
  assert.deepEqual(await names("broadcast"), ["xds_broadcast_transaction"]);
  assert.deepEqual(await names("send"), ["xds_wallet_consolidate", "xds_wallet_send_payment"]);
  assert.deepEqual(await names("manage"), ["xds_wallet_create_deposit", "xds_wallet_register_account", "xds_wallet_rescan", "xds_wallet_save"]);
  m.srv.close();
});

test("a payment goes prepare, confirm, send; the quote works once; signed bytes stay inside", async () => {
  const m = await mock();
  const { c, asked, call } = await connect(m);
  const q = await call("xds_wallet_prepare_payment", pay("9.50"));
  assert.equal(q.err, false, q.text);
  assert.equal(q.data.total_xds, "9.51");
  assert.ok(!q.text.includes("SIGNEDBYTES"));
  assert.equal(m.count("sendTransaction"), 0);
  const s = await call("xds_wallet_send_payment", { quote_id: q.data.quote_id });
  assert.equal(s.err, false, s.text);
  assert.equal(s.data.payment_proofs[0].proof, "proof1");
  assert.match(asked[0], /9\.50 XDS to tdisc1recipient/);
  assert.match(asked[0], /total 9\.51 XDS/);
  assert.deepEqual(m.calls.find((x) => x.m === "sendTransaction").params, { transfers: [{ address: ADDR, amount: 950 }], fee: 1 });
  assert.equal((await call("xds_wallet_send_payment", { quote_id: q.data.quote_id })).err, true);
  assert.equal(m.count("sendTransaction"), 1);
  await c.close(); m.srv.close();
});

test("limits hold, also after a restart", async () => {
  const m = await mock();
  const env = { XDS_MCP_STATE_DIR: mkdtempSync(join(tmpdir(), "xds-")) };
  let s = await connect(m, env);
  assert.match((await s.call("xds_wallet_prepare_payment", pay("10.00"))).text, /per-payment limit/);
  // Two quotes that each fit the day but not together: the second must fail at send time.
  const a = await s.call("xds_wallet_prepare_payment", pay("8"));
  const b = await s.call("xds_wallet_prepare_payment", pay("7.5"));
  assert.equal((await s.call("xds_wallet_send_payment", { quote_id: a.data.quote_id })).err, false);
  assert.match((await s.call("xds_wallet_send_payment", { quote_id: b.data.quote_id })).text, /24-hour limit/);
  await s.c.close();
  s = await connect(m, env);
  assert.match((await s.call("xds_wallet_prepare_payment", pay("7.5"))).text, /24-hour limit/);
  assert.equal((await s.call("xds_wallet_spending")).data.used_24h_xds, "8.01");
  const again = await s.call("xds_wallet_prepare_payment", pay("6"));
  assert.equal(again.data.warnings.length, 0);
  assert.equal(m.count("sendTransaction"), 1);
  await s.c.close(); m.srv.close();
});

test("a repeat of a recent payment is flagged to the user", async () => {
  const m = await mock();
  const { c, asked, call } = await connect(m);
  for (let i = 0; i < 2; i++) {
    const q = await call("xds_wallet_prepare_payment", pay("2"));
    await call("xds_wallet_send_payment", { quote_id: q.data.quote_id });
  }
  assert.ok(!asked[0].includes("WARNING"));
  assert.match(asked[1], /WARNING: The same payment was already sent/);
  await c.close(); m.srv.close();
});

test("bad destinations and amounts are refused before walletd builds anything", async () => {
  const m = await mock();
  const { c, call } = await connect(m);
  assert.match((await call("xds_wallet_prepare_payment", pay("1", "5"))).text, /bare number/);
  assert.match((await call("xds_wallet_prepare_payment", pay("1", " 0 "))).text, /bare number/);
  assert.match((await call("xds_wallet_prepare_payment", pay("1", "disc1mainnet"))).text, /not a valid destination/);
  assert.match((await call("xds_wallet_prepare_payment", pay("1", "101-1-EVIL-C"))).text, /fingerprint does not match/);
  assert.equal((await call("xds_wallet_prepare_payment", pay("1", "101-1-GOOD-C"))).err, false);
  const built = m.count("prepareTransaction");
  for (const x of ["0", "0.00", "-1", "1e3", "1.234", "1,5", "abc", ""]) {
    assert.equal((await call("xds_wallet_prepare_payment", pay(x))).err, true, x);
  }
  assert.equal(m.count("prepareTransaction"), built);
  await c.close(); m.srv.close();
});

test("the operator's destination list is enforced", async () => {
  const m = await mock();
  const { c, call } = await connect(m, { XDS_SEND_ALLOW_TO: "tdisc1friend" });
  assert.match((await call("xds_wallet_prepare_payment", pay("1"))).text, /allowed destinations/);
  assert.equal((await call("xds_wallet_prepare_payment", pay("1", "tdisc1friend"))).err, false);
  await c.close(); m.srv.close();
});

test("no yes from the user, no send", async () => {
  const m = await mock();
  for (const [answer, want] of [[false, /did not approve/], [null, /cannot show the question/]]) {
    const { c, call } = await connect(m, {}, answer);
    const q = await call("xds_wallet_prepare_payment", pay("1"));
    assert.match((await call("xds_wallet_send_payment", { quote_id: q.data.quote_id })).text, want);
    assert.match((await call("xds_wallet_sign_message", { message: "hi" })).text, want);
    assert.match((await call("xds_broadcast_transaction", { transaction_hex: "00ff" })).text, want);
    assert.match((await call("xds_wallet_consolidate")).text, want);
    assert.equal((await call("xds_wallet_spending")).data.used_24h_xds, "0.00");
    await c.close();
  }
  for (const x of ["sendTransaction", "signMessage", "/sendrawtransaction", "consolidateOutputs"]) assert.equal(m.count(x), 0, x);
  // XDS_CONFIRM=client hands the question to the client's own approval.
  const { c, call } = await connect(m, { XDS_CONFIRM: "client" }, null);
  const q = await call("xds_wallet_prepare_payment", pay("1"));
  assert.equal((await call("xds_wallet_send_payment", { quote_id: q.data.quote_id })).err, false);
  await c.close(); m.srv.close();
});

test("an unknown outcome stays counted and tells the agent not to retry", async () => {
  const m = await mock({ hang: true });
  const { c, call } = await connect(m);
  const q = await call("xds_wallet_prepare_payment", pay("3"));
  const s = await call("xds_wallet_send_payment", { quote_id: q.data.quote_id });
  assert.equal(s.err, true);
  assert.match(s.text, /MAY still have gone out/);
  const log = (await call("xds_wallet_spending")).data;
  assert.equal(log.used_24h_xds, "3.01");
  assert.equal(log.entries[0].outcome, "unknown");
  assert.match((await call("xds_wallet_prepare_payment", pay("3"))).text, /outcome unknown/);
  await c.close(); m.srv.close();
});

test("view-only, unsynced, wrong-network and short wallets cannot prepare", async () => {
  for (const [opts, want] of [[{ tracking: true }, /view-only/], [{ syncing: true }, /still syncing/], [{ mainnet: true }, /mainnet wallet/], [{ poor: true }, /Insufficient funds/]]) {
    const m = await mock(opts);
    const { c, call } = await connect(m);
    assert.match((await call("xds_wallet_prepare_payment", pay("1"))).text, want);
    await c.close(); m.srv.close();
  }
});

test("a service wallet gets an explicit change address", async () => {
  const m = await mock({ addresses: 4 });
  const { c, call } = await connect(m);
  assert.equal((await call("xds_wallet_prepare_payment", pay("1"))).data.change_address, "tdisc1own");
  assert.equal((await call("xds_wallet_prepare_payment", pay("1", ADDR, { from: ["2"] }))).data.change_address, null);
  await c.close(); m.srv.close();
});

test("a slow registration runs in the background and starts only once", async () => {
  const m = await mock({ grindMs: 7000 });
  const { c, call } = await connect(m, { XDS_TIMEOUT_MS: "1000" });
  assert.equal((await call("xds_wallet_register_account")).data.state, "working");
  assert.equal((await call("xds_wallet_register_account")).data.state, "working");
  await new Promise((ok) => setTimeout(ok, 2500));
  assert.deepEqual((await call("xds_wallet_register_account")).data, { state: "submitted", transaction_hash: HASH });
  assert.equal(m.count("registerAccount"), 1);
  await c.close(); m.srv.close();
});

test("a wallet that is down is a certain non-send and frees the limit", async () => {
  const m = await mock();
  const { c, call } = await connect(m);
  const q = await call("xds_wallet_prepare_payment", pay("3"));
  m.srv.closeAllConnections(); await new Promise((ok) => m.srv.close(ok));
  assert.match((await call("xds_wallet_send_payment", { quote_id: q.data.quote_id })).text, /^Not sent/);
  assert.equal((await call("xds_wallet_spending")).data.used_24h_xds, "0.00");
  await c.close();
});

test("a damaged journal stops sending", async () => {
  const m = await mock();
  const dir = mkdtempSync(join(tmpdir(), "xds-"));
  const { c, call } = await connect(m, { XDS_MCP_STATE_DIR: dir });
  const q = await call("xds_wallet_prepare_payment", pay("1"));
  await call("xds_wallet_send_payment", { quote_id: q.data.quote_id });
  const f = join(dir, readdirSync(dir).find((x) => x.endsWith(".jsonl")));
  writeFileSync(f, readFileSync(f, "utf8") + "{garbage\n");
  assert.match((await call("xds_wallet_prepare_payment", pay("1"))).text, /damaged/);
  await c.close(); m.srv.close();
});

test("concurrent sends cannot overrun the daily limit", async () => {
  const { Ledger } = await import("../dist/spend.js");
  const policy = { maxPerPayment: 1000n, maxPerDay: 1000n, stateDir: mkdtempSync(join(tmpdir(), "xds-")) };
  const cfg = { network: "testnet", wallet: { url: "x" } };
  const got = await Promise.allSettled(Array.from({ length: 20 }, () => new Ledger(policy, cfg).reserve(300n, "payment", [])));
  assert.equal(got.filter((x) => x.status === "fulfilled").length, 3);
  assert.equal(new Ledger(policy, cfg).spent24h(), 900n);
});

test("keys, export, reset and node control stay unreachable with every permission", async () => {
  const { NodeClient, WalletClient } = await import("../dist/rpc.js");
  const { PERMISSIONS } = await import("../dist/config.js");
  const all = new Set(PERMISSIONS);
  const w = new WalletClient({ url: "http://127.0.0.1:1" }, 100, all);
  const n = new NodeClient({ url: "http://127.0.0.1:1" }, 100, all);
  for (const x of ["getSpendKeys", "getMnemonicSeed", "getViewKey", "getTrackingKey", "export", "reset", "createAddress", "deleteAddress", "deletePaymentProof", "constructor", "toString"]) {
    assert.throws(() => w.call(x), /not allowed/, x);
  }
  for (const x of ["/start_mining", "/stop_mining", "/stop_daemon", "constructor"]) await assert.rejects(() => n.get(x), /not allowed/, x);
  assert.throws(() => n.call("resync_to_majority"), /not allowed/);
});

test("configuration mistakes fail at start", async () => {
  const { loadConfig } = await import("../dist/config.js");
  const with_ = (env, argv = []) => {
    const old = { ...process.env };
    Object.assign(process.env, env);
    try { return loadConfig(argv); } finally { process.env = old; }
  };
  const base = { XDS_WALLETD_URL: "default", XDS_MCP_PERMISSIONS: "send" };
  assert.throws(() => with_(base), /XDS_SEND_MAX_PER_PAYMENT/);
  assert.throws(() => with_({ XDS_MCP_PERMISSIONS: "sned" }), /Unknown permission/);
  assert.throws(() => with_({ XDS_MCP_PERMISSIONS: "sign" }), /needs a wallet/);
  assert.throws(() => with_({ ...base, XDS_SEND_MAX_PER_PAYMENT: "1", XDS_SEND_MAX_PER_DAY: "lots" }), /not an XDS amount/);
  assert.throws(() => with_({ XDS_MCP_PERMISSIONS: "broadcast" }, ["--http"]), /XDS_MCP_HTTP_TOKEN/);
});

test("HTTP on loopback refuses foreign Host names and missing tokens", { timeout: 15000 }, async (t) => {
  const p = spawn(process.execPath, ["dist/index.js", "--http", "0"], { env: { PATH: process.env.PATH, XDS_MCP_HTTP_TOKEN: "tok" }, stdio: ["ignore", "ignore", "pipe"] });
  t.after(() => p.kill());

  // Wait for the bound port, not an unrelated warning or bind error on stderr.
  let port;
  const startup = [];
  for await (const line of createInterface({ input: p.stderr })) {
    startup.push(line);
    const ready = /^discrete-mcp \S+: HTTP on http:\/\/127\.0\.0\.1:(\d+)\/mcp /.exec(line);
    if (ready) {
      port = Number(ready[1]);
      break;
    }
  }
  assert.ok(port > 0, "MCP did not report a listening port:\n" + startup.join("\n"));
  const { request } = await import("node:http");
  const hit = (headers) => new Promise((ok, no) => {
    const r = request({ host: "127.0.0.1", port, path: "/mcp", method: "POST", headers }, (res) => { res.resume(); ok(res.statusCode); });
    r.on("error", no);
    r.end("{}");
  });
  assert.equal(await hit({ Host: "evil.example", Authorization: "Bearer tok" }), 403);
  assert.equal(await hit({ Authorization: "Bearer nope" }), 401);
  assert.notEqual(await hit({ Authorization: "Bearer tok" }), 401);
});
