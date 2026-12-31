import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { Config } from "./config.js";
import { NodeClient, WalletClient } from "./rpc.js";
import { fail, iso, ok, parseAccountNumber, TARGET_SECONDS, xds } from "./format.js";

const READ_ONLY = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true } as const;
export const HASH = z.string().regex(/^[0-9a-fA-F]{64}$/, "64 hex characters");

export function wrap<A>(fn: (a: A) => Promise<ReturnType<typeof ok>>) {
  return async (a: A) => {
    try {
      return await fn(a);
    } catch (e) {
      return fail(e);
    }
  };
}

/**
 * Is this string something that can be paid on the node's network? An account number
 * must resolve on chain to a registration whose fingerprint matches the one written in it.
 */
export async function checkDestination(node: NodeClient, address: string): Promise<{ payable: boolean; reason?: string }> {
  const v = await node.call("validateaddress", { address });
  if (!v.is_valid) return { payable: false, reason: "not a valid destination on this network" };
  if (/^t?disc1/.test(address)) return { payable: true };
  const coords = parseAccountNumber(address);
  if (!coords) return { payable: false, reason: "not a PQ address or account number" };
  const r = await node.call("resolveaccountnumber", { block_height: coords.height, tx_index: coords.txIndex });
  if (!r.found) return { payable: false, reason: "no registration found for that account number (it may be less than 10 blocks deep)" };
  if (String(r.account_number ?? "").split("-")[2] !== address.split("-")[2]) {
    return { payable: false, reason: "the account number's fingerprint does not match its registration" };
  }
  return { payable: true };
}

function header(h: any) {
  return {
    height: h.height,
    hash: h.hash,
    prev_hash: h.prev_hash,
    time: iso(h.timestamp),
    confirmations: typeof h.depth === "number" ? h.depth + 1 : null,
    difficulty: h.difficulty,
    reward_xds: xds(h.reward),
    orphan: h.orphan_status,
    version: `${h.major_version}.${h.minor_version}`,
  };
}

export function registerNodeTools(server: McpServer, node: NodeClient, cfg: Config) {
  server.registerTool(
    "xds_network_status",
    {
      title: "Discrete network status",
      description:
        "Current state of the Discrete (XDS) chain as seen by the configured node: height, top block, difficulty and estimated network hashrate, " +
        "next block reward, minimum fee, mempool size, peers, finality and any upgrade or fork warnings. Start here for any question about the network.",
      inputSchema: {},
      annotations: READ_ONLY,
    },
    wrap(async () => {
      const i = await node.get("/getinfo");
      const data = {
        network: cfg.network,
        node_version: i.version,
        height: i.height,
        top_block_hash: i.top_block_hash,
        synchronized: i.last_known_block_index ? i.height >= i.last_known_block_index : null,
        known_network_height: i.last_known_block_index,
        difficulty: i.difficulty,
        est_hashrate_hs: Math.round(Number(i.difficulty) / TARGET_SECONDS),
        block_target_seconds: TARGET_SECONDS,
        next_reward_xds: xds(i.next_reward),
        min_fee_xds: xds(i.min_fee),
        supply_generated_xds: xds(i.already_generated_coins),
        transactions_total: i.transactions_count,
        mempool_size: i.transactions_pool_size,
        registered_account_numbers: i.registered_account_numbers_count,
        alt_blocks: i.alt_blocks_count,
        peers: { outgoing: i.outgoing_connections_count, incoming: i.incoming_connections_count },
        block_major_version: i.block_major_version,
        finality: {
          finalized_height: i.finalized_height,
          finalized_hash: i.finalized_hash,
          max_reorg_depth: i.max_reorg_depth,
          deep_reorg_protection: i.deep_reorg_protection,
          fork_warning: i.finality_fork_warning || null,
          hint: i.finality_hint || null,
        },
        upgrade_warning: i.upgrade_warning || null,
        upgrade_hint: i.upgrade_hint || null,
        node_started: iso(i.start_time),
      };
      const warn = data.finality.fork_warning || data.upgrade_warning ? " Node reports a warning, see below." : "";
      return ok(data, `XDS ${cfg.network} at height ${data.height}, difficulty ${data.difficulty} (~${data.est_hashrate_hs} H/s).${warn}`);
    }),
  );

  server.registerTool(
    "xds_get_block",
    {
      title: "Get a block",
      description:
        "Look up one Discrete block by height or hash. Returns the header (time, difficulty, reward, depth). " +
        "Set include_transactions to also get the block's transaction list.",
      inputSchema: {
        height: z.number().int().nonnegative().optional().describe("Block height"),
        hash: HASH.optional().describe("Block hash"),
        include_transactions: z.boolean().optional().default(false),
      },
      annotations: READ_ONLY,
    },
    wrap(async ({ height, hash, include_transactions }) => {
      if ((height === undefined) === (hash === undefined)) throw new Error("Give exactly one of height or hash");
      const hdr = hash
        ? await node.call("getblockheaderbyhash", { hash })
        : await node.call("getblockheaderbyheight", { height });
      const out: any = header(hdr.block_header);
      if (include_transactions) {
        const d = hash
          ? await node.call("getblockbyhash", { hash })
          : await node.call("getblockbyheight", { blockHeight: height });
        const b = d.block ?? {};
        out.size_bytes = b.blockSize;
        out.transactions = (b.transactions ?? []).map((t: any, k: number) => ({
          hash: t.hash,
          coinbase: k === 0,
          fee_xds: xds(t.fee),
          amount_out_xds: xds(t.totalOutputsAmount),
          size: t.size,
        }));
      }
      return ok(out, `Block ${out.height} (${out.time}), ${out.confirmations} confirmations.`);
    }),
  );

  server.registerTool(
    "xds_list_blocks",
    {
      title: "List recent blocks",
      description:
        `List Discrete blocks going backwards from a height (default: the tip). At most ${cfg.maxRange} blocks. ` +
        "Each entry has height, hash, time, transaction count, size and difficulty.",
      inputSchema: {
        from_height: z.number().int().nonnegative().optional().describe("Start height, counting down; default the top block"),
        count: z.number().int().min(1).max(30).optional().default(10).describe("How many blocks (node caps this at 30)"),
      },
      annotations: READ_ONLY,
    },
    wrap(async ({ from_height, count }) => {
      let h = from_height;
      if (h === undefined) h = (await node.call("getblockcount")).count - 1;
      const r = await node.call("getblockslist", { height: h, count: count - 1 });
      const blocks = (r.blocks ?? []).slice(0, count).map((b: any) => ({
        height: b.height,
        hash: b.hash,
        time: iso(b.timestamp),
        txs: b.transactions_count,
        size: b.cumulative_size,
        difficulty: b.difficulty,
      }));
      return ok({ blocks }, `${blocks.length} blocks from ${h} down.`);
    }),
  );

  server.registerTool(
    "xds_get_transaction",
    {
      title: "Get a transaction",
      description:
        "Look up a Discrete transaction by hash: block, confirmations, fee, total output, size, input and output counts. " +
        "Amounts of individual outputs to a recipient are not public; use xds_check_payment_proof to confirm a payment.",
      inputSchema: { hash: HASH },
      annotations: READ_ONLY,
    },
    wrap(async ({ hash }) => {
      const r = await node.call("gettransaction", { hash });
      const t = r.transaction ?? r;
      const tip = (await node.call("getblockcount")).count;
      const inBlock = t.inBlockchain ?? t.blockIndex !== undefined;
      const data = {
        hash: t.hash,
        in_blockchain: inBlock,
        block_height: t.blockIndex,
        block_hash: t.blockHash,
        confirmations: inBlock && typeof t.blockIndex === "number" ? Math.max(0, tip - t.blockIndex) : 0,
        time: iso(t.timestamp),
        fee_xds: xds(t.fee),
        amount_out_xds: xds(t.totalOutputsAmount),
        size: t.size,
        inputs: t.inputs?.length,
        outputs: t.outputs?.length,
        unlock_height: t.unlockHeight || undefined,
        payment_id: t.paymentId && !/^0+$/.test(t.paymentId) ? t.paymentId : undefined,
      };
      return ok(data, inBlock ? `In block ${data.block_height}, ${data.confirmations} confirmations.` : "Not in a block yet.");
    }),
  );

  server.registerTool(
    "xds_mempool",
    {
      title: "Pending transactions",
      description: "Transactions waiting in the configured node's mempool, with fee, size and how long ago each arrived.",
      inputSchema: {},
      annotations: READ_ONLY,
    },
    wrap(async () => {
      const r = await node.call("gettransactionspool");
      const now = Date.now() / 1000;
      const txs = (r.transactions ?? []).slice(0, cfg.maxRange).map((t: any) => ({
        hash: t.hash,
        fee_xds: xds(t.fee),
        amount_out_xds: xds(t.amount_out),
        size: t.size,
        waiting_seconds: t.receive_time ? Math.round(now - t.receive_time) : null,
      }));
      return ok({ count: (r.transactions ?? []).length, transactions: txs }, `${txs.length} transactions pending.`);
    }),
  );

  server.registerTool(
    "xds_search",
    {
      title: "Search the chain",
      description: "Search by block height, block hash, transaction hash or payment id, the same way the node's built-in explorer does.",
      inputSchema: { query: z.string().min(1).max(200) },
      annotations: READ_ONLY,
    },
    wrap(async ({ query }) => {
      const r = await node.call("search", { query });
      return ok({ query, result: r.result }, r.result ? `Found: ${r.result}` : "Nothing found.");
    }),
  );

  server.registerTool(
    "xds_validate_address",
    {
      title: "Validate an address or account number",
      description:
        `Check whether a string is a valid Discrete ${cfg.network} destination: a bech32m PQ address (${cfg.network === "testnet" ? "tdisc1…" : "disc1…"}) ` +
        "or an H-I-A-C / H-I-A-T-C account number (check character verified). Does not look the account up on chain; use xds_resolve_account_number for that.",
      inputSchema: { address: z.string().min(1).max(8000) },
      annotations: READ_ONLY,
    },
    wrap(async ({ address }) => {
      const r = await node.call("validateaddress", { address });
      const kind = !r.is_valid ? null : /^t?disc1/.test(address) ? "pq_address" : "account_number";
      return ok({ valid: r.is_valid, kind }, r.is_valid ? `Valid ${kind}.` : "Not a valid Discrete destination on this network.");
    }),
  );

  server.registerTool(
    "xds_resolve_account_number",
    {
      title: "Resolve an account number",
      description:
        "Resolve an H-I-A-C or H-I-A-T-C account number to its on-chain registration and confirm the fingerprint A matches. " +
        "Use before telling a user an account number is payable. Account numbers resolve once their registration is 10 blocks deep.",
      inputSchema: { account_number: z.string().min(5).max(64) },
      annotations: READ_ONLY,
    },
    wrap(async ({ account_number }) => {
      const v = await node.call("validateaddress", { address: account_number });
      const coords = parseAccountNumber(account_number);
      if (!v.is_valid || !coords) return ok({ valid: false, found: false }, "Not a valid account number (bad format or check character).");
      const r = await node.call("resolveaccountnumber", { block_height: coords.height, tx_index: coords.txIndex });
      const parts = account_number.trim().split("-");
      const canon = String(r.account_number ?? "");
      const fpMatch = r.found ? canon.split("-")[2] === parts[2] : false;
      const data = {
        valid: true,
        found: !!r.found,
        registered_at: coords,
        canonical_account_number: r.found ? canon : null,
        fingerprint_matches: fpMatch,
        deposit_index: parts.length === 5 ? Number(parts[3]) : null,
        payable: !!r.found && fpMatch,
      };
      const msg = !r.found
        ? "No registration at those coordinates yet (it may be less than 10 blocks deep)."
        : fpMatch
          ? `Registered; resolves to ${canon}.`
          : "A registration exists at those coordinates but its fingerprint does NOT match. Do not pay to this number.";
      return ok(data, msg);
    }),
  );

  server.registerTool(
    "xds_check_payment_proof",
    {
      title: "Check a payment proof",
      description:
        "Verify a payment proof for a transaction to a destination. Confirms the outputs are spendable by the destination's spend key and reports the amount and confirmations. " +
        "It never establishes which deposit subaddress (T) received the funds: route_verified is always false, so do not credit a specific invoice from this alone.",
      inputSchema: {
        transaction_hash: HASH,
        destination: z.string().min(1).max(8000).describe("PQ address or account number the payment was made to"),
        proof: z.string().min(1).max(20000).describe("The proof string from the sender's wallet"),
      },
      annotations: READ_ONLY,
    },
    wrap(async ({ transaction_hash, destination, proof }) => {
      const r = await node.call("checktransactionproof", {
        transaction_id: transaction_hash,
        destination_address: destination,
        signature: proof,
      });
      const data = {
        spend_authority_valid: r.spend_authority_valid,
        signature_valid: r.signature_valid,
        route_verified: r.route_verified,
        received_xds: xds(r.received_amount),
        confirmations: r.confirmations,
        output_indices: r.output_indices,
      };
      return ok(
        data,
        r.spend_authority_valid
          ? `Proof valid: ${data.received_xds} XDS to that destination, ${r.confirmations} confirmations. Deposit route not verified.`
          : "Proof is not valid for that transaction and destination.",
      );
    }),
  );

  server.registerTool(
    "xds_verify_message",
    {
      title: "Verify a signed message",
      description: "Check an ML-DSA message signature made by the owner of a Discrete PQ address.",
      inputSchema: {
        address: z.string().min(1).max(8000),
        message: z.string().max(100000),
        signature: z.string().min(1).max(20000),
      },
      annotations: READ_ONLY,
    },
    wrap(async ({ address, message, signature }) => {
      const r = await node.call("verifymessage", { address, message, signature });
      return ok({ valid: r.sig_valid }, r.sig_valid ? "Signature is valid for that address." : "Signature is NOT valid.");
    }),
  );

  server.registerTool(
    "xds_chain_stats",
    {
      title: "Chain statistics over a range",
      description:
        `Per-block difficulty, reward, size, transaction count and timing over a height range (at most ${cfg.maxRange} blocks), ` +
        "plus averages: mean block time, mean difficulty, estimated hashrate. Useful for miners and for spotting difficulty swings.",
      inputSchema: {
        start_height: z.number().int().nonnegative().optional(),
        end_height: z.number().int().nonnegative().optional().describe("Default: the top block"),
        blocks: z.number().int().min(2).optional().describe("Instead of start_height: this many blocks ending at end_height"),
      },
      annotations: READ_ONLY,
    },
    wrap(async ({ start_height, end_height, blocks }) => {
      const top = (await node.call("getblockcount")).count - 1;
      const end = Math.min(end_height ?? top, top);
      const n = Math.min(blocks ?? (start_height !== undefined ? end - start_height + 1 : 30), cfg.maxRange);
      const start = Math.max(0, start_height !== undefined && blocks === undefined ? Math.max(start_height, end - cfg.maxRange + 1) : end - n + 1);
      const r = await node.call("getstatsinrange", { start_height: start, end_height: end });
      const s = (r.stats ?? []) as any[];
      const rows = s.map((b) => ({
        height: b.height,
        time: iso(b.timestamp),
        difficulty: b.difficulty,
        reward_xds: xds(b.reward),
        txs: b.transactions_count,
        size: b.block_size,
      }));
      let summary: any = { blocks: rows.length, start_height: start, end_height: end };
      // Genesis carries a fixed historical timestamp, so time it only from block 1.
      const timed = s.filter((b) => b.height > 0);
      if (timed.length >= 2) {
        const gaps = timed.slice(1).map((b, k) => b.timestamp - timed[k].timestamp).sort((a, b) => a - b);
        const span = timed[timed.length - 1].timestamp - timed[0].timestamp;
        const meanDiff = timed.reduce((a, b) => a + Number(b.difficulty), 0) / timed.length;
        summary = {
          ...summary,
          mean_block_seconds: +(span / (timed.length - 1)).toFixed(1),
          median_block_seconds: gaps[Math.floor(gaps.length / 2)],
          target_block_seconds: TARGET_SECONDS,
          mean_difficulty: Math.round(meanDiff),
          est_hashrate_hs: Math.round(meanDiff / TARGET_SECONDS),
          min_difficulty: Math.min(...timed.map((b) => Number(b.difficulty))),
          max_difficulty: Math.max(...timed.map((b) => Number(b.difficulty))),
        };
      }
      return ok({ summary, blocks: rows }, `Blocks ${start}-${end}: mean block time ${summary.mean_block_seconds ?? "n/a"} s (target ${TARGET_SECONDS}).`);
    }),
  );

  server.registerTool(
    "xds_peers",
    {
      title: "Node peers",
      description: "The configured node's current connections (address, direction, height, state) and how many peers it knows. A node in restricted mode refuses this.",
      inputSchema: {},
      annotations: READ_ONLY,
    },
    wrap(async () => {
      const [c, p] = await Promise.all([node.get("/getconnections"), node.get("/getpeers")]);
      const connections = (c.connections ?? []).slice(0, cfg.maxRange).map((x: any) => ({
        address: `${x.remote_ip}:${x.remote_port}`,
        incoming: x.is_incoming,
        state: x.state,
        height: x.remote_blockchain_height,
        connected_since: iso(x.started),
      }));
      const known = { anchor: p.anchor_peers?.length ?? 0, white: p.white_peers?.length ?? 0, gray: p.gray_peers?.length ?? 0 };
      return ok({ connections, known_peers: known }, `${(c.connections ?? []).length} connections, ${known.white} known good peers.`);
    }),
  );

  server.registerTool(
    "xds_alt_blocks",
    {
      title: "Alternative blocks",
      description: "Blocks the configured node holds that are not on its main chain. Use to look into forks and orphaned blocks.",
      inputSchema: {},
      annotations: READ_ONLY,
    },
    wrap(async () => {
      const all = (await node.call("getaltblockslist")).alt_blocks ?? [];
      const blocks = all.slice(0, cfg.maxRange).map((b: any) => ({
        height: b.height, hash: b.hash, time: iso(b.timestamp), txs: b.transactions_count, size: b.cumulative_size, difficulty: b.difficulty,
      }));
      return ok({ count: all.length, blocks }, `${all.length} alternative blocks.`);
    }),
  );

  server.registerTool(
    "xds_find_by_payment_id",
    {
      title: "Transactions by payment id",
      description: "Hashes of all transactions on chain that carry a payment id. Anyone can put any payment id on a transaction, so this does not prove who paid or how much.",
      inputSchema: { payment_id: HASH },
      annotations: READ_ONLY,
    },
    wrap(async ({ payment_id }) => {
      const all = (await node.call("gettransactionhashesbypaymentid", { paymentId: payment_id })).transactionHashes ?? [];
      return ok({ count: all.length, transaction_hashes: all.slice(0, cfg.maxRange) }, `${all.length} transactions with that payment id.`);
    }),
  );

  server.registerTool(
    "xds_blocks_by_time",
    {
      title: "Blocks in a time window",
      description: `Hashes of blocks mined between two moments (at most ${cfg.maxRange}). Use to find what was happening on chain at a given time.`,
      inputSchema: {
        from: z.string().datetime({ offset: true }).describe("ISO 8601 with time zone, e.g. 2026-12-01T00:00:00Z"),
        to: z.string().datetime({ offset: true }),
      },
      annotations: READ_ONLY,
    },
    wrap(async ({ from, to }) => {
      const a = Math.floor(Date.parse(from) / 1000);
      const b = Math.floor(Date.parse(to) / 1000);
      if (a > b) throw new Error("'from' is after 'to'");
      const r = await node.call("getblockshashesbytimestamps", { timestampBegin: a, timestampEnd: b, limit: cfg.maxRange });
      const hashes = r.blockHashes ?? [];
      return ok({ total_in_window: r.count, block_hashes: hashes }, `${hashes.length} blocks between ${from} and ${to}.`);
    }),
  );
}

const TX_STATE = ["succeeded", "failed", "cancelled", "created", "deleted"];

function walletTx(t: any, tip?: number) {
  return {
    hash: t.transactionHash,
    state: TX_STATE[t.state] ?? t.state,
    block_height: t.blockIndex === 4294967295 ? null : t.blockIndex,
    confirmations: t.confirmations ?? (tip && t.blockIndex !== 4294967295 ? Math.max(0, tip - t.blockIndex) : 0),
    time: iso(t.timestamp),
    direction: t.amount >= 0 ? "in" : "out",
    amount_xds: xds(t.amount),
    fee_xds: xds(t.fee),
    coinbase: t.isBase,
    unlock_height: t.unlockHeight || undefined,
    payment_id: t.paymentId || undefined,
    transfers: (t.transfers ?? []).map((x: any) => ({
      address: x.address,
      amount_xds: xds(x.amount),
      type: ["usual", "donation", "change"][x.type] ?? x.type,
    })),
  };
}

export function registerWalletTools(server: McpServer, wallet: WalletClient, cfg: Config) {
  server.registerTool(
    "xds_wallet_status",
    {
      title: "Wallet sync status",
      description: "Whether the connected Discrete wallet (walletd) is synced: its block count, the node's, peers and the minimum fee.",
      inputSchema: {},
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    wrap(async () => {
      const s = await wallet.call("getStatus");
      const data = {
        wallet_blocks: s.blockCount,
        node_blocks: s.localDaemonBlockCount,
        network_blocks: s.knownBlockCount,
        synced: s.blockCount >= s.knownBlockCount - 1,
        peers: s.peerCount,
        min_fee_xds: xds(s.minimalFee),
        walletd_version: s.version,
      };
      return ok(data, data.synced ? "Wallet is synced." : `Wallet is syncing: ${s.blockCount} of ${s.knownBlockCount} blocks.`);
    }),
  );

  server.registerTool(
    "xds_wallet_balance",
    {
      title: "Wallet balance",
      description:
        "Spendable and locked XDS balance of the connected wallet, its receiving address and account number. " +
        "Pass deposit to get one deposit address's own balance (service wallets).",
      inputSchema: { deposit: z.string().max(8000).optional().describe("A deposit address or index, for its per-deposit balance") },
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    wrap(async ({ deposit }) => {
      const [b, a, acct] = await Promise.all([
        wallet.call("getBalance", deposit ? { address: deposit } : {}),
        deposit ? Promise.resolve(null) : wallet.call("getAddress"),
        deposit ? Promise.resolve(null) : wallet.call("getAccountStatus").catch(() => null),
      ]);
      const data: any = {
        available_xds: xds(b.availableBalance),
        locked_xds: xds(b.lockedAmount),
        scanned_height: b.scannedHeight,
      };
      if (a) data.address = a.address ?? a.pqAddress;
      if (acct) data.account_number = acct.registered ? acct.accountNumber : null;
      return ok(data, `Available ${data.available_xds} XDS, locked ${data.locked_xds} XDS.`);
    }),
  );

  server.registerTool(
    "xds_wallet_transactions",
    {
      title: "Wallet transaction history",
      description:
        `Incoming and outgoing transactions of the connected wallet over a block range (at most ${cfg.maxRange * 10} blocks per call, newest first). ` +
        "Default: roughly the last day. Filter by deposit address or payment id.",
      inputSchema: {
        last_blocks: z.number().int().min(1).optional().describe("How many recent blocks to cover (default 960, about a day)"),
        from_height: z.number().int().nonnegative().optional().describe("Instead of last_blocks: start here"),
        to_height: z.number().int().nonnegative().optional(),
        addresses: z.array(z.string().max(8000)).max(20).optional().describe("Only these deposit addresses"),
        payment_id: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
        include_pending: z.boolean().optional().default(true),
      },
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    wrap(async ({ last_blocks, from_height, to_height, addresses, payment_id, include_pending }) => {
      const s = await wallet.call("getStatus");
      const tip = s.blockCount;
      const cap = cfg.maxRange * 10;
      const end = Math.min(to_height ?? tip - 1, tip - 1);
      const start = Math.max(0, from_height !== undefined ? from_height : end - Math.min(last_blocks ?? 960, cap) + 1);
      const count = Math.min(end - start + 1, cap);
      const params: any = { firstBlockIndex: start, blockCount: count };
      if (addresses?.length) params.addresses = addresses;
      if (payment_id) params.paymentId = payment_id;
      const r = await wallet.call("getTransactions", params);
      const txs = (r.items ?? []).flatMap((blk: any) => blk.transactions ?? []).map((t: any) => walletTx(t, tip)).reverse();
      let pending: string[] = [];
      if (include_pending) pending = (await wallet.call("getUnconfirmedTransactionHashes", addresses?.length ? { addresses } : {})).transactionHashes ?? [];
      return ok(
        { range: { from_height: start, to_height: start + count - 1 }, transactions: txs, pending_hashes: pending },
        `${txs.length} transactions in blocks ${start}-${start + count - 1}, ${pending.length} pending.`,
      );
    }),
  );

  server.registerTool(
    "xds_wallet_transaction",
    {
      title: "One wallet transaction",
      description: "Full detail of one transaction as the connected wallet sees it: direction, amount, fee, transfers, confirmations.",
      inputSchema: { hash: HASH },
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    wrap(async ({ hash }) => {
      const r = await wallet.call("getTransaction", { transactionHash: hash });
      const t = walletTx(r.transaction);
      return ok(t, `${t.direction === "in" ? "Received" : "Sent"} ${t.amount_xds} XDS, ${t.state}, ${t.confirmations} confirmations.`);
    }),
  );

  server.registerTool(
    "xds_wallet_deposits",
    {
      title: "Deposit addresses",
      description:
        "Deposit addresses the connected service wallet has issued (scheme, count, a page of addresses). For merchants and exchanges.",
      inputSchema: {
        offset: z.number().int().nonnegative().optional().default(0),
        limit: z.number().int().min(1).max(100).optional().default(20),
      },
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    wrap(async ({ offset, limit }) => {
      const [scheme, acct] = await Promise.all([wallet.call("getDepositScheme"), wallet.call("getAccountStatus")]);
      const base = { scheme: scheme.scheme, view_only: !!scheme.tracking, deposit_count: scheme.depositCount };
      // Aggregated deposits are full PQ addresses, independent of registration.
      if (scheme.scheme === "aggregated-multikey") {
        const page = { ...base, account_number: acct.registered ? acct.accountNumber : null, offset };
        if (offset >= scheme.depositCount) {
          return ok({ ...page, deposits: [] }, "No deposit addresses on this page.");
        }
        if (scheme.tracking) throw new Error("A view-only wallet cannot derive aggregated deposit addresses.");
        // Only older servers omit the page ID. Never retry a rejected page as a full list.
        const paged = scheme.depositPageId !== undefined;
        const result = paged
          ? await wallet.call("listDepositAddressesPage", {
              offset, limit, expectedDepositPageId: scheme.depositPageId, expectedDepositCount: scheme.depositCount,
            })
          : await wallet.call("listDepositAddresses");
        const { addresses, indices } = result;
        const length = paged ? Math.min(limit, scheme.depositCount - offset) : scheme.depositCount;
        if ((paged && (result.scheme !== scheme.scheme || result.tracking !== false ||
            result.offset !== offset || result.depositCount !== scheme.depositCount)) ||
            !Array.isArray(addresses) || !Array.isArray(indices) ||
            addresses.length !== length || indices.length !== length) {
          throw new Error("Incomplete or changed deposit list. Request the page again.");
        }
        const start = paged ? 0 : offset;
        const deposits = addresses.slice(start, start + limit).map((address, i) => {
          const index = indices[start + i];
          if (paged && (index !== offset + i || typeof address !== "string" || !address)) {
            throw new Error("Invalid deposit page. Request the page again.");
          }
          return { index, address };
        });
        return ok({ ...page, deposits }, `${page.deposit_count} deposit addresses (${page.scheme}).`);
      }
      // Single-key numbers need registration. Keep walletd's account and count checks.
      if (!acct.registered || !acct.accountNumber) {
        return ok({ ...base, account_number: null, deposits: [] }, "This wallet has no registered account number yet, so it has no deposit addresses to list.");
      }
      if (scheme.depositCount === 0) {
        return ok({ ...base, account_number: acct.accountNumber, deposits: [] }, "No deposit addresses issued yet.");
      }
      const r = await wallet.call("listDepositAddressesPage", {
        offset, limit,
        expectedAccountNumber: acct.accountNumber,
        expectedDepositCount: scheme.depositCount,
      });
      const data = {
        ...base,
        account_number: r.accountNumber || acct.accountNumber,
        offset: r.offset,
        deposits: (r.addresses ?? []).map((a: string, k: number) => ({ index: r.indices?.[k], address: a })),
      };
      return ok(data, `${data.deposit_count} deposit addresses (${data.scheme}${data.view_only ? ", view-only" : ""}).`);
    }),
  );

  server.registerTool(
    "xds_wallet_payment_proofs",
    {
      title: "Proofs for a sent payment",
      description:
        "The payment proofs the connected wallet kept for a transaction it sent: destination, amount and a proof string for each recipient. " +
        "A proof lets anyone who has it confirm that payment with xds_check_payment_proof, so give it only to whom the user names.",
      inputSchema: { hash: HASH },
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    wrap(async ({ hash }) => {
      const e = (await wallet.call("getPaymentProofs", { transactionHash: hash })).entries ?? [];
      return ok(
        { proofs: e.map((p: any) => ({ address: p.address, amount_xds: xds(p.amount), state: p.state, proof: p.proof })) },
        e.length ? `${e.length} payment proofs.` : "The wallet has no proofs for that transaction.",
      );
    }),
  );

  server.registerTool(
    "xds_wallet_owns_address",
    {
      title: "Is this address ours?",
      description: "Whether an address or deposit number belongs to the connected wallet.",
      inputSchema: { address: z.string().min(1).max(8000) },
      annotations: { ...READ_ONLY, openWorldHint: false },
    },
    wrap(async ({ address }) => {
      const r = await wallet.call("hasAddress", { address });
      return ok({ is_ours: !!r.isOurs }, r.isOurs ? "Yes, it belongs to this wallet." : "No, it does not belong to this wallet.");
    }),
  );
}
