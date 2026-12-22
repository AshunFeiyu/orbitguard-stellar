import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { OrbitGuardClient, TESTNET_DEFAULTS } from '../src/sdk.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BIN_PATH = path.resolve(__dirname, '../bin/orbitguard-mcp.mjs');

const PASSKEY_UPSERT_TX =
  '1ada27ee7fdd1e9b2fb720d3a3cd33d2d269326080526c2318f8f59c0d09f12c';
const UNLISTED_ATTACKER =
  'GCSH6O5I7BZHUN5ZAAEJTDTKBKZNNNZ6Y4K6KEYWXBFYWOMOCSPAIMOI';

class McpStdioTestClient {
  constructor(framing = 'newline') {
    this.framing = framing;
    this.nextId = 1;
    this.pending = new Map();
    this.buffer = Buffer.alloc(0);
    this.stderrLines = [];
    this.child = spawn(process.execPath, [BIN_PATH], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    this.child.stdout.on('data', (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this._drain();
    });

    this.child.stderr.on('data', (chunk) => {
      this.stderrLines.push(chunk.toString('utf8'));
    });

    this.child.on('exit', (code) => {
      for (const [, waiter] of this.pending) {
        waiter.reject(new Error(`MCP child exited prematurely (code=${code})`));
      }
      this.pending.clear();
    });
  }

  _drain() {
    while (this.buffer.length > 0) {
      let offset = 0;
      while (
        offset < this.buffer.length &&
        (this.buffer[offset] === 0x0d || this.buffer[offset] === 0x0a)
      ) {
        offset += 1;
      }
      if (offset > 0) {
        this.buffer = this.buffer.subarray(offset);
      }
      if (this.buffer.length === 0) break;

      const prefix = this.buffer
        .subarray(0, Math.min(this.buffer.length, 32))
        .toString('ascii')
        .toLowerCase();

      let rawMsg = null;
      if (prefix.startsWith('content-length:')) {
        const headerEnd = this.buffer.indexOf('\r\n\r\n');
        if (headerEnd === -1) break;
        const headerText = this.buffer.subarray(0, headerEnd).toString('ascii');
        const match = /content-length\s*:\s*(\d+)/i.exec(headerText);
        assert.ok(match, `Invalid Content-Length header: ${headerText}`);
        const len = Number.parseInt(match[1], 10);
        const bodyStart = headerEnd + 4;
        if (this.buffer.length < bodyStart + len) break;
        rawMsg = this.buffer.subarray(bodyStart, bodyStart + len).toString('utf8');
        this.buffer = this.buffer.subarray(bodyStart + len);
      } else {
        const nlIdx = this.buffer.indexOf(0x0a);
        if (nlIdx === -1) break;
        rawMsg = this.buffer.subarray(0, nlIdx).toString('utf8').replace(/\r$/, '').trim();
        this.buffer = this.buffer.subarray(nlIdx + 1);
      }

      if (!rawMsg) continue;
      const parsed = JSON.parse(rawMsg);
      const waiter = this.pending.get(parsed.id);
      if (waiter) {
        this.pending.delete(parsed.id);
        clearTimeout(waiter.timer);
        waiter.resolve(parsed);
      }
    }
  }

  _writeFrame(obj) {
    const json = JSON.stringify(obj);
    if (this.framing === 'content-length') {
      const bytes = Buffer.byteLength(json, 'utf8');
      this.child.stdin.write(`Content-Length: ${bytes}\r\n\r\n${json}`);
    } else {
      this.child.stdin.write(`${json}\n`);
    }
  }

  notify(method, params) {
    const msg = { jsonrpc: '2.0', method };
    if (params !== undefined) msg.params = params;
    this._writeFrame(msg);
  }

  request(method, params, timeoutMs = 25_000) {
    const id = this.nextId++;
    const msg = { jsonrpc: '2.0', id, method };
    if (params !== undefined) msg.params = params;

    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`Timeout waiting for MCP response to ${method} (id=${id})`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this._writeFrame(msg);
    });
  }

  async callTool(name, args = {}) {
    const res = await this.request('tools/call', { name, arguments: args });
    assert.equal(res.error, undefined, `Tool ${name} returned JSON-RPC error: ${JSON.stringify(res.error)}`);
    assert.equal(res.result.isError, false, `Tool ${name} returned isError=true: ${JSON.stringify(res.result)}`);
    assert.ok(Array.isArray(res.result.content) && res.result.content.length > 0);
    assert.equal(res.result.content[0].type, 'text');
    return JSON.parse(res.result.content[0].text);
  }

  async close() {
    this.child.stdin.end();
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        this.child.kill('SIGTERM');
        resolve();
      }, 2_000);
      this.child.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }
}

async function runTests() {
  const results = [];
  const record = (name, detail) => {
    results.push({ name, detail });
    console.log(`  PASS  ${name} — ${detail}`);
  };

  console.log('=== @orbitguard/mcp Live Stellar Testnet E2E Suite ===');

  // -------------------------------------------------------------------------
  // Suite A: Newline-delimited JSON stdio transport (Claude Desktop / Codex)
  // -------------------------------------------------------------------------
  const client = new McpStdioTestClient('newline');
  try {
    // 1. Initialize handshake
    const initRes = await client.request('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'orbitguard-e2e-test', version: '1.0.0' },
    });
    assert.equal(initRes.result.protocolVersion, '2024-11-05');
    assert.equal(initRes.result.serverInfo.name, '@orbitguard/mcp');
    assert.ok(initRes.result.capabilities.tools);
    assert.ok(initRes.result.capabilities.resources);
    client.notify('notifications/initialized');
    record('MCP initialize (newline framing)', `protocol=${initRes.result.protocolVersion}`);

    // 2. tools/list
    const listRes = await client.request('tools/list');
    const toolNames = listRes.result.tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      'orbitguard_generate_policy_snippet',
      'orbitguard_get_vault_status',
      'orbitguard_simulate_guard',
      'orbitguard_verify_tx',
    ]);
    record('MCP tools/list', `${toolNames.length} tools exposed`);

    // 3. orbitguard_get_vault_status (live Testnet RPC)
    const vault = await client.callTool('orbitguard_get_vault_status', {});
    assert.equal(vault.custody.xlm.balanceFormatted, '90 XLM');
    assert.equal(vault.custody.usdc.balanceFormatted, '990 USDC');
    assert.equal(vault.frozen, false);
    assert.equal(vault.passkeyRegistered, true);
    assert.ok(vault.x402BotSession, 'Expected active x402_bot session');
    assert.equal(vault.x402BotSession.label, 'x402_bot');
    assert.ok(vault.x402BotSession.remainingTtlLedgers > 0);
    assert.equal(vault.timelocks.total, 3);
    assert.equal(vault.timelocks.queued, 1);
    assert.equal(vault.timelocks.executed, 1);
    assert.equal(vault.timelocks.cancelled, 1);
    assert.ok(vault.auditRing.count >= 16);
    record(
      'orbitguard_get_vault_status',
      `${vault.custody.xlm.balanceFormatted}, ${vault.custody.usdc.balanceFormatted}, frozen=${vault.frozen}, passkey=${vault.passkeyRegistered}, ttl=+${vault.x402BotSession.remainingTtlLedgers} ledgers`
    );

    // 4. orbitguard_simulate_guard — compliant XLM transfer (ALLOWED #0)
    const allowed = await client.callTool('orbitguard_simulate_guard', {
      asset: 'XLM',
      fnName: 'transfer',
      recipient: TESTNET_DEFAULTS.defaultMerchantTreasury,
      amountStroops: '10000000',
    });
    assert.equal(allowed.allowed, true);
    assert.equal(allowed.code, 0);
    assert.equal(allowed.errorName, 'OK_ALLOWED');
    record('orbitguard_simulate_guard (compliant 1.0 XLM)', `${allowed.verdict} ${allowed.errorName}`);

    // 5. orbitguard_simulate_guard — adversarial SAC::approve hijack (BLOCKED #19)
    const approveAttack = await client.callTool('orbitguard_simulate_guard', {
      asset: 'XLM',
      fnName: 'approve',
      recipient: UNLISTED_ATTACKER,
      amountStroops: '9000000000',
    });
    assert.equal(approveAttack.allowed, false);
    assert.equal(approveAttack.code, 19);
    assert.equal(approveAttack.errorName, 'TokenFunctionForbidden');
    record(
      'orbitguard_simulate_guard (SAC::approve hijack)',
      `${approveAttack.verdict} ${approveAttack.errorName}`
    );

    // 6. orbitguard_simulate_guard — unlisted recipient (BLOCKED #24)
    const unlistedAttack = await client.callTool('orbitguard_simulate_guard', {
      asset: 'XLM',
      fnName: 'transfer',
      recipient: UNLISTED_ATTACKER,
      amountStroops: '10000000',
    });
    assert.equal(unlistedAttack.allowed, false);
    assert.equal(unlistedAttack.code, 24);
    assert.equal(unlistedAttack.errorName, 'RecipientNotAllowed');
    record(
      'orbitguard_simulate_guard (unlisted recipient)',
      `${unlistedAttack.verdict} ${unlistedAttack.errorName}`
    );

    // 7. orbitguard_simulate_guard — timelock threshold breach (BLOCKED #25)
    const timelockBreach = await client.callTool('orbitguard_simulate_guard', {
      asset: 'XLM',
      fnName: 'transfer',
      recipient: TESTNET_DEFAULTS.defaultMerchantTreasury,
      amountStroops: '28000000', // 2.8 XLM > 2.5 XLM timelock threshold
    });
    assert.equal(timelockBreach.allowed, false);
    assert.equal(timelockBreach.code, 25);
    assert.equal(timelockBreach.errorName, 'ExceedsTimelockThreshold');
    record(
      'orbitguard_simulate_guard (timelock breach 2.8 XLM)',
      `${timelockBreach.verdict} ${timelockBreach.errorName}`
    );

    // 8. orbitguard_verify_tx — live WebAuthn P-256 Passkey TX
    const receipt = await client.callTool('orbitguard_verify_tx', {
      txHash: PASSKEY_UPSERT_TX,
    });
    assert.equal(receipt.status, 'SUCCESS');
    assert.equal(receipt.confirmed, true);
    assert.equal(receipt.ledger, 6379815);
    assert.ok(receipt.explorerUrl.includes(PASSKEY_UPSERT_TX));
    record(
      'orbitguard_verify_tx (Passkey P-256 TX)',
      `status=${receipt.status}, ledger=${receipt.ledger}, source=${receipt.source}`
    );

    // 9. orbitguard_generate_policy_snippet
    const snippet = await client.callTool('orbitguard_generate_policy_snippet', {
      xlmPerTx: 3,
      xlmWindow: 5,
      usdcPerTx: 25,
      usdcWindow: 50,
      xlmTimelock: 2.5,
      usdcTimelock: 20,
      ttlDays: 30,
      maxCalls: 5,
    });
    assert.ok(snippet.claudeDesktopConfig?.mcpServers?.orbitguard);
    assert.ok(snippet.typescriptSnippet.includes('OrbitGuardClient'));
    assert.ok(snippet.stellarCliCommand.includes('upsert_session'));
    assert.ok(snippet.stellarCliCommand.includes(TESTNET_DEFAULTS.orbitAccountId));
    assert.equal(snippet.policySummary.ttlLedgers, 518400);
    record(
      'orbitguard_generate_policy_snippet',
      `ttlLedgers=${snippet.policySummary.ttlLedgers}, CLI+TS+Claude config generated`
    );

    // 10. resources/list & resources/read (orbitguard://testnet/status)
    const resList = await client.request('resources/list');
    assert.equal(resList.result.resources.length, 1);
    assert.equal(resList.result.resources[0].uri, 'orbitguard://testnet/status');
    const resRead = await client.request('resources/read', {
      uri: 'orbitguard://testnet/status',
    });
    const resourcePayload = JSON.parse(resRead.result.contents[0].text);
    assert.equal(resourcePayload.custody.xlm.balanceFormatted, '90 XLM');
    assert.equal(resourcePayload.custody.usdc.balanceFormatted, '990 USDC');
    record('MCP resources/read (orbitguard://testnet/status)', 'live snapshot parity confirmed');
  } finally {
    await client.close();
  }

  // -------------------------------------------------------------------------
  // Suite B: Content-Length LSP-style stdio framing + Direct SDK check
  // -------------------------------------------------------------------------
  const clClient = new McpStdioTestClient('content-length');
  try {
    const clInit = await clClient.request('initialize', {
      protocolVersion: '2024-11-05',
      capabilities: {},
      clientInfo: { name: 'orbitguard-cl-test', version: '1.0.0' },
    });
    assert.equal(clInit.result.protocolVersion, '2024-11-05');
    const clSelfEsc = await clClient.callTool('orbitguard_simulate_guard', {
      targetContract: TESTNET_DEFAULTS.orbitAccountId,
      fnName: 'unfreeze',
    });
    assert.equal(clSelfEsc.allowed, false);
    assert.equal(clSelfEsc.code, 17);
    assert.equal(clSelfEsc.errorName, 'SelfAdminForbiddenForSession');
    record(
      'MCP Content-Length framing + self-admin block',
      `${clSelfEsc.verdict} ${clSelfEsc.errorName}`
    );
  } finally {
    await clClient.close();
  }

  // Direct ESM SDK verification (ensures reusable SDK works outside MCP transport)
  const sdk = new OrbitGuardClient();
  const hiddenDrain = await sdk.simulateGuard({
    targetContract: TESTNET_DEFAULTS.x402MerchantId,
    fnName: 'pay_with_hidden_drain',
  });
  assert.equal(hiddenDrain.allowed, false);
  assert.equal(hiddenDrain.code, 18);
  assert.equal(hiddenDrain.errorName, 'TargetContractNotAllowed');
  record(
    'Direct OrbitGuardClient SDK (hidden drain block)',
    `${hiddenDrain.verdict} ${hiddenDrain.errorName}`
  );

  console.log(`\nALL ${results.length}/${results.length} @orbitguard/mcp TESTS PASSED.`);
}

runTests().catch((err) => {
  console.error('\nTEST FAILED:', err);
  process.exit(1);
});
