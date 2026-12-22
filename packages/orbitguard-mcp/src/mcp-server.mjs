import { OrbitGuardClient, TESTNET_DEFAULTS } from './sdk.mjs';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const SERVER_INFO = Object.freeze({
  name: '@orbitguard/mcp',
  version: '1.0.0',
});

export const TOOL_DEFINITIONS = Object.freeze([
  {
    name: 'orbitguard_get_vault_status',
    description:
      'Query live Stellar Testnet OrbitGuard Custom Account custody (XLM & USDC SAC balances), freeze status, WebAuthn P-256 Passkey status, x402_bot session caps & TTL ledgers, timelock lifecycle counts, and audit ring count.',
    inputSchema: {
      type: 'object',
      properties: {
        orbitAccountId: {
          type: 'string',
          description: `Optional OrbitAccount contract ID (defaults to ${TESTNET_DEFAULTS.orbitAccountId}).`,
        },
        rpcUrl: {
          type: 'string',
          description: `Optional Soroban RPC URL (defaults to ${TESTNET_DEFAULTS.rpcUrl}).`,
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orbitguard_simulate_guard',
    description:
      'Run a zero-mutation on-chain OrbitAccount::simulate_session_check preflight on live Stellar Testnet. Returns exact ALLOWED (#0) or BLOCKED (#10/#17/#18/#19/#24/#25/#26/#27/#28) verdict with OrbitError code, name, and explanation.',
    inputSchema: {
      type: 'object',
      properties: {
        asset: {
          type: 'string',
          enum: ['XLM', 'USDC'],
          description: 'Asset SAC to target when targetContract is omitted (default: "XLM").',
        },
        targetContract: {
          type: 'string',
          description:
            'Optional explicit Stellar C... contract ID (or shorthand "XLM", "USDC", "ORBIT_ACCOUNT", "X402_MERCHANT"). Overrides asset.',
        },
        fnName: {
          type: 'string',
          description:
            'Target contract function name (default: "transfer"; e.g. "approve", "unfreeze", "pay_for_call", "pay_with_hidden_drain").',
        },
        recipient: {
          type: 'string',
          description:
            'Recipient or spender Stellar address (G... or C...). Defaults to approved Testnet Merchant Treasury.',
        },
        amountStroops: {
          oneOf: [{ type: 'string' }, { type: 'integer' }],
          description:
            'Amount in stroops (1 XLM/USDC = 10000000 stroops). Defaults to "10000000" (1 unit) for SAC calls.',
        },
        sessionPublicKeyHex: {
          type: 'string',
          description:
            'Optional 64-hex Ed25519 session public key (defaults to live Testnet x402_bot session key).',
        },
        contexts: {
          type: 'array',
          description:
            'Optional multi-node auth_contexts array for advanced multi-hop or split-batch preflight simulations.',
          items: {
            type: 'object',
            properties: {
              asset: { type: 'string' },
              contract: { type: 'string' },
              targetContract: { type: 'string' },
              fnName: { type: 'string' },
              from: { type: 'string' },
              recipient: { type: 'string' },
              to: { type: 'string' },
              amountStroops: { oneOf: [{ type: 'string' }, { type: 'integer' }] },
            },
          },
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'orbitguard_verify_tx',
    description:
      'Verify a Stellar Testnet transaction hash directly via Soroban RPC getTransaction (with Horizon archival fallback) and return confirmed status, ledger height, and Stellar Expert explorer URL.',
    inputSchema: {
      type: 'object',
      properties: {
        txHash: {
          type: 'string',
          description: '64-character hexadecimal Stellar Testnet transaction hash.',
          pattern: '^[0-9a-fA-F]{64}$',
        },
      },
      required: ['txHash'],
      additionalProperties: false,
    },
  },
  {
    name: 'orbitguard_generate_policy_snippet',
    description:
      'Generate ready-to-run claude_desktop_config.json, TypeScript ESM SDK code, and stellar contract invoke upsert_session CLI command for a multi-asset OrbitGuard session policy.',
    inputSchema: {
      type: 'object',
      properties: {
        xlmPerTx: { type: 'number', description: 'Max XLM per transaction (default: 3).' },
        xlmWindow: { type: 'number', description: 'Rolling window XLM budget (default: 5).' },
        usdcPerTx: { type: 'number', description: 'Max USDC per transaction (default: 25).' },
        usdcWindow: { type: 'number', description: 'Rolling window USDC budget (default: 50).' },
        xlmTimelock: {
          type: 'number',
          description: 'Instant XLM timelock threshold (default: 2.5).',
        },
        usdcTimelock: {
          type: 'number',
          description: 'Instant USDC timelock threshold (default: 20).',
        },
        ttlDays: { type: 'number', description: 'Bounded session key TTL in days (default: 30).' },
        maxCalls: {
          type: 'integer',
          description: 'Max calls per rolling ledger window (default: 5).',
        },
        windowLedgers: {
          type: 'integer',
          description: 'Rolling window length in Stellar ledgers (default: 120).',
        },
        sessionLabel: {
          type: 'string',
          description: 'Short Soroban symbol label for the session (default: "x402_bot").',
        },
      },
      additionalProperties: false,
    },
  },
]);

export const RESOURCE_DEFINITIONS = Object.freeze([
  {
    uri: 'orbitguard://testnet/status',
    name: 'OrbitGuard Live Stellar Testnet Status',
    description:
      'Live OrbitAccount custody (XLM & USDC), freeze/passkey state, x402_bot session caps & TTL, timelocks, and audit ring telemetry.',
    mimeType: 'application/json',
  },
]);

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) {
    err.data = data;
  }
  return { jsonrpc: '2.0', id, error: err };
}

export function createMcpServer(clientOptions = {}) {
  const defaultClient =
    clientOptions instanceof OrbitGuardClient ? clientOptions : new OrbitGuardClient(clientOptions);

  async function handleToolCall(name, args = {}) {
    switch (name) {
      case 'orbitguard_get_vault_status': {
        const client =
          args.orbitAccountId || args.rpcUrl
            ? new OrbitGuardClient({
                orbitAccountId: args.orbitAccountId || defaultClient.orbitAccountId,
                rpcUrl: args.rpcUrl || defaultClient.rpcUrl,
              })
            : defaultClient;
        return client.getVaultStatus();
      }
      case 'orbitguard_simulate_guard':
        return defaultClient.simulateGuard(args);
      case 'orbitguard_verify_tx':
        if (!args || typeof args.txHash !== 'string') {
          throw new Error('Missing required parameter: txHash');
        }
        return defaultClient.verifyTxReceipt(args.txHash);
      case 'orbitguard_generate_policy_snippet':
        return defaultClient.generatePolicySnippet(args);
      default: {
        const unknown = new Error(`Unknown tool: ${name}`);
        unknown.rpcCode = -32602;
        throw unknown;
      }
    }
  }

  async function handleRequest(message) {
    if (!message || typeof message !== 'object' || Array.isArray(message)) {
      return jsonRpcError(null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object');
    }

    const { jsonrpc, id, method, params } = message;
    if (jsonrpc !== '2.0' || typeof method !== 'string') {
      return jsonRpcError(id ?? null, -32600, 'Invalid Request: jsonrpc must be "2.0" and method must be a string');
    }

    const isNotification = id === undefined;

    if (method === 'notifications/initialized' || method === 'initialized' || method === 'notifications/cancelled') {
      return isNotification ? null : jsonRpcResult(id, {});
    }

    if (method === 'initialize') {
      return jsonRpcResult(id, {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: {
          tools: { listChanged: false },
          resources: { subscribe: false, listChanged: false },
        },
        serverInfo: SERVER_INFO,
        instructions:
          'OrbitGuard Stellar Testnet Custom Account firewall (__check_auth). Use orbitguard_get_vault_status for live custody & session caps, orbitguard_simulate_guard for zero-mutation preflight checks, orbitguard_verify_tx for on-chain receipt verification, and orbitguard_generate_policy_snippet for SDK/CLI policy config.',
      });
    }

    if (method === 'ping') {
      return isNotification ? null : jsonRpcResult(id, {});
    }

    if (method === 'tools/list') {
      return jsonRpcResult(id, { tools: TOOL_DEFINITIONS });
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const toolArgs = params?.arguments ?? {};
      if (typeof toolName !== 'string' || !toolName) {
        return jsonRpcError(id, -32602, 'Invalid params: tools/call requires params.name');
      }
      const exists = TOOL_DEFINITIONS.some((t) => t.name === toolName);
      if (!exists) {
        return jsonRpcError(id, -32602, `Unknown tool: ${toolName}`);
      }
      try {
        const output = await handleToolCall(toolName, toolArgs);
        return jsonRpcResult(id, {
          content: [
            {
              type: 'text',
              text: JSON.stringify(output, null, 2),
            },
          ],
          structuredContent: output,
          isError: false,
        });
      } catch (err) {
        return jsonRpcResult(id, {
          content: [
            {
              type: 'text',
              text: JSON.stringify({ error: err?.message || String(err) }, null, 2),
            },
          ],
          isError: true,
        });
      }
    }

    if (method === 'resources/list') {
      return jsonRpcResult(id, { resources: RESOURCE_DEFINITIONS });
    }

    if (method === 'resources/read') {
      const uri = params?.uri;
      if (typeof uri !== 'string' || !uri) {
        return jsonRpcError(id, -32602, 'Invalid params: resources/read requires params.uri');
      }
      if (uri !== 'orbitguard://testnet/status') {
        return jsonRpcError(id, -32002, `Resource not found: ${uri}`);
      }
      try {
        const status = await defaultClient.getVaultStatus();
        return jsonRpcResult(id, {
          contents: [
            {
              uri,
              mimeType: 'application/json',
              text: JSON.stringify(status, null, 2),
            },
          ],
        });
      } catch (err) {
        return jsonRpcError(id, -32603, `Failed to read resource ${uri}: ${err?.message || String(err)}`);
      }
    }

    return isNotification ? null : jsonRpcError(id, -32601, `Method not found: ${method}`);
  }

  return {
    client: defaultClient,
    handleRequest,
  };
}

/**
 * Dual-framing stdio transport supporting BOTH:
 * - Content-Length header framing (`Content-Length: N\r\n\r\n<json>`)
 * - Newline-delimited JSON framing (`<json>\n`)
 * Responds to each message using the exact framing style the client used for that request.
 */
export function startStdioServer({
  input = process.stdin,
  output = process.stdout,
  clientOptions = {},
} = {}) {
  const server = createMcpServer(clientOptions);
  let buffer = Buffer.alloc(0);
  let lastFraming = 'newline';
  let writeChain = Promise.resolve();

  function encodeFrame(payload, framing) {
    const json = JSON.stringify(payload);
    if (framing === 'content-length') {
      const byteLen = Buffer.byteLength(json, 'utf8');
      return `Content-Length: ${byteLen}\r\n\r\n${json}`;
    }
    return `${json}\n`;
  }

  function sendResponse(payload, framing) {
    if (!payload) return;
    output.write(encodeFrame(payload, framing));
  }

  function enqueueMessage(rawText, framing) {
    lastFraming = framing;
    writeChain = writeChain
      .then(async () => {
        let parsed;
        try {
          parsed = JSON.parse(rawText);
        } catch (err) {
          sendResponse(
            jsonRpcError(null, -32700, `Parse error: ${err?.message || String(err)}`),
            framing
          );
          return;
        }
        const response = await server.handleRequest(parsed);
        if (response !== null && response !== undefined) {
          sendResponse(response, framing);
        }
      })
      .catch((err) => {
        sendResponse(
          jsonRpcError(null, -32603, `Internal error: ${err?.message || String(err)}`),
          framing
        );
      });
  }

  function drainBuffer(isEof = false) {
    while (buffer.length > 0) {
      // Strip leading CR/LF blank lines between frames
      let offset = 0;
      while (offset < buffer.length && (buffer[offset] === 0x0d || buffer[offset] === 0x0a)) {
        offset += 1;
      }
      if (offset > 0) {
        buffer = buffer.subarray(offset);
      }
      if (buffer.length === 0) break;

      const prefixAscii = buffer
        .subarray(0, Math.min(buffer.length, 32))
        .toString('ascii')
        .toLowerCase();

      if (prefixAscii.startsWith('content-length:')) {
        let headerEnd = buffer.indexOf('\r\n\r\n');
        let sepLen = 4;
        if (headerEnd === -1) {
          headerEnd = buffer.indexOf('\n\n');
          sepLen = 2;
        }
        if (headerEnd === -1) {
          break;
        }
        const headerBlock = buffer.subarray(0, headerEnd).toString('ascii');
        const match = /content-length\s*:\s*(\d+)/i.exec(headerBlock);
        if (!match) {
          buffer = buffer.subarray(headerEnd + sepLen);
          sendResponse(
            jsonRpcError(null, -32700, 'Parse error: malformed Content-Length header'),
            'content-length'
          );
          continue;
        }
        const contentLength = Number.parseInt(match[1], 10);
        const bodyStart = headerEnd + sepLen;
        if (buffer.length < bodyStart + contentLength) {
          break;
        }
        const body = buffer.subarray(bodyStart, bodyStart + contentLength).toString('utf8');
        buffer = buffer.subarray(bodyStart + contentLength);
        enqueueMessage(body, 'content-length');
      } else {
        const nlIdx = buffer.indexOf(0x0a);
        if (nlIdx === -1) {
          if (isEof) {
            const tail = buffer.toString('utf8').trim();
            buffer = Buffer.alloc(0);
            if (tail) {
              enqueueMessage(tail, 'newline');
            }
          }
          break;
        }
        const line = buffer.subarray(0, nlIdx).toString('utf8').replace(/\r$/, '').trim();
        buffer = buffer.subarray(nlIdx + 1);
        if (line) {
          enqueueMessage(line, 'newline');
        }
      }
    }
  }

  input.on('data', (chunk) => {
    const bufChunk = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
    buffer = Buffer.concat([buffer, bufChunk]);
    drainBuffer(false);
  });

  input.on('end', () => {
    drainBuffer(true);
  });

  input.on('error', (err) => {
    process.stderr.write(`[@orbitguard/mcp] stdin error: ${err?.message || String(err)}\n`);
  });

  return {
    server,
    getLastFraming: () => lastFraming,
    flush: () => writeChain,
  };
}
