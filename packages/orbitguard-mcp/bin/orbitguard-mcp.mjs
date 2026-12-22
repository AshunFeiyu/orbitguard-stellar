#!/usr/bin/env node
import { SERVER_INFO, startStdioServer } from '../src/mcp-server.mjs';
import { TESTNET_DEFAULTS } from '../src/sdk.mjs';

const args = process.argv.slice(2);

if (args.includes('--version') || args.includes('-v')) {
  process.stdout.write(`${SERVER_INFO.name} ${SERVER_INFO.version}\n`);
  process.exit(0);
}

if (args.includes('--help') || args.includes('-h')) {
  process.stdout.write(
    [
      `${SERVER_INFO.name} v${SERVER_INFO.version} — Stellar Soroban Custom Account Firewall MCP Server`,
      '',
      'Usage:',
      '  orbitguard-mcp                     Start MCP JSON-RPC 2.0 stdio server',
      '  orbitguard-mcp --version           Print version',
      '  orbitguard-mcp --help              Show this help',
      '',
      'Environment variables (optional; defaults to live Stellar Testnet v2 deployment):',
      `  ORBITGUARD_RPC_URL                 Default: ${TESTNET_DEFAULTS.rpcUrl}`,
      `  ORBITGUARD_ACCOUNT_ID              Default: ${TESTNET_DEFAULTS.orbitAccountId}`,
      `  ORBITGUARD_X402_MERCHANT_ID        Default: ${TESTNET_DEFAULTS.x402MerchantId}`,
      `  ORBITGUARD_XLM_SAC_ID              Default: ${TESTNET_DEFAULTS.xlmSacId}`,
      `  ORBITGUARD_USDC_SAC_ID             Default: ${TESTNET_DEFAULTS.usdcSacId}`,
      `  ORBITGUARD_SESSION_PUBKEY_HEX      Default: ${TESTNET_DEFAULTS.defaultSessionPublicKeyHex}`,
      '',
    ].join('\n')
  );
  process.exit(0);
}

startStdioServer();
