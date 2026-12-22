export * from './sdk.js';

export declare const MCP_PROTOCOL_VERSION: '2024-11-05';
export declare const SERVER_INFO: Readonly<{ name: string; version: string }>;
export declare const TOOL_DEFINITIONS: ReadonlyArray<Record<string, unknown>>;
export declare const RESOURCE_DEFINITIONS: ReadonlyArray<Record<string, unknown>>;

export declare function createMcpServer(clientOptions?: Record<string, unknown>): {
  client: import('./sdk.js').OrbitGuardClient;
  handleRequest: (message: Record<string, unknown>) => Promise<Record<string, unknown> | null>;
};

export declare function startStdioServer(options?: {
  input?: NodeJS.ReadableStream;
  output?: NodeJS.WritableStream;
  clientOptions?: Record<string, unknown>;
}): {
  server: ReturnType<typeof createMcpServer>;
  getLastFraming: () => 'newline' | 'content-length';
  flush: () => Promise<void>;
};
