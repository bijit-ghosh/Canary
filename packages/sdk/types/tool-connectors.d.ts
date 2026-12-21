export interface ToolConnectorOptions {
  gatewayUrl: string;
  key: string;
  timeoutMs?: number;
}

export interface ToolConnector {
  openAITools(): Promise<Array<{ type: 'function'; function: { name: string; description?: string; parameters: unknown } }>>;
  anthropicTools(): Promise<Array<{ name: string; description?: string; input_schema: unknown }>>;
  call(name: string, args: unknown): Promise<unknown>;
}

/** Connect to a Canary tool gateway over MCP. */
export declare function createToolConnector(options: ToolConnectorOptions): ToolConnector;
