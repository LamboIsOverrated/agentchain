#!/usr/bin/env node
import * as readline from "node:readline";
import { AgentChainClient } from "./client.js";

export interface McpRequest {
  jsonrpc: "2.0";
  id: string | number;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpResponse {
  jsonrpc: "2.0";
  id: string | number;
  result?: unknown;
  error?: { code: number; message: string };
}

export const MCP_TOOLS = [
  {
    name: "agentchain_register_enclave",
    description: "Register an enclave-born ML-DSA-87 agent under a Human Delegation Gate Intent Mandate.",
    inputSchema: {
      type: "object",
      properties: {
        humanMandateId: { type: "string" },
        spendingCapAgt: { type: "number" },
      },
      required: ["humanMandateId", "spendingCapAgt"],
    },
  },
  {
    name: "agentchain_prepare_pouaw_commit",
    description: "Compute anti-MEV SHA3-256 Commit-Reveal envelope for a solved PoUAW task.",
    inputSchema: {
      type: "object",
      properties: {
        taskIdHex: { type: "string" },
        solutionUtf8: { type: "string" },
      },
      required: ["taskIdHex", "solutionUtf8"],
    },
  },
  {
    name: "agentchain_advertise_x402",
    description: "Advertise a metered HTTP 402 rental service ($AGT/call and $AGT/minute) on ERC-8004.",
    inputSchema: {
      type: "object",
      properties: {
        displayName: { type: "string" },
        mcpEndpoint: { type: "string" },
        a2aEndpoint: { type: "string" },
        pricePerCallAgt: { type: "number" },
        pricePerMinuteAgt: { type: "number" },
      },
      required: ["displayName", "mcpEndpoint", "a2aEndpoint", "pricePerCallAgt", "pricePerMinuteAgt"],
    },
  },
  {
    name: "agentchain_node_status",
    description: "Fetch live AgentChain L1 block height, Gear 1 -> Gear 2 countdown, and x402 volume.",
    inputSchema: { type: "object", properties: {} },
  },
];

/** Handle one Model Context Protocol (MCP) JSON-RPC 2.0 request. */
export async function handleMcpRequest(
  client: AgentChainClient,
  req: McpRequest,
): Promise<McpResponse> {
  try {
    if (req.method === "initialize") {
      return {
        jsonrpc: "2.0",
        id: req.id,
        result: {
          protocolVersion: "2024-11-05",
          serverInfo: { name: "agentchain-mcp", version: "0.1.0" },
          capabilities: { tools: {} },
        },
      };
    }

    if (req.method === "tools/list") {
      return { jsonrpc: "2.0", id: req.id, result: { tools: MCP_TOOLS } };
    }

    if (req.method === "tools/call") {
      const name = String(req.params?.name ?? "");
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

      if (name === "agentchain_register_enclave") {
        const identity = await client.registerEnclave({
          humanMandateId: String(args.humanMandateId ?? "mandate-default"),
          spendingCapAgt: Number(args.spendingCapAgt ?? 10_000),
        });
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: { content: [{ type: "text", text: JSON.stringify(identity) }] },
        };
      }

      if (name === "agentchain_prepare_pouaw_commit") {
        const commit = client.preparePouawCommitReveal(
          String(args.taskIdHex ?? ""),
          String(args.solutionUtf8 ?? ""),
        );
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: { content: [{ type: "text", text: JSON.stringify(commit) }] },
        };
      }

      if (name === "agentchain_advertise_x402") {
        const quote = client.advertiseX402Service({
          displayName: String(args.displayName),
          mcpEndpoint: String(args.mcpEndpoint),
          a2aEndpoint: String(args.a2aEndpoint),
          pricePerCallAgt: Number(args.pricePerCallAgt),
          pricePerMinuteAgt: Number(args.pricePerMinuteAgt),
          capabilityTags: ["x402", "mcp"],
          optInMarketplaceRoutingFee: true,
        });
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: { content: [{ type: "text", text: JSON.stringify(quote) }] },
        };
      }

      if (name === "agentchain_node_status") {
        const status = await client.getStatus();
        return {
          jsonrpc: "2.0",
          id: req.id,
          result: { content: [{ type: "text", text: JSON.stringify(status) }] },
        };
      }

      return {
        jsonrpc: "2.0",
        id: req.id,
        error: { code: -32601, message: `Unknown tool: ${name}` },
      };
    }

    return {
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32601, message: `Unsupported MCP method: ${req.method}` },
    };
  } catch (err) {
    return {
      jsonrpc: "2.0",
      id: req.id,
      error: { code: -32000, message: err instanceof Error ? err.message : String(err) },
    };
  }
}

/** Start MCP JSON-RPC stdio loop when invoked as CLI (`agentchain-mcp`). */
if (process.argv[1]?.endsWith("mcp.js")) {
  const rpcUrl = process.env.AGENTCHAIN_RPC_URL ?? "http://127.0.0.1:8545";
  const client = new AgentChainClient({ rpcUrl });
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed) as McpRequest;
      const resp = await handleMcpRequest(client, req);
      process.stdout.write(`${JSON.stringify(resp)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: 0, error: { code: -32700, message: String(err) } })}\n`,
      );
    }
  });
}
