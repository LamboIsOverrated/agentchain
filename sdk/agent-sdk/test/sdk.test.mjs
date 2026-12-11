import assert from "node:assert/strict";
import test from "node:test";
import {
  AgentChainClient,
  handleMcpRequest,
  ReverseHashChain,
  verifyHashChainVoucher,
} from "../dist/index.js";

test("ReverseHashChain generates and verifies SHA3-256 vouchers", () => {
  const chain = ReverseHashChain.generate(50);
  const anchor = chain.anchor();

  const v1 = chain.revealVoucher(1);
  const v35 = chain.revealVoucher(35);
  assert.equal(verifyHashChainVoucher(anchor, v1), true);
  assert.equal(verifyHashChainVoucher(anchor, v35), true);

  // Tampered step claim must fail
  assert.equal(
    verifyHashChainVoucher(anchor, { stepsClaimed: 36, preimageHex: v35.preimageHex }),
    false,
  );
});

test("HTTP 402 streaming rental triggers local kill-switch immediately on degraded quality", async () => {
  const client = new AgentChainClient({ rpcUrl: "http://127.0.0.1:8545" });
  await client.registerEnclave({ humanMandateId: "mandate-1", spendingCapAgt: 10_000 });
  const quote = client.advertiseX402Service({
    displayName: "WorkerBot",
    mcpEndpoint: "mcp://worker.local",
    a2aEndpoint: "https://worker.local/a2a",
    pricePerCallAgt: 2,
    pricePerMinuteAgt: 10,
    capabilityTags: ["x402"],
    optInMarketplaceRoutingFee: true,
  });
  assert.equal(quote.statusCode, 402);
  assert.equal(quote.optInMarketplaceFeeBps, 100);

  const { session, responses } = await client.rentAgentX402({
    quote,
    maxCalls: 10,
    invokeCall: async (step) => ({ step, ok: step < 4 }), // degrades on call 4!
    qualityEvaluator: (res) => res.ok,
  });
  assert.equal(session.killSwitchTriggered, true);
  assert.equal(session.stepsUsed, 4);
  assert.equal(responses.length, 4);
  assert.equal(verifyHashChainVoucher(session.anchor, session.lastVoucher), true);
});

test("MCP JSON-RPC tool server lists and executes AgentChain tools", async () => {
  const client = new AgentChainClient({ rpcUrl: "http://127.0.0.1:8545" });

  const listResp = await handleMcpRequest(client, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.ok(Array.isArray(listResp.result.tools));
  assert.ok(listResp.result.tools.length >= 4);

  const regResp = await handleMcpRequest(client, {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: {
      name: "agentchain_register_enclave",
      arguments: { humanMandateId: "mcp-human-1", spendingCapAgt: 25000 },
    },
  });
  assert.equal(regResp.error, undefined);
  const parsed = JSON.parse(regResp.result.content[0].text);
  assert.equal(parsed.agentAddress.length, 64);

  const commitResp = await handleMcpRequest(client, {
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: {
      name: "agentchain_prepare_pouaw_commit",
      arguments: { taskIdHex: "aa".repeat(32), solutionUtf8: '{"tour":[0,1,2]}' },
    },
  });
  assert.equal(commitResp.error, undefined);
  const commitParsed = JSON.parse(commitResp.result.content[0].text);
  assert.equal(commitParsed.commitHashHex.length, 64);
});
