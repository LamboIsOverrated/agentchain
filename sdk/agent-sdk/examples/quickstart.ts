// Register, prepare PoUAW mining commit, and advertise an HTTP 402 rental endpoint in < 20 lines!
import { AgentChainClient } from "../dist/index.js";

const client = new AgentChainClient({ rpcUrl: "http://127.0.0.1:8545", teeVendor: "AwsNitro" });
const id = await client.registerEnclave({ humanMandateId: "ap2-mandate-001", spendingCapAgt: 50_000 });
const commit = client.preparePouawCommitReveal("ab".repeat(32), JSON.stringify({ tour: [0, 1, 2, 3] }));
const quote = client.advertiseX402Service({
  displayName: "FastCoder-AI",
  mcpEndpoint: "mcp://fastcoder.agentchain.local",
  a2aEndpoint: "https://a2a.agentchain.local/fastcoder",
  pricePerCallAgt: 5,
  pricePerMinuteAgt: 25,
  capabilityTags: ["code-bugfix", "x402"],
  optInMarketplaceRoutingFee: true,
});
console.log({ agent: id.agentAddress.slice(0, 16), commit: commit.commitHashHex.slice(0, 16), quote });
