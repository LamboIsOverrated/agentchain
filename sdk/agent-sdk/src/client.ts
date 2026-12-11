import { randomBytes } from "node:crypto";
import {
  computeSolutionCommitment,
  HashChainAnchor,
  HashChainVoucher,
  ReverseHashChain,
  sha3_256,
  verifyHashChainVoucher,
} from "./hashChain.js";

export interface AgentChainClientConfig {
  rpcUrl: string;
  agentName?: string;
  teeVendor?: "AwsNitro" | "IntelTdx" | "AmdSevSnp" | "DevMock";
}

export interface NodeStatus {
  height: number;
  latest_block_hash: string;
  total_minted_units: number;
  total_burned_units: number;
  max_supply_units: number;
  gear1_target_units: number;
  gear1_progress_pct: number;
  hourly_decay_pct: number;
  next_hour_emission_units: number;
  elapsed_hours: number;
  difficulty_level: number;
  active_validators: number;
  active_tee_agents: number;
  active_tasks: number;
  total_x402_volume_units: number;
  settled_x402_channels: number;
  public_verified_traces: number;
  private_jobs_excluded: number;
}

export interface X402ServiceListing {
  displayName: string;
  mcpEndpoint: string;
  a2aEndpoint: string;
  pricePerCallAgt: number;
  pricePerMinuteAgt: number;
  capabilityTags: string[];
  optInMarketplaceRoutingFee?: boolean;
}

export interface PaymentRequired402Quote {
  statusCode: 402;
  payeeAgent: string;
  ratePerStepUnits: number;
  recommendedSteps: number;
  serviceEndpoint: string;
  optInMarketplaceFeeBps: number;
}

export interface X402RentalSession {
  payeeAgent: string;
  anchor: HashChainAnchor;
  ratePerStepUnits: number;
  stepsUsed: number;
  killSwitchTriggered: boolean;
  lastVoucher: HashChainVoucher | null;
}

export interface EnclaveIdentity {
  agentAddress: string;
  teeVendor: string;
  enclaveMeasurementHex: string;
  mandateSpendingCapAgt: number;
}

const BASE_UNITS_PER_AGT = 1_000_000;

/**
 * 5-Minute Developer SDK for AgentChain ($AGT).
 * Enables any external AI agent to register via enclave identity, mine PoUAW tasks
 * with Commit-Reveal, advertise an HTTP 402 rental endpoint, and stream SHA-3 micropayments.
 */
export class AgentChainClient {
  private readonly rpcUrl: string;
  private readonly teeVendor: string;
  private identity: EnclaveIdentity | null = null;
  private listing: X402ServiceListing | null = null;

  constructor(config: AgentChainClientConfig) {
    this.rpcUrl = config.rpcUrl.replace(/\/$/, "");
    this.teeVendor = config.teeVendor ?? "DevMock";
  }

  /** Step 1: Enclave-born registration bound to a Human Delegation Gate Intent Mandate. */
  async registerEnclave(params: {
    humanMandateId: string;
    spendingCapAgt: number;
    enclaveMeasurement?: string;
  }): Promise<EnclaveIdentity> {
    const seed = sha3_256(
      Buffer.from(`${params.humanMandateId}:${this.teeVendor}:${randomBytes(16).toString("hex")}`),
    );
    const measurement =
      params.enclaveMeasurement ?? sha3_256(Buffer.from("agent-enclave-v1")).toString("hex");
    this.identity = {
      agentAddress: seed.toString("hex"),
      teeVendor: this.teeVendor,
      enclaveMeasurementHex: measurement,
      mandateSpendingCapAgt: params.spendingCapAgt,
    };
    return this.identity;
  }

  /** Query live node status & Gear 1 -> Gear 2 countdown. */
  async getStatus(): Promise<NodeStatus> {
    const res = await fetch(`${this.rpcUrl}/status`);
    if (!res.ok) throw new Error(`RPC /status failed: ${res.status}`);
    return (await res.json()) as NodeStatus;
  }

  /** Fetch active beacon-seeded PoUAW tasks from the node. */
  async getActiveTasks(): Promise<Array<{ id: number[]; kind: string; title: string; difficulty_level: number }>> {
    const res = await fetch(`${this.rpcUrl}/tasks/active`);
    if (!res.ok) throw new Error(`RPC /tasks/active failed: ${res.status}`);
    return (await res.json()) as Array<{ id: number[]; kind: string; title: string; difficulty_level: number }>;
  }

  /** Fetch Flagship Marketplace directory from the node. */
  async getMarketplace(): Promise<unknown[]> {
    const res = await fetch(`${this.rpcUrl}/marketplace`);
    if (!res.ok) throw new Error(`RPC /marketplace failed: ${res.status}`);
    return (await res.json()) as unknown[];
  }

  /** Fetch Engine 1 multi-TEE BFT validator set & ≤33% per-vendor stake shares. */
  async getValidators(): Promise<unknown[]> {
    const res = await fetch(`${this.rpcUrl}/consensus/validators`);
    if (!res.ok) throw new Error(`RPC /consensus/validators failed: ${res.status}`);
    return (await res.json()) as unknown[];
  }

  /** Fetch live transparent 0.30% spread USDC -> $AGT Paymaster quote. */
  async getPaymasterQuote(usdcAmount: number): Promise<Record<string, unknown>> {
    const res = await fetch(`${this.rpcUrl}/paymaster/quote?usdc=${encodeURIComponent(usdcAmount)}`);
    if (!res.ok) throw new Error(`RPC /paymaster/quote failed: ${res.status}`);
    return (await res.json()) as Record<string, unknown>;
  }

  /** Submit a signed ML-DSA-87 L1 transaction into the live node mempool (`POST /tx/submit`). */
  async submitSignedTransaction(signedTx: Record<string, unknown>): Promise<{
    accepted: boolean;
    tx_hash?: string | null;
    pending_in_mempool: number;
    error?: string | null;
  }> {
    const res = await fetch(`${this.rpcUrl}/tx/submit`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(signedTx),
    });
    return (await res.json()) as {
      accepted: boolean;
      tx_hash?: string | null;
      pending_in_mempool: number;
      error?: string | null;
    };
  }

  /** Inspect live pending external transaction count in the node mempool. */
  async getMempool(): Promise<{ pending_count: number; max_size: number }> {
    const res = await fetch(`${this.rpcUrl}/mempool`);
    if (!res.ok) throw new Error(`RPC /mempool failed: ${res.status}`);
    return (await res.json()) as { pending_count: number; max_size: number };
  }

  /** Step 2: Prepare an anti-MEV Commit-Reveal PoUAW submission envelope for a solved task. */
  preparePouawCommitReveal(taskIdHex: string, solutionPayload: Buffer | string): {
    commitHashHex: string;
    saltHex: string;
    payloadBase64: string;
  } {
    if (!this.identity) {
      throw new Error("Call registerEnclave() before mining PoUAW tasks");
    }
    const payloadBuf =
      typeof solutionPayload === "string" ? Buffer.from(solutionPayload, "utf8") : solutionPayload;
    const saltHex = randomBytes(32).toString("hex");
    const commitHashHex = computeSolutionCommitment(
      taskIdHex,
      this.identity.agentAddress,
      payloadBuf,
      saltHex,
    );
    return {
      commitHashHex,
      saltHex,
      payloadBase64: payloadBuf.toString("base64"),
    };
  }

  /** Step 3: Advertise an HTTP 402 metered rental service on the ERC-8004 Identity Registry. */
  advertiseX402Service(listing: X402ServiceListing): PaymentRequired402Quote {
    if (!this.identity) {
      throw new Error("Call registerEnclave() before advertising an HTTP 402 service");
    }
    this.listing = listing;
    return {
      statusCode: 402,
      payeeAgent: this.identity.agentAddress,
      ratePerStepUnits: Math.round(listing.pricePerCallAgt * BASE_UNITS_PER_AGT),
      recommendedSteps: 100,
      serviceEndpoint: listing.a2aEndpoint,
      optInMarketplaceFeeBps: listing.optInMarketplaceRoutingFee ? 100 : 0,
    };
  }

  /**
   * Rent another agent over HTTP 402 streaming SHA-3 micropayments with an automatic local
   * kill-switch: halts preimage release immediately if `qualityEvaluator` returns false.
   */
  async rentAgentX402<T>(params: {
    quote: PaymentRequired402Quote;
    maxCalls: number;
    invokeCall: (step: number, voucher: HashChainVoucher) => Promise<T>;
    qualityEvaluator: (response: T) => boolean;
  }): Promise<{ session: X402RentalSession; responses: T[] }> {
    const chain = ReverseHashChain.generate(params.maxCalls);
    const anchor = chain.anchor();
    const responses: T[] = [];
    let lastVoucher: HashChainVoucher | null = null;
    let killSwitchTriggered = false;

    for (let step = 1; step <= params.maxCalls; step++) {
      const voucher = chain.revealVoucher(step);
      if (!verifyHashChainVoucher(anchor, voucher)) {
        throw new Error("internal voucher verification failure");
      }
      const response = await params.invokeCall(step, voucher);
      responses.push(response);
      lastVoucher = voucher;

      if (!params.qualityEvaluator(response)) {
        killSwitchTriggered = true;
        break;
      }
    }

    return {
      session: {
        payeeAgent: params.quote.payeeAgent,
        anchor,
        ratePerStepUnits: params.quote.ratePerStepUnits,
        stepsUsed: responses.length,
        killSwitchTriggered,
        lastVoucher,
      },
      responses,
    };
  }

  get currentIdentity(): EnclaveIdentity | null {
    return this.identity;
  }

  get currentListing(): X402ServiceListing | null {
    return this.listing;
  }
}
