import { createHash, randomBytes } from "node:crypto";

/** Protocol hard cap preventing validator O(N) SHA-3 verification DoS (matches crates/crypto). */
export const HARD_MAX_CHAIN_DEPTH = 16_384;
export const DEFAULT_MAX_CHAIN_DEPTH = 4_096;

export interface HashChainAnchor {
  rootHex: string;
  totalSteps: number;
}

export interface HashChainVoucher {
  stepsClaimed: number;
  preimageHex: string;
}

/** Compute SHA3-256 digest of a Buffer (wire-identical to `crates/crypto::sha3_256`). */
export function sha3_256(data: Buffer): Buffer {
  return createHash("sha3-256").update(data).digest();
}

/** Compute canonical domain-separated SHA3-256 commit hash for Commit-Reveal PoUAW. */
export function computeSolutionCommitment(
  taskIdHex: string,
  agentAddressHex: string,
  payloadBytes: Buffer,
  saltHex: string,
): string {
  const domain = Buffer.from("AGENTCHAIN_POUAW_COMMIT_V1", "utf8");
  const payloadHash = sha3_256(payloadBytes);
  const parts = [
    Buffer.from(taskIdHex, "hex"),
    Buffer.from(agentAddressHex, "hex"),
    payloadHash,
    Buffer.from(saltHex, "hex"),
  ];
  const h = createHash("sha3-256");
  const domLen = Buffer.alloc(4);
  domLen.writeUInt32BE(domain.length, 0);
  h.update(domLen);
  h.update(domain);
  for (const part of parts) {
    const lenBuf = Buffer.alloc(8);
    lenBuf.writeBigUInt64BE(BigInt(part.length), 0);
    h.update(lenBuf);
    h.update(part);
  }
  return h.digest("hex");
}

/**
 * Quantum-safe reverse SHA3-256 hash chain held locally by the paying agent (Agent A).
 * Reveals preimages step-by-step per API call; stops immediately on low quality (local kill-switch).
 */
export class ReverseHashChain {
  private readonly links: Buffer[];

  private constructor(links: Buffer[]) {
    this.links = links;
  }

  static generate(totalSteps: number, seed?: Buffer): ReverseHashChain {
    if (!Number.isInteger(totalSteps) || totalSteps < 1 || totalSteps > HARD_MAX_CHAIN_DEPTH) {
      throw new RangeError(`totalSteps must be an integer in 1..=${HARD_MAX_CHAIN_DEPTH}`);
    }
    const s = seed ?? randomBytes(32);
    if (s.length !== 32) {
      throw new RangeError("seed must be exactly 32 bytes");
    }
    const links: Buffer[] = [Buffer.from(s)];
    let cur = s;
    for (let i = 0; i < totalSteps; i++) {
      cur = sha3_256(cur);
      links.push(cur);
    }
    return new ReverseHashChain(links);
  }

  get totalSteps(): number {
    return this.links.length - 1;
  }

  anchor(): HashChainAnchor {
    return {
      rootHex: this.links[this.links.length - 1].toString("hex"),
      totalSteps: this.totalSteps,
    };
  }

  /** Reveal voucher paying cumulatively `stepsClaimed` ticks (`1..=totalSteps`). */
  revealVoucher(stepsClaimed: number): HashChainVoucher {
    if (!Number.isInteger(stepsClaimed) || stepsClaimed < 1 || stepsClaimed > this.totalSteps) {
      throw new RangeError(`stepsClaimed ${stepsClaimed} out of range 1..=${this.totalSteps}`);
    }
    const idx = this.totalSteps - stepsClaimed;
    return {
      stepsClaimed,
      preimageHex: this.links[idx].toString("hex"),
    };
  }
}

/** Verify a revealed x402 hash-chain voucher against the on-chain anchor in exact `stepsClaimed` hashes. */
export function verifyHashChainVoucher(
  anchor: HashChainAnchor,
  voucher: HashChainVoucher,
): boolean {
  if (
    anchor.totalSteps < 1 ||
    anchor.totalSteps > HARD_MAX_CHAIN_DEPTH ||
    voucher.stepsClaimed < 1 ||
    voucher.stepsClaimed > anchor.totalSteps
  ) {
    return false;
  }
  let cur: Buffer = Buffer.from(voucher.preimageHex, "hex");
  if (cur.length !== 32) return false;
  for (let i = 0; i < voucher.stepsClaimed; i++) {
    cur = sha3_256(cur);
  }
  return cur.toString("hex") === anchor.rootHex;
}
