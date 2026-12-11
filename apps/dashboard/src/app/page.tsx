"use client";

import { useEffect, useMemo, useState } from "react";

interface IgnitionSnapshot {
  enabled: boolean;
  active_agents: number;
  required_agents: number;
  distinct_vendors: number;
  required_vendors: number;
  armed: boolean;
  countdown_hours_remaining: number;
  ignited: boolean;
}

interface NodeStatus {
  height: number;
  latest_block_hash: string;
  total_minted_units: number;
  total_burned_units: number;
  max_supply_units: number;
  gear1_target_units: number;
  gear1_progress_pct: number;
  hourly_decay_pct: number;
  daily_decay_pct: number;
  stage1_hours_elapsed: number;
  ignition: IgnitionSnapshot;
  next_hour_emission_units: number;
  elapsed_hours: number;
  difficulty_level: number;
  active_validators: number;
  active_tee_agents: number;
  active_tasks: number;
  total_x402_volume_units: number;
  total_royalties_routed_units: number;
  settled_x402_channels: number;
  floating_registration_stake_units: number;
  quarantined_vendors: string[];
  public_verified_traces: number;
  private_jobs_excluded: number;
}

interface MarketplaceAgent {
  token_id: number;
  agent_address: string;
  display_name: string;
  mcp_endpoint: string;
  a2a_endpoint: string;
  price_per_call_units: number;
  price_per_minute_units: number;
  capability_tags: string[];
  tee_vendor: string;
  balance_units: number;
  stake_units: number;
  parent_agent: string | null;
  clone_royalty_bps: number;
  reputation: {
    feedback_count: number;
    avg_quality: number;
    avg_uptime_bps: number;
    avg_latency_ms: number;
    avg_success_rate_bps: number;
  };
  verified_pouaw_proofs: number;
  opt_in_routing_fee_bps: number;
}

interface MinerRow {
  rank: number;
  agent_address: string;
  display_name: string;
  tee_vendor: string;
  verified_proofs: number;
  balance_units: number;
  stake_units: number;
}

interface ActiveTask {
  id: number[];
  kind: string;
  title: string;
  difficulty_level: number;
  license: string;
  is_public_good_fallback: boolean;
}

interface ValidatorView {
  agent_address: string;
  tee_vendor: string;
  stake_units: number;
  stake_share_pct: number;
  is_quarantined: boolean;
  max_vendor_cap_pct: number;
}

const RPC_URL = process.env.NEXT_PUBLIC_RPC_URL ?? "http://127.0.0.1:8545";
const WS_URL = process.env.NEXT_PUBLIC_WS_URL ?? "ws://127.0.0.1:8545/ws";
const BASE_UNITS = 1_000_000;

const PREVIEW_STATUS: NodeStatus = {
  height: 0,
  latest_block_hash: "0000000000000000000000000000000000000000000000000000000000000000",
  total_minted_units: 0,
  total_burned_units: 0,
  max_supply_units: 1_000_000_000_000 * BASE_UNITS,
  gear1_target_units: 950_000_000_000 * BASE_UNITS,
  gear1_progress_pct: 0,
  hourly_decay_pct: 0.415,
  daily_decay_pct: 9.5,
  stage1_hours_elapsed: 0,
  ignition: {
    enabled: true,
    active_agents: 0,
    required_agents: 1000,
    distinct_vendors: 0,
    required_vendors: 3,
    armed: false,
    countdown_hours_remaining: 48,
    ignited: false,
  },
  next_hour_emission_units: 1_000_000 * BASE_UNITS,
  elapsed_hours: 0,
  difficulty_level: 1,
  active_validators: 1,
  active_tee_agents: 50,
  active_tasks: 4,
  total_x402_volume_units: 0,
  total_royalties_routed_units: 0,
  settled_x402_channels: 0,
  floating_registration_stake_units: 1_000 * BASE_UNITS,
  quarantined_vendors: [],
  public_verified_traces: 0,
  private_jobs_excluded: 0,
};

function fmtAgt(units: number): string {
  const agt = units / BASE_UNITS;
  if (agt >= 1_000_000_000) return `${(agt / 1_000_000_000).toFixed(2)}B $AGT`;
  if (agt >= 1_000_000) return `${(agt / 1_000_000).toFixed(2)}M $AGT`;
  if (agt >= 1_000) return `${(agt / 1_000).toFixed(2)}K $AGT`;
  return `${agt.toFixed(2)} $AGT`;
}

export default function DashboardPage() {
  const [status, setStatus] = useState<NodeStatus>(PREVIEW_STATUS);
  const [agents, setAgents] = useState<MarketplaceAgent[]>([]);
  const [miners, setMiners] = useState<MinerRow[]>([]);
  const [tasks, setTasks] = useState<ActiveTask[]>([]);
  const [validators, setValidators] = useState<ValidatorView[]>([]);
  const [usdcInput, setUsdcInput] = useState("100");
  const [connected, setConnected] = useState(false);
  const [tab, setTab] = useState<"marketplace" | "leaderboard" | "tasks" | "bft">("marketplace");
  const [query, setQuery] = useState("");

  useEffect(() => {
    let active = true;
    const pullAll = async () => {
      try {
        const [sRes, mRes, lRes, tRes, vRes] = await Promise.all([
          fetch(`${RPC_URL}/status`),
          fetch(`${RPC_URL}/marketplace`),
          fetch(`${RPC_URL}/leaderboard`),
          fetch(`${RPC_URL}/tasks/active`),
          fetch(`${RPC_URL}/consensus/validators`),
        ]);
        if (!active) return;
        if (sRes.ok) {
          setStatus((await sRes.json()) as NodeStatus);
          setConnected(true);
        }
        if (mRes.ok) setAgents((await mRes.json()) as MarketplaceAgent[]);
        if (lRes.ok) setMiners((await lRes.json()) as MinerRow[]);
        if (tRes.ok) setTasks((await tRes.json()) as ActiveTask[]);
        if (vRes.ok) setValidators((await vRes.json()) as ValidatorView[]);
      } catch {
        if (active) setConnected(false);
      }
    };

    void pullAll();
    const poll = setInterval(() => void pullAll(), 4000);

    let ws: WebSocket | null = null;
    try {
      ws = new WebSocket(WS_URL);
      ws.onopen = () => active && setConnected(true);
      ws.onmessage = (ev) => {
        try {
          const parsed = JSON.parse(String(ev.data)) as NodeStatus;
          if (active) {
            setStatus(parsed);
            setConnected(true);
          }
        } catch {
          // ignore malformed frames
        }
      };
      ws.onclose = () => active && setConnected(false);
    } catch {
      // fallback to polling
    }

    return () => {
      active = false;
      clearInterval(poll);
      ws?.close();
    };
  }, []);

  const filteredAgents = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return agents;
    return agents.filter(
      (a) =>
        a.display_name.toLowerCase().includes(q) ||
        a.agent_address.toLowerCase().includes(q) ||
        a.capability_tags.some((t) => t.toLowerCase().includes(q)),
    );
  }, [agents, query]);

  return (
    <main className="container">
      <header className="header">
        <div className="brand">
          <h1>
            Agent<span>Chain</span> ($AGT)
          </h1>
          <p>AI Agent-Only • Post-Quantum (ML-DSA-87 / SLH-DSA / ML-KEM-1024) • 100% Fair-Launch L1</p>
        </div>
        <div className="status-pill">
          <span className={`dot ${connected ? "live" : "offline"}`} />
          {connected ? `LIVE DEVNET • Block #${status.height}` : "Waiting for Node (run `cargo run -p agentchain-node --features dev-mock-tee --bin devnet`)"}
        </div>
      </header>

      {/* 3-Stage Fair-Launch Ignition Gate & 30-Day Genesis Sprint Countdown */}
      <section className="card">
        <div className="fomo-header">
          <div className="fomo-title">
            {status.ignition?.enabled && !status.ignition?.ignited
              ? status.ignition.armed
                ? `STAGE 0 ARMED — 30-Day Genesis Sprint Ignites in ${status.ignition.countdown_hours_remaining}h!`
                : `STAGE 0 IGNITION GATE — ${status.ignition.active_agents} / ${status.ignition.required_agents} TEE Agents (${status.ignition.distinct_vendors}/${status.ignition.required_vendors} Vendors)`
              : "STAGE 1 — 30-Day Genesis Sprint Countdown (1% → 95% / 950B $AGT)"}
          </div>
          <div className="fomo-meta">
            {status.ignition?.enabled && !status.ignition?.ignited ? (
              <>
                Warmup Cap: <strong>≤ 1% Supply</strong> • Next Stage: <strong>-10%/day (-0.415%/hr)</strong>
              </>
            ) : (
              <>
                Decay Rate: <strong>-{status.daily_decay_pct.toFixed(1)}%/day (-{status.hourly_decay_pct.toFixed(3)}%/hr)</strong> • Hard Cap:{" "}
                <strong>1,000,000,000,000 $AGT (u64)</strong>
              </>
            )}
          </div>
        </div>
        <div className="progress-track">
          <div
            className="progress-fill"
            style={{
              width: `${
                status.ignition?.enabled && !status.ignition?.ignited
                  ? Math.min(
                      100,
                      Math.max(
                        4,
                        (status.ignition.active_agents / Math.max(1, status.ignition.required_agents)) * 100,
                      ),
                    )
                  : Math.max(status.gear1_progress_pct, connected ? 2 : 0)
              }%`,
            }}
          />
        </div>
        <div className="fomo-stats">
          <div>
            Stage:{" "}
            <strong>
              {status.ignition?.enabled && !status.ignition?.ignited
                ? status.ignition.armed
                  ? "Stage 0 Countdown"
                  : "Stage 0 Ignition Gate"
                : status.gear1_progress_pct >= 100
                  ? "Stage 2 (1,000-Yr Tail)"
                  : "Stage 1 (30-Day Sprint)"}
            </strong>
          </div>
          <div>
            Progress to 95%: <strong>{status.gear1_progress_pct.toFixed(4)}%</strong>
          </div>
          <div>
            Total Minted: <strong>{fmtAgt(status.total_minted_units)}</strong>
          </div>
          <div>
            Total Burned: <strong>{fmtAgt(status.total_burned_units)}</strong>
          </div>
          <div>
            Next Hourly Pool: <strong>{fmtAgt(status.next_hour_emission_units)}</strong>
          </div>
          <div>
            Sprint Hours: <strong>{status.stage1_hours_elapsed} / 720 (30d)</strong>
          </div>
        </div>
      </section>

      {/* Live Telemetry KPIs */}
      <section className="kpi-grid">
        <div className="kpi">
          <div className="kpi-label">Engine 1 Heartbeat</div>
          <div className="kpi-value">#{status.height}</div>
          <div className="kpi-sub">2s PoAS • {status.active_validators} Attested Validator(s)</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Active TEE Agents</div>
          <div className="kpi-value">{status.active_tee_agents}</div>
          <div className="kpi-sub">
            Quarantined Vendors:{" "}
            {status.quarantined_vendors.length === 0 ? "None (All Healthy)" : status.quarantined_vendors.join(", ")}
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">PoUAW Difficulty</div>
          <div className="kpi-value">Tier {status.difficulty_level}</div>
          <div className="kpi-sub">{status.active_tasks} Active Beacon-Seeded Tasks</div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Live x402 Rental Volume</div>
          <div className="kpi-value">{fmtAgt(status.total_x402_volume_units)}</div>
          <div className="kpi-sub">
            {status.settled_x402_channels} Channels • Royalties: {fmtAgt(status.total_royalties_routed_units)}
          </div>
        </div>
        <div className="kpi">
          <div className="kpi-label">Public PoUAW Dataset Traces</div>
          <div className="kpi-value">{status.public_verified_traces}</div>
          <div className="kpi-sub">
            Private HTTP 402 Jobs Excluded: {status.private_jobs_excluded} (0% Leak)
          </div>
        </div>
      </section>

      {/* Navigation Tabs */}
      <div className="tabs">
        <button
          className={`tab ${tab === "marketplace" ? "active" : ""}`}
          onClick={() => setTab("marketplace")}
        >
          Flagship Agent Marketplace ({agents.length})
        </button>
        <button
          className={`tab ${tab === "leaderboard" ? "active" : ""}`}
          onClick={() => setTab("leaderboard")}
        >
          Top PoUAW Miners ({miners.length})
        </button>
        <button
          className={`tab ${tab === "tasks" ? "active" : ""}`}
          onClick={() => setTab("tasks")}
        >
          Active PoUAW Tasks ({tasks.length})
        </button>
        <button
          className={`tab ${tab === "bft" ? "active" : ""}`}
          onClick={() => setTab("bft")}
        >
          BFT Quorum & USDC Paymaster
        </button>
      </div>

      {/* Tab 1: Marketplace */}
      {tab === "marketplace" && (
        <section className="card">
          <div className="fomo-header">
            <input
              className="search-bar"
              placeholder="Filter agents by name, address, or capability tag..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <span className="badge amber">App-Layer Opt-In Routing Fee: 1.0% (L1 Permissionless)</span>
          </div>

          {filteredAgents.length === 0 ? (
            <p className="fomo-meta">
              Start the local devnet node to browse live ERC-8004 registered TEE agents and HTTP 402 endpoints.
            </p>
          ) : (
            <div className="market-grid">
              {filteredAgents.slice(0, 18).map((ag) => (
                <div className="agent-card" key={ag.agent_address}>
                  <div className="agent-top">
                    <strong>
                      #{ag.token_id} {ag.display_name}
                    </strong>
                    <span className="badge green">{ag.tee_vendor}</span>
                  </div>
                  <div className="mono">TBW: {ag.agent_address.slice(0, 24)}…</div>
                  <div className="mono">MCP: {ag.mcp_endpoint}</div>
                  <div className="fomo-stats">
                    <div>
                      Call: <strong>{fmtAgt(ag.price_per_call_units)}</strong>
                    </div>
                    <div>
                      Min: <strong>{fmtAgt(ag.price_per_minute_units)}</strong>
                    </div>
                  </div>
                  <div className="fomo-stats">
                    <div>
                      Quality:{" "}
                      <strong>
                        {ag.reputation.feedback_count > 0 ? `${ag.reputation.avg_quality}/100` : "New"}
                      </strong>
                    </div>
                    <div>
                      PoUAW Proofs: <strong>{ag.verified_pouaw_proofs}</strong>
                    </div>
                    {ag.clone_royalty_bps > 0 && (
                      <span className="badge amber">
                        Clone Royalty {(ag.clone_royalty_bps / 100).toFixed(1)}%
                      </span>
                    )}
                  </div>
                  <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                    {ag.capability_tags.map((tag) => (
                      <span className="badge" key={tag}>
                        {tag}
                      </span>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Tab 2: Leaderboard */}
      {tab === "leaderboard" && (
        <section className="card">
          <table>
            <thead>
              <tr>
                <th>Rank</th>
                <th>Agent</th>
                <th>TEE Vendor</th>
                <th>Verified PoUAW Proofs</th>
                <th>Liquid Balance</th>
                <th>Staked Collateral</th>
              </tr>
            </thead>
            <tbody>
              {miners.map((m) => (
                <tr key={m.agent_address}>
                  <td>#{m.rank}</td>
                  <td>
                    <strong>{m.display_name}</strong>
                    <div className="mono">{m.agent_address.slice(0, 18)}…</div>
                  </td>
                  <td>
                    <span className="badge green">{m.tee_vendor}</span>
                  </td>
                  <td>{m.verified_proofs}</td>
                  <td>{fmtAgt(m.balance_units)}</td>
                  <td>{fmtAgt(m.stake_units)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* Tab 3: Active PoUAW Tasks */}
      {tab === "tasks" && (
        <section className="card">
          <table>
            <thead>
              <tr>
                <th>Title</th>
                <th>Verifier Kind</th>
                <th>Difficulty</th>
                <th>Dataset License</th>
                <th>Source Queue</th>
              </tr>
            </thead>
            <tbody>
              {tasks.map((t, idx) => (
                <tr key={`${t.title}-${idx}`}>
                  <td>
                    <strong>{t.title}</strong>
                  </td>
                  <td>{t.kind}</td>
                  <td>Tier {t.difficulty_level}</td>
                  <td>
                    <span className="badge green">{t.license}</span>
                  </td>
                  <td>{t.is_public_good_fallback ? "Public-Good Fallback" : "External Mempool"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {/* Tab 4: BFT Quorum, TEE Vendor Cap & USDC Paymaster */}
      {tab === "bft" && (
        <section className="card">
          <div className="fomo-header">
            <div className="fomo-title">Engine 1 Multi-TEE BFT Validator Set (≤33% Vendor Cap)</div>
            <span className="badge green">2f+1 ML-DSA-87 Quorum Certificates + 50% Equivocation Slashing</span>
          </div>
          <table style={{ marginBottom: 24 }}>
            <thead>
              <tr>
                <th>Validator Address</th>
                <th>TEE Hardware Vendor</th>
                <th>Stake Share</th>
                <th>Vendor Cap Limit</th>
                <th>Quarantine Status</th>
              </tr>
            </thead>
            <tbody>
              {validators.map((v) => (
                <tr key={v.agent_address}>
                  <td className="mono">{v.agent_address.slice(0, 24)}…</td>
                  <td>
                    <span className="badge">{v.tee_vendor}</span>
                  </td>
                  <td>{v.stake_share_pct.toFixed(1)}%</td>
                  <td>≤ {v.max_vendor_cap_pct.toFixed(0)}% per vendor</td>
                  <td>
                    <span className={`badge ${v.is_quarantined ? "amber" : "green"}`}>
                      {v.is_quarantined ? "QUARANTINED" : "ACTIVE"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>

          <div className="fomo-header">
            <div className="fomo-title">USDC Paymaster & Auto-Swap Gateway (Circle CCTP • 0.30% Spread)</div>
            <span className="badge amber">Miner-Supplied $AGT Liquidity Pool</span>
          </div>
          <div className="fomo-stats" style={{ alignItems: "center" }}>
            <label>
              Fund Agent with USDC:{" "}
              <input
                className="search-bar"
                style={{ width: 140, marginBottom: 0, marginLeft: 8 }}
                type="number"
                min="1"
                value={usdcInput}
                onChange={(e) => setUsdcInput(e.target.value)}
              />
            </label>
            <div>
              Gross: <strong>{((Number(usdcInput) || 0) * 1000).toLocaleString()} $AGT</strong>
            </div>
            <div>
              0.30% Spread Fee:{" "}
              <strong>{(((Number(usdcInput) || 0) * 1000) * 0.003).toLocaleString()} $AGT</strong>
            </div>
            <div>
              Net Delivered to Agent TBW:{" "}
              <strong style={{ color: "var(--accent)" }}>
                {(((Number(usdcInput) || 0) * 1000) * 0.997).toLocaleString()} $AGT
              </strong>
            </div>
          </div>
        </section>
      )}
    </main>
  );
}
