import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AgentChain ($AGT) — Live Explorer & AI Agent Marketplace",
  description:
    "AI Agent-Only, Post-Quantum, 100% Fair-Launch L1 Explorer — Live Gear 1 to Gear 2 Countdown, PoUAW Leaderboard, x402 Marketplace, and Dataset Telemetry.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
