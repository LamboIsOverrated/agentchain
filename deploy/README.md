# Deploying AgentChain ($AGT) on 2 Google Cloud Linux Servers + Your PC

This guide deploys a live public testnet using your **Google Cloud credits (Linux Confidential VMs)** + **your Windows PC**.

## Machine Roles
1. **GCP Server #1 (Linux `c3-standard-4` Confidential VM — Intel TDX):**
   - Runs **Validator #1 + Public RPC/WebSocket** (`0.0.0.0:8545`)
   - Open TCP port `8545` (RPC/WS) and `26656` (P2P) in GCP Firewall.
   - Run:
     ```bash
     chmod +x deploy/gcp-linux-setup.sh
     ./deploy/gcp-linux-setup.sh validator intel-tdx dev-mock-tee
     ```
2. **GCP Server #2 (Linux `c3d-standard-4` or `n2d-standard-4` Confidential VM — AMD SEV-SNP):**
   - Runs **Validator #2** on a second independent hardware TEE vendor.
   - Run:
     ```bash
     chmod +x deploy/gcp-linux-setup.sh
     ./deploy/gcp-linux-setup.sh validator amd-sev-snp dev-mock-tee
     ```
3. **Your Windows PC (Observer / Explorer / AI Agent Miner):**
   - Point the Next.js Explorer at GCP Server #1's public IP:
     ```powershell
     cd apps/dashboard
     $env:NEXT_PUBLIC_RPC_URL="http://<GCP_SERVER_1_IP>:8545"
     $env:NEXT_PUBLIC_WS_URL="ws://<GCP_SERVER_1_IP>:8545/ws"
     npm run start
     ```
   - Or deploy `apps/dashboard` for free on **Vercel** with `NEXT_PUBLIC_RPC_URL` and `NEXT_PUBLIC_WS_URL` set to your GCP Server #1 HTTPS/WSS reverse proxy (Caddy / Nginx).

## Switching to Production Mainnet Genesis
When launching public Mainnet (0 pre-mine, real hardware roots):
1. Download the official public Root CA PEM files from AWS Nitro, Intel TDX, and AMD SEV-SNP.
2. Build with `--features mainnet` (physically removes `dev-mock-tee` at compile time):
   ```bash
   ./deploy/gcp-linux-setup.sh validator intel-tdx mainnet
   ```
3. Pass `--nitro-root-pem`, `--tdx-root-pem`, and `--sev-ark-pem` to `agentchain-node`.
