# Deploying AgentChain ($AGT) — Local PC (Zero VMs) OR 2 Google Cloud Linux Servers + PC

## Option 1: Zero VMs (100% Local on Your PC — Multi-Node Testnet)
You can run a full multi-node cluster + 50-agent devnet + live Explorer right on your PC with zero cloud servers:
```powershell
# Terminal 1 — Validator #1 (localhost:8545 RPC, localhost:26656 P2P)
cargo run -p agentchain-node --features dev-mock-tee --bin agentchain-node -- `
  --role validator --vendor dev-mock --db-path ./data/node1.redb `
  --rpc-addr 127.0.0.1:8545 --p2p-addr 127.0.0.1:26656 `
  --ignition-agents 10 --ignition-vendors 1 --ignition-countdown-hours 1

# Terminal 2 — Synced Observer Node #2 peering to Node #1 over TCP P2P
cargo run -p agentchain-node --features dev-mock-tee --bin agentchain-node -- `
  --role observer --vendor dev-mock --db-path ./data/node2.redb `
  --rpc-addr 127.0.0.1:8546 --p2p-addr 127.0.0.1:26657 `
  --peers 127.0.0.1:26656

# Terminal 3 — Live Explorer & Marketplace UI (http://localhost:3000)
cd apps/dashboard; npm run dev
```

## Option 2: Public Testnet on 2 Google Cloud Linux Confidential VMs + Your PC
1. **GCP Server #1 (Linux `c3-standard-4` Confidential VM — Intel TDX):**
   - Open TCP ports `8545` (RPC/WS) and `26656` (P2P) in GCP Firewall.
   - Run Validator #1 with testnet Ignition Gate (`10` agents / `2` vendors / `1h` countdown):
     ```bash
     git clone https://github.com/LamboIsOverrated/agentchain.git && cd agentchain
     chmod +x deploy/gcp-linux-setup.sh
     ./deploy/gcp-linux-setup.sh validator intel-tdx dev-mock-tee "" 10 2 1
     ```
2. **GCP Server #2 (Linux `c3d-standard-4` or `n2d-standard-4` Confidential VM — AMD SEV-SNP):**
   - Peers to Server #1 over TCP port `26656`:
     ```bash
     git clone https://github.com/LamboIsOverrated/agentchain.git && cd agentchain
     chmod +x deploy/gcp-linux-setup.sh
     ./deploy/gcp-linux-setup.sh observer amd-sev-snp dev-mock-tee "<GCP_SERVER_1_IP>:26656" 10 2 1
     ```
3. **Your Windows PC (Synced Local Observer + Dashboard UI):**
   ```powershell
   cargo run -p agentchain-node --features dev-mock-tee --bin agentchain-node -- `
     --role observer --vendor dev-mock --db-path ./data/pc-observer.redb `
     --rpc-addr 127.0.0.1:8545 --p2p-addr 127.0.0.1:26656 `
     --peers <GCP_SERVER_1_IP>:26656
   ```

## Option 3: Public Mainnet Genesis (`--features mainnet`)
Mainnet requires real hardware TEE attestation (Law 2) and defaults to the full Stage 0 Ignition Gate (`1,000` TEE agents across `>= 3` hardware vendors + `48h` countdown):
```bash
./deploy/gcp-linux-setup.sh validator intel-tdx mainnet "" 1000 3 48
```
Pass `--nitro-root-pem`, `--tdx-root-pem`, and `--sev-ark-pem` with the official vendor Root CA PEM files.
