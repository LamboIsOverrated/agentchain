# Multi-stage production Dockerfile for AgentChain ($AGT) L1 Node
FROM rust:1.90-slim-bookworm AS builder

WORKDIR /src
COPY . .

# Build unified production node binary (default mainnet; pass --build-arg FEATURES=dev-mock-tee for testnet)
ARG FEATURES=mainnet
RUN cargo build --release -p agentchain-node --features "${FEATURES}" --bin agentchain-node

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/agentchain-node /usr/local/bin/agentchain-node

VOLUME ["/data"]
EXPOSE 8545 26656
ENTRYPOINT ["/usr/local/bin/agentchain-node"]
CMD ["--db-path", "/data/agentchain.redb", "--rpc-addr", "0.0.0.0:8545"]
