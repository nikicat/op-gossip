# op-gossip

Real-time OP Stack block monitor. Joins the libp2p gossipsub network to receive blocks directly from the sequencer's p2p gossip — the same way full nodes get "unsafe" blocks before they're posted to L1.

Works with any OP Stack chain: OP Mainnet, Base, World Chain, etc.

## Supported chains

Any OP Stack chain on the shared superchain discv5 network:

| Chain ID | Name |
|----------|------|
| 10 | OP Mainnet |
| 130 | Unichain |
| 185 | Mint |
| 252 | Frax |
| 480 | World Chain |
| 8453 | Base |
| 42220 | Celo |

Other OP Stack chains work too — pass any chain ID with `--chain`. Chains running isolated p2p networks need their bootnodes added via `--bootnodes`.

## Usage

```bash
go build -o op-gossip .
./op-gossip                      # OP Mainnet (chain 10)
./op-gossip --chain 8453         # Base
./op-gossip --chain 480          # World Chain
./op-gossip -v                   # verbose (discovery, mesh, NAT logs)
./op-gossip --nat none           # disable NAT-PMP/UPnP
```

## Output

```
v3 #150105795  08:39:27  0x93a07eb9…51cb21ad  txs=50  gas=14982152/40000000 (37%)  16650B
```

Each line: topic version, block number, timestamp, block hash, tx count, gas used/limit, raw payload size.

## How it works

1. **discv5 discovery** — connects to default bootnodes (OP Labs, Base, Conduit, Uniswap Labs), discovers peers via UDP, filters by `opstack` ENR field for the target chain ID
2. **libp2p + gossipsub** — connects to discovered peers via TCP/noise, subscribes to `/optimism/<chainID>/<version>/blocks` topics (v0-v4)
3. **Block decoding** — snappy decompresses gossip messages, unwraps ExecutionPayloadEnvelope (v3/v4), reads ExecutionPayload SSZ fixed fields

Matches op-node's gossipsub configuration: message ID function (sha256-based), mesh params (D=8, heartbeat=500ms), and `StrictNoSign` policy.

## Flags

| Flag | Default | Description |
|------|---------|-------------|
| `--chain` | `10` | OP Stack chain ID |
| `--nat` | `any` | NAT traversal: `any`, `natpmp`, `upnp`, `extip:<ip>`, `none` |
| `--port` | `9876` | TCP listen port (libp2p) |
| `--udp-port` | `9877` | UDP port (discv5) |
| `--bootnodes` | | Override default bootnodes (comma-separated ENR/enode strings) |
| `-v` | | Verbose logging (discovery, peers, mesh status) |

## Architecture comparison

| | Arbitrum | OP Stack |
|-|----------|----------|
| Feed | Public WebSocket (`wss://arb1.arbitrum.io/feed`) | libp2p gossipsub (p2p network) |
| Discovery | None needed | discv5 UDP + `opstack` ENR field |
| Encoding | JSON + base64 + RLP | Snappy + SSZ |
| Latency | ~250ms (pre-block) | ~2s (block time) |
| Complexity | Trivial | Requires matching gossipsub config |
