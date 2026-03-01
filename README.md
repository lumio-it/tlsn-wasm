# tlsn-wasm

WASM bindings for TLSNotary MPC-TLS prover with oracle settlement support.

Built on [TLSNotary](https://tlsnotary.org/) alpha-14. Provides the browser-side prover that connects to a TLSNotary verifier/oracle, sends an HTTP request through MPC-TLS, then receives an EIP-712 settlement signature over the reclaimed socket.

Used by [JJSKIN](https://jjskin.com) for trustless CS2 skin trade verification — the browser extension runs this WASM prover against the [oracle server](https://github.com/lumio-it/jjskin-oracle) running inside Intel TDX.

## API

```
Prover State Machine:
  Initialized → setup() → CommitAccepted → sendRequest() → Committed → settle() → Complete
```

### `initialize(config?, threadCount)`

Initialize WASM module and rayon thread pool (call once).

### `new Prover(config)`

Create a prover instance.

```typescript
const prover = new Prover({
  serverName: "api.steampowered.com",  // TLS server name
  maxSentData: 4096,                    // max bytes to send
  maxRecvData: 16384,                   // max bytes to receive
  network: "Bandwidth",                 // "Bandwidth" or "Latency"
});
```

### `prover.setup(verifierUrl)`

Connect to the verifier/oracle via WebSocket and perform MPC setup.

### `prover.sendRequest(proxyUrl, request)`

Send an HTTP request through MPC-TLS. Returns the response (status + headers). The request body is captured in the MPC transcript.

### `prover.transcript()`

Returns the raw `{ sent, recv }` transcript bytes (available after `sendRequest`).

### `prover.settle(revealRanges)`

Reveal selected transcript ranges to the verifier, then read the settlement result from the reclaimed socket.

Returns `SettlementOutput`:

```typescript
{
  signature: string;    // EIP-712 signature (0x-prefixed hex, 65 bytes)
  asset_id: number;     // Steam asset ID that was settled
  decision: number;     // 0 = release (seller paid), 1 = refund (buyer refunded)
  refund_reason: number; // RefundReason enum value (0-16)
}
```

## Usage

```typescript
import init, { initialize, Prover } from 'tlsn-wasm';

// Initialize WASM + rayon thread pool
await init();
await initialize(null, navigator.hardwareConcurrency);

// Create prover
const prover = new Prover({
  serverName: "api.steampowered.com",
  maxSentData: 4096,
  maxRecvData: 16384,
  network: "Bandwidth",
});

// Connect to oracle/verifier
await prover.setup("wss://oracle.example.com/notarize?assetId=123");

// Send HTTP request through MPC-TLS
const response = await prover.sendRequest("wss://oracle.example.com/proxy", {
  uri: "https://api.steampowered.com/IEconService/GetTradeOffer/v1/?key=...&tradeofferid=...",
  method: "GET",
  headers: { "Host": "api.steampowered.com" },
});

// Get transcript and define reveal ranges (hide API key, reveal response)
const { sent, recv } = prover.transcript();
const reveal = {
  sent: [{ start: 0, end: 50 }],       // reveal request line, hide API key
  recv: [{ start: 0, end: recv.length }], // reveal full response
};

// Settle: prove transcript to oracle, receive EIP-712 signature
const result = await prover.settle(reveal);
// result.signature — submit to smart contract via submitSettlement()
```

## Building

Requires nightly Rust with `wasm32-unknown-unknown` target and `wasm-pack` 0.14.0+.

```bash
rustup toolchain install nightly --component rust-src --target wasm32-unknown-unknown
cargo install wasm-pack

./build.sh
# Output: pkg/ directory with .wasm + .js + .d.ts
```

The build script handles:
- LLVM clang detection for `ring` crate cross-compilation (macOS)
- Chrome extension compatibility patching (blob worker → direct URL)
- Package file list fixup

## Architecture

The prover uses a state machine to enforce correct API usage:

1. **`setup()`** — WebSocket to verifier, MPC commitment exchange. A `oneshot` channel captures the socket for later reuse (WASM `spawn_local` has no `JoinHandle`).
2. **`sendRequest()`** — TLS handshake through MPC, HTTP request/response captured in transcript.
3. **`settle()`** — `prove()` sends selected transcript ranges to verifier. After MPC closes, the socket is reclaimed via the oneshot channel to read the binary settlement result (bincode-encoded).

Wire protocol for settlement result: `result_len: u64 (LE) | bincode(SettlementResult)`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT) at your option.
