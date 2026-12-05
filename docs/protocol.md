# Wire protocol & cryptography

This is the interoperability spec for the v6lan tunnel. Everything below is implemented in [`internal/transport`](../internal/transport) and [`internal/signal/joincode.go`](../internal/signal/joincode.go). Any third-party client (another platform, a phone app, …) must follow it byte-for-byte to join a room.

## 1. Identities

Each node generates an **X25519** key pair on first run (`crypto/ecdh`) and persists it in `v6lan_state.json`. The node's public identity is:

| Field | Type | Notes |
|---|---|---|
| `PeerID` | string | first 8 bytes of the public key, base64 RawURL |
| `PubKeyB64` | string | full 32-byte public key, **standard** base64 (`+/=`) |

> **Gotcha** — `pk` uses *standard* Base64 while `id` and the whole `v6e://` payload use *URL-safe unpadded* Base64. Mixing them up is the #1 interop bug.

## 2. Join code — `v6e://`

```
v6e://<base64url(zlib(json(PeerDescriptor)))>
```

`PeerDescriptor` (see `core/types.go`):

```json
{
  "id":   "8-byte PubKey, base64 RawURL",
  "name": "Alice",
  "pk":   "32-byte X25519 public key, standard Base64",
  "v6":   "2408:8900::1234",
  "p":    45123,
  "vip":  "10.66.0.2",
  "in":   false,
  "room": "room-v6",
  "role": "peer",
  "game": "cs16_p47"
}
```

A join code therefore **reveals the public IPv6 address and UDP port** of the issuer. Share it privately.

## 3. Session key derivation

Given the ECDH shared `secret[32]` and the two public keys, order the keys by unsigned lexicographic comparison (`lo` < `hi`; on equality the local key is `lo`):

```
keyLoToHi = SHA-256("v6_4each/aes256gcm/v2/lo->hi" || secret[32] || lo[32] || hi[32])
keyHiToLo = SHA-256("v6_4each/aes256gcm/v2/hi->lo" || secret[32] || lo[32] || hi[32])
```

| Local is `lo` | tx key | tx dir tag | rx key | rx dir tag |
|---|---|---|---|---|
| yes | `keyLoToHi` | `"LOHI"` | `keyHiToLo` | `"HILO"` |
| no  | `keyHiToLo` | `"HILO"` | `keyLoToHi` | `"LOHI"` |

GCM nonce (12 bytes) = `dirTag[4] || uint64_be(seqCounter)`, with `seqCounter` strictly increasing from 1.

**Replay protection**: 64-packet sliding window per direction. Reject `seq == 0`, `seq <= rxMaxSeq - 64`, or any seq already seen in the bitmap.

## 4. Frame format

There are **no magic bytes, no cleartext message type and no cleartext counter**. The first 24 bytes are randomised per packet:

```
[ 0: 8)  salt        8 B  CSPRNG random
[ 8:16)  senderTag   8 B  = senderPub[0:8]  XOR mask[0:8]
[16:24)  seqCounter  8 B  = uint64_be(seq)  XOR mask[8:16]
[24:  )  ciphertext       AES-256-GCM(plaintext, AAD = pkt[0:24])   (+16 B tag)
```

```
mask[16] = SHA-256("v6_4each/hdr-mask/v2/" || receiverPub[32] || salt[8])[0:16]
```

`receiverPub` is the **peer's** public key when sending and the **local** public key when receiving, so only the intended receiver can locate the sender tag and counter.

### Plaintext

```
[0]  msgType     1 B
[1]  body
```

### Control messages (`PackControlWithPadding`)

```
[0]  padLen      1 B   random 24..112
[1:] core        coreLen B
[ ]  randomPad   padLen B
```

| Type | Name | `core` | Behaviour |
|---|---|---|---|
| `0x02` | `msgPunch` | `[8 B sendUnixNano BE][4 B punchSeq BE]` (12) | Receiver **must** echo the 12 bytes back in a `0x03` |
| `0x03` | `msgPunchAck` | the 12 echoed bytes | Marks the path as punched/direct; RTT computed from the timestamp (RFC 6298 smoothing) |
| `0x04` | `msgKeepalive` | 4 B random tag | Sent only after 6 s (punching) / 12 s (steady) of silence |
| `0x05` | `msgRelayEnvelope` | nested sealed frame + next-hop tag | Relayed via an open-inbound peer |
| `0x06` | `msgPingProbe` | 8 B random token | Receiver **must** echo the token in `0x07` |
| `0x07` | `msgPingAck` | the 8 echoed bytes | Matches a pending probe → RTT |
| `0x08` | `msgPeerExchange` | JSON `[]PeerDescriptor` (+ `forceSelf` flag semantics) | PEX: introduces peers to each other |
| `0x09`–`0x0B` | `msgMatrixRequest` / `Ack` / `Report` | JSON | N×N connectivity matrix |
| `0x0C` | `msgVIPSuggest` | JSON | Host → peer: "please move to this virtual IP" |

### Data messages (`0x01`)

```
[0]  0x01
[1]  chunkFlag   0x00 = single chunk, 0x01 = first fragment, 0x02 = continuation, 0x03 = last
[2:] IPv4 packet (≤ MaxInnerChunk = 1170 B per chunk)
```

Payloads larger than 1170 B (e.g. Rise of Nations' ~1.4 KB DirectPlay frames at adapter MTU 1500) are split into fragments that are reassembled with a 600 ms TTL.

## 5. Hole punching

Both ends bind `[stableV6]:port` where `port` comes from the 32768–59999 pool (avoiding `51820/80/443/8080/6881-6999`). When a peer is added:

1. `0–2 s`: send `msgPunch` every **150 ms**.
2. `2–15 s`: every **450 ms**.
3. after 15 s: every **5 s**.
4. after **120 s** without an answer: circuit breaker → `unreachable` (no more probes; anti-scanner).

The first `msgPunch` received from an unknown-but-whitelisted peer tag is answered immediately, which is what opens the SPI state on both routers. If no direct path forms within 5 s and an open-inbound room member exists, traffic is relayed (`msgRelayEnvelope`) while a background probe every 8 s tries to upgrade to direct.

## 6. Pre-tunnel diagnostics (`internal/diagtest`)

A separate, **unencrypted** TCP6 + UDP6 echo service exists purely for answering "can packets reach me at all?".

- **TCP**: connect → server sends one JSON line `{"service":"v6_4each-test","your_addr":"[2408:…]:12345"}` and keeps the connection open.
- **UDP**: send anything → server replies with a JSON line containing `your_addr` and `echo`.
- Compatible with `Test-NetConnection -ComputerName <v6> -Port <port>`.

STUN probe: RFC 5389 Binding Request to `[2606:4700:49::]:3478`; `XOR-MAPPED-ADDRESS` equal to the local `[v6]:port` ⇒ *port preserved* ⇒ SPI punching should work.

## 7. Security considerations

- **Forward secrecy**: keys are static per node identity; there is no ratcheting. Resetting keys (`ResetIdentity`) generates a fresh pair.
- **Header obfuscation** raises the cost of trivial DPI fingerprinting but is **not** anonymity: the IPv6/UDP tuple is visible to the network.
- **Join codes are bearer descriptors**: anyone holding one can attempt to punch you. Unknown senders are dropped because the receiver cannot derive the mask without the sender being a known peer.
- The web UI has no auth and binds to loopback only.
