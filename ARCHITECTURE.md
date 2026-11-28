# Architecture and addressing plan

BitTorrent-style P2P file distribution with a tracker and chunk swarming, CS3001 Computer Networks Project 1 (Syed Mawahid 24K-1041, Naheel Muhammad 24K-0830, Muhammad Sohaib 24K-0577).

The network runs in Mininet on one Ubuntu machine: 2 Linux routers, 3 host LANs, 1 point-to-point transit link and 18 hosts. Every value below is taken from the code that builds it: `common/addressing.py`, `topo/netconf.py`, `topo/topo.py` and `topo/impair.py`.

![Topology and addressing plan](docs/architecture.png)

The same topology, with the same addresses and router configuration, is also available as a Cisco Packet Tracer 9.0.1 file: [`docs/P2P_Swarm_Architecture.pkt`](docs/P2P_Swarm_Architecture.pkt). Packet Tracer has no equivalent of Mininet's `tc tbf` rate limits or `netem` impairments, so those exist only in the Mininet build.

## Topology

```text
                 10.0.12.0/30 transit (netem loss/delay applied here only)
        r1 ─────────────────────────────────────────────── r2
   eth0 │  eth1 │  eth2: 10.0.12.1               10.0.12.2: eth1  │ eth0
        │       │                                                 │
       s1       s2                                                s3
   LAN A        LAN B                                          LAN C
 10.0.1.0/24    10.0.2.0/24                                    10.0.3.0/24
 tracker, seed  p6 .. p11                                      p12 .. p16
 p1 .. p5
```

- **Routers** `r1` and `r2` are Mininet hosts with `net.ipv4.ip_forward=1` and static routes (`LinuxRouter` in `topo/topo.py`).
- **Switches** `s1`, `s2`, `s3` are Open vSwitch bridges, one per LAN.
- **Paths:** traffic inside a LAN is switched; LAN A ↔ LAN B crosses r1 (one hop); anything to or from LAN C crosses r1, the transit link and r2 (two hops).

## Subnets

| Subnet | CIDR | Gateway (router interface) | Switch | Hosts |
|---|---|---|---|---|
| LAN A | 10.0.1.0/24 | 10.0.1.1 (`r1-eth0`) | s1 | tracker, seed, p1–p5 |
| LAN B | 10.0.2.0/24 | 10.0.2.1 (`r1-eth1`) | s2 | p6–p11 |
| LAN C | 10.0.3.0/24 | 10.0.3.1 (`r2-eth0`) | s3 | p12–p16 |
| Transit | 10.0.12.0/30 | point to point | none | `r1-eth2` 10.0.12.1, `r2-eth1` 10.0.12.2 |

## Devices and IP addresses

| Device | Role | LAN | IP address | Default gateway | Listening ports |
|---|---|---|---|---|---|
| tracker | HTTP tracker (Flask) | A | 10.0.1.10 | 10.0.1.1 | TCP 8000 |
| seed | Holds the full file; also the HTTP server in client-server mode | A | 10.0.1.20 | 10.0.1.1 | TCP 6881 (peer wire), TCP 8080 (baseline HTTP) |
| p1–p5 | Leechers | A | 10.0.1.101–10.0.1.105 | 10.0.1.1 | TCP 6881 |
| p6–p11 | Leechers | B | 10.0.2.101–10.0.2.106 | 10.0.2.1 | TCP 6881 |
| p12–p16 | Leechers | C | 10.0.3.101–10.0.3.105 | 10.0.3.1 | TCP 6881 |
| r1 | Router | A, B, transit | 10.0.1.1, 10.0.2.1, 10.0.12.1 | none | none |
| r2 | Router | C, transit | 10.0.3.1, 10.0.12.2 | none | none |

Outgoing connections use ephemeral source ports.

**Leecher activation order.** A run with N leechers starts the first N of: p1, p6, p12, p2, p7, p13, p3, p8, p14, p4, p9, p15, p5, p10, p16, p11. The order goes round robin across LANs A, B and C, so every run with N ≥ 3 spans all three subnets.

## Routing

| Router | Destination | Next hop / interface | Type |
|---|---|---|---|
| r1 | 10.0.1.0/24 | `r1-eth0` | connected |
| r1 | 10.0.2.0/24 | `r1-eth1` | connected |
| r1 | 10.0.12.0/30 | `r1-eth2` | connected |
| r1 | 10.0.3.0/24 | via 10.0.12.2 | static |
| r2 | 10.0.3.0/24 | `r2-eth0` | connected |
| r2 | 10.0.12.0/30 | `r2-eth1` | connected |
| r2 | 10.0.1.0/24 | via 10.0.12.1 | static |
| r2 | 10.0.2.0/24 | via 10.0.12.1 | static |

Every host's default route is its LAN gateway. The routing evidence is captured on every run (`results/evidence/`): `ip route` on both routers, and a traceroute from p16 (10.0.3.105) to the tracker (10.0.1.10), whose path is 10.0.3.1 → 10.0.12.1 → 10.0.1.10.

## Link capacities and impairments

| Link | Shaping | Tool |
|---|---|---|
| Leecher ↔ switch | upload 5 Mbit/s, download 100 Mbit/s | `tc tbf` via `TCLink(use_tbf=True)`; host side = upload, switch side = download |
| Seed ↔ switch | upload 20 Mbit/s, download 100 Mbit/s | `tc tbf` |
| Tracker ↔ switch | upload 100 Mbit/s, download 100 Mbit/s | `tc tbf` |
| r1 ↔ r2 transit | rate 100 Mbit/s, plus the experiment's loss and delay | `tc netem` on `r1-eth2` and `r2-eth1` only (`topo/impair.py`) |

Because loss and delay are applied only on the transit link, every flow to or from LAN C is impaired and same-LAN traffic never is. E2 applies 0, 2 or 5 % loss in both directions at 20 ms RTT. E3 applies 10, 50 or 100 ms each way (20, 100 or 200 ms RTT) at 0 % loss.

## Ports and protocols

| Port | Protocol | Server | Client | Purpose |
|---|---|---|---|---|
| TCP 8000 | HTTP/1.1 + JSON | tracker | every peer and the seed | `GET /announce`, `GET /scrape` |
| TCP 6881 | P2PCN peer wire (binary, length-prefixed) | every peer and the seed | every peer | pieces, both directions on one connection |
| TCP 8080 | HTTP/1.1 | seed (`baseline/cs_server.py`) | every leecher (`baseline/cs_client.py`) | client-server baseline only |

All traffic is TCP. Chunk transfer needs reliable, ordered delivery, and the tracker is HTTP, so UDP is not used.

## Communication flows

### 1. Tracker announce (HTTP, TCP 8000)

```text
GET /announce?info_hash=<hex>&peer_id=<hex>&port=6881&event=started&uploaded=0&downloaded=0&left=52428800
→ 200 {"interval": 10, "peers": [{"peer_id": "...", "ip": "10.0.2.103", "port": 6881}, ...], "complete": 1, "incomplete": 7}
```

- Peers announce with `event=started` on start, then every `interval` (10 s), then `event=completed` when the file is done and `event=stopped` on exit.
- A peer silent for 30 s is expired (the reaper runs every 5 s).
- `GET /scrape?info_hash=<hex>` returns the `complete` and `incomplete` counts.
- The tracker records the peer's IP from the connection (`request.remote_addr`), not from the request.

### 2. Peer wire protocol (TCP 6881)

Every frame is a 4-byte big-endian length, then a 1-byte type, then the payload. The length counts the type byte plus the payload (`common/protocol.py`).

| Type | Message | Payload |
|---|---|---|
| 0 | HANDSHAKE | tag `P2PCN1` (6 B) + info_hash (32 B) + peer_id (20 B) |
| 1 | BITFIELD | 1 bit per piece, 25 B for 200 pieces (piece 0 = most significant bit of byte 0) |
| 2 | REQUEST | piece index (4 B) |
| 3 | PIECE | piece index (4 B) + piece data (256 KiB) |
| 4 | HAVE | piece index (4 B) |
| none | KEEPALIVE | length 0, no type byte |

```mermaid
sequenceDiagram
    participant L as Leecher (e.g. p12, 10.0.3.101)
    participant T as Tracker 10.0.1.10:8000
    participant P as Peer (e.g. p7, 10.0.2.102:6881)
    L->>T: GET /announce?event=started
    T-->>L: {interval: 10, peers: [...]}
    L->>P: TCP connect to port 6881
    L->>P: HANDSHAKE (P2PCN1, info_hash, peer_id)
    P-->>L: HANDSHAKE + BITFIELD
    L->>P: BITFIELD
    loop rarest-first, up to 5 requests outstanding
        L->>P: REQUEST(i)
        P-->>L: PIECE(i, 256 KiB)
        Note over L: SHA-256 check against the manifest; write at offset i x 256 KiB
        L->>P: HAVE(i), sent to every connected peer
    end
    L->>T: GET /announce?event=completed
```

How the flow works:

- **Handshake checks:** a peer verifies the tag and the info_hash. A wrong info_hash, an oversize length prefix, an unknown type or a malformed payload closes the connection.
- **Piece choice:** pieces are requested rarest-first, counted from neighbours' BITFIELD and HAVE messages. The very first piece is random.
- **Pipelining:** up to 5 REQUESTs per connection, adapted to the connection's measured rate.
- **Bad pieces:** a piece that fails its SHA-256 check is discarded and requested from a different peer. Three failures from the same peer ban it.
- **Idle connections:** KEEPALIVE is sent after 30 s with nothing sent; a connection silent for 120 s is dropped.

### 3. Client-server baseline (HTTP, TCP 8080)

`GET /file50.bin` from every leecher to the seed at 10.0.1.20:8080. The client checks every 256 KiB piece's SHA-256 against the manifest while the download streams.

## File and manifest

- **The file:** `data/file50.bin` is 50 MiB (52,428,800 bytes), regenerated byte for byte by `make testfile`.
- **The manifest:** `data/file50.manifest.json` holds `name`, `size`, `piece_size` (262,144), `num_pieces` (200), `piece_hashes[]` (SHA-256 per piece), `file_sha256` and `info_hash`. The `info_hash` is the SHA-256 of the canonical manifest without the `info_hash` field.

## Where each part lives

| Part | Code |
|---|---|
| Addressing plan | `common/addressing.py` |
| Topology, routers, shaping | `topo/topo.py`, `topo/netconf.py` |
| Transit impairments | `topo/impair.py` |
| Routing evidence | `topo/evidence.py` |
| Manifest | `common/manifest.py` |
| Tracker | `tracker/tracker.py` |
| Peer wire codec | `common/protocol.py` |
| Peer (downloader, uploader, churn) | `peer/peer.py` |
| Rarest-first picker | `peer/picker.py` |
| Verification and reassembly | `peer/storage.py` |
| Client-server baseline | `baseline/cs_server.py`, `baseline/cs_client.py` |
| Wireshark dissector | `evidence/p2pcn.lua` |
