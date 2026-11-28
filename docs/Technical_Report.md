# BitTorrent-Style P2P File Distribution with Tracker and Chunk Swarming

<p class="meta">Technical report · CS3001 Computer Networks, Fall 2026 · FAST-NUCES Karachi · Instructor: Dr Ghufran Ahmed<br>
Syed Mawahid (24K-1041) · Naheel Muhammad (24K-0830) · Muhammad Sohaib (24K-0577) · Repository: <a href="https://github.com/SMAWAHID/P2P-Swarm-CN">github.com/SMAWAHID/P2P-Swarm-CN</a></p>

## 1. Introduction and objectives

In client-server distribution the server's upload link is the bottleneck. Sending an F-bit file to N clients takes at least D<sub>cs</sub> = max(N·F/u<sub>s</sub>, F/d<sub>min</sub>), so the time grows linearly with N. In peer-to-peer distribution every peer that holds a piece also uploads it, so the bound becomes D<sub>p2p</sub> = max(F/u<sub>s</sub>, F/d<sub>min</sub>, N·F/(u<sub>s</sub> + Σu<sub>i</sub>)), which flattens as the swarm grows (Kurose & Ross, §2.5).

We built a working swarm and checked this law by measurement. It has:

- an HTTP tracker;
- our own length-prefixed peer wire protocol;
- rarest-first piece selection;
- SHA-256 piece verification with bad-peer banning;
- parallel, pipelined downloads;
- churn handling;
- a client-server baseline.

All of it runs on a routed three-subnet Mininet network, and we ran 60 experiment runs over 3 experiments.

With our parameters (F = 50 MiB = 419.4 Mbit, u<sub>s</sub> = 20 Mbit/s, u<sub>i</sub> = 5 Mbit/s), the bounds at N = 16 are **335.5 s** for client-server and **67.1 s** for P2P.

## 2. Architecture and addressing plan

<img class="fig" src="architecture.png" alt="Topology: LAN A (tracker, seed, p1-p5) and LAN B (p6-p11) behind r1, LAN C (p12-p16) behind r2, r1 and r2 joined by a /30 transit link">

| Subnet | CIDR | Gateway | Hosts |
|---|---|---|---|
| LAN A | 10.0.1.0/24 | 10.0.1.1 (r1-eth0) | tracker 10.0.1.10 (TCP 8000), seed 10.0.1.20 (TCP 6881, 8080), p1–p5 .101–.105 |
| LAN B | 10.0.2.0/24 | 10.0.2.1 (r1-eth1) | p6–p11 10.0.2.101–.106 |
| LAN C | 10.0.3.0/24 | 10.0.3.1 (r2-eth0) | p12–p16 10.0.3.101–.105 |
| Transit | 10.0.12.0/30 | point to point | r1-eth2 10.0.12.1, r2-eth1 10.0.12.2 |

**Network setup.**

- **Routers:** r1 and r2 are Mininet hosts with IP forwarding and static routes. r1 reaches 10.0.3.0/24 via 10.0.12.2; r2 reaches 10.0.1.0/24 and 10.0.2.0/24 via 10.0.12.1.
- **Routing check:** a traceroute from p16 to the tracker follows 10.0.3.1 → 10.0.12.1 → 10.0.1.10.
- **Shaping:** `tc tbf` caps each leecher at 5 Mbit/s up and 100 Mbit/s down, and the seed at 20 Mbit/s up.
- **Impairments:** loss and delay are applied with `netem` only on the transit link (r1-eth2, r2-eth1), so flows to and from LAN C are impaired and same-LAN traffic is not.
- **Activation order:** leechers start round robin across LANs A, B and C, so every run with N ≥ 3 spans all three subnets.
- **Full plan:** ports and flows are in `ARCHITECTURE.md`; a Packet Tracer version is `docs/P2P_Swarm_Architecture.pkt`.

## 3. Protocol design

**Tracker (HTTP/1.1 + JSON, Flask, TCP 8000).**

- `GET /announce?info_hash&peer_id&port&event&uploaded&downloaded&left` returns `{interval: 10, peers: [{peer_id, ip, port}], complete, incomplete}`.
- Peers announce on start, every 10 s, on completion and on exit. A peer silent for 30 s is expired.
- `GET /scrape` returns the complete and incomplete counts.
- The tracker takes a peer's IP from the TCP connection.

**Peer wire (TCP 6881).** Every frame is a 4-byte big-endian length, a 1-byte type and the payload:

| Type | Message | Payload |
|---|---|---|
| 0 | HANDSHAKE | tag `P2PCN1`, info_hash (32 B), peer_id (20 B) |
| 1 | BITFIELD | 1 bit per piece (25 B for 200 pieces) |
| 2 / 3 / 4 | REQUEST / PIECE / HAVE | piece index; PIECE adds 256 KiB of data |
| none | KEEPALIVE | length 0 |

**The file and how it moves.**

- **Manifest:** the 50 MiB file is split into 200 pieces of 256 KiB. The manifest lists the SHA-256 of every piece and of the whole file, and its own SHA-256 is the info_hash.
- **Connection checks:** a connection with a wrong info_hash, an oversize length or a malformed frame is closed.
- **TCP only:** chunk transfer needs reliable, ordered delivery, and the tracker is HTTP, so UDP is not used.

## 4. Implementation (F1–F10)

| Feature | Implementation | Owner |
|---|---|---|
| F1 Manifest | `common/manifest.py`: 256 KiB pieces, per-piece and whole-file SHA-256, info_hash | Syed |
| F2 Tracker | `tracker/tracker.py`: announce, peer list, scrape, 30 s expiry by a reaper thread | Syed |
| F3 Handshake, BITFIELD | `common/protocol.py` codec; `peer/peer.py` `_handshake` checks tag and info_hash | Naheel |
| F4 Parallel, pipelined downloader | `peer/peer.py` `_fill_pipeline`: several peers at once, up to 5 outstanding REQUESTs per connection, adapted to the connection's rate | Naheel |
| F5 Rarest-first | `peer/picker.py` `PiecePicker`: availability from BITFIELD/HAVE, random first piece, endgame | Sohaib |
| F6 Verification, banning | `_on_piece`: SHA-256 check, re-request from another peer, ban after 3 failures | Sohaib |
| F7 Uploader, HAVE | `_upload_loop`/`_serve` answer REQUESTs; HAVE sent to every neighbour per verified piece | Naheel |
| F8 Reassembly | `peer/storage.py`: each piece written at its offset; whole-file SHA-256 on completion | Sohaib |
| F9 Client-server baseline | `baseline/`: HTTP server on the seed (TCP 8080), streaming client that verifies every piece | Syed |
| F10 Churn | periodic re-announce, reconnect from the peer list, replace dead connections; seed leaves after one full copy | Syed |

Each peer runs on Python asyncio. The test suite has **346 tests**, all passing on Linux (Ubuntu 24.04 under WSL2, Python 3.12). It covers unit tests, a local 127.0.0.1 swarm, the baseline, and the Wireshark dissector run with real tshark.

## 5. Experimental methodology

| Experiment | Conditions | Held constant | Modes × runs |
|---|---|---|---|
| E1 Scaling | N = 2, 4, 8, 16 leechers | no impairment | client-server and P2P × 3 = 24 runs |
| E2 Packet loss | 0 %, 2 %, 5 % on the transit link, both directions | N = 8, 20 ms RTT | × 3 = 18 runs |
| E3 Delay | 20, 100, 200 ms RTT (10, 50, 100 ms each way) | N = 8, 0 % loss | × 3 = 18 runs |

**How each run works.**

- **Fixed parameters:** 50 MiB file, 256 KiB pieces, the `tbf` caps above, at most 4 outgoing connections per peer.
- **Clean start:** before every run, the harness (`experiments/run_experiment.py`) rebuilds the topology, re-applies the qdiscs, restarts the tracker and every peer with empty state, and logs the run's random seed.
- **What is captured:** peer logs (JSON lines), a transit packet capture and qdisc snapshots.
- **Analysis:** `experiments/analyze.py` turns these into one CSV row per run.
- **Metrics:** distribution time (first leecher start to last finish), per-subnet throughput, seed upload share, transit utilisation, tracker latency, TCP retransmissions (tshark), and hash failures.
- **Reporting:** results are the mean ± sample standard deviation of 3 runs.
- **Outcome:** all 60 runs completed, and every leecher's output matched the original SHA-256.

## 6. Results

### 6.1 E1: scaling with the number of leechers

| N | Client-server (s) | CS bound (s) | P2P (s) | P2P bound (s) | P2P speed-up | Seed share (P2P) |
|---|---|---|---|---|---|---|
| 2 | 48.48 ± 1.89 | 41.94 | 39.60 ± 0.37 | 27.96 | 1.22× | 61.6 % |
| 4 | 94.01 ± 4.32 | 83.89 | 50.51 ± 2.94 | 41.94 | 1.86× | 48.8 % |
| 8 | 175.42 ± 0.00 | 167.77 | 62.12 ± 0.38 | 55.92 | 2.82× | 34.2 % |
| 16 | 350.86 ± 0.01 | 335.54 | 77.60 ± 1.30 | 67.11 | **4.52×** | 21.4 % |

<div class="pair"><img src="../results/figures/e1_dist_time.png" alt="E1 distribution time against N with bounds"><img src="../results/figures/e1_seed_share.png" alt="E1 seed upload share against N"></div>

**What E1 shows.**

- **Client-server grows linearly:** about 21.5 s per extra leecher, against 21.0 s in theory. At N = 8 and 16 it sits only 4.6 % above its bound, which is TCP/IP header overhead (19.13 Mbit/s goodput on a 20 Mbit/s link).
- **P2P grows sublinearly:** from 39.6 s to 77.6 s while N grows eightfold.
- **Close to the bound:** P2P is 11–20 % above its bound at N = 4, 8 and 16, inside the 10–25 % we predicted.
- **The seed's share falls:** from 61.6 % to 21.4 %, tracking the ideal u<sub>s</sub>/(u<sub>s</sub> + N·u<sub>i</sub>) = 66.7 → 20 %. The rest of the data flows between leechers.

### 6.2 E2: packet loss on the transit link (N = 8)

| Loss | Client-server (s) | P2P (s) | LAN C throughput CS / P2P (Mbit/s) | Retransmitted bytes CS / P2P |
|---|---|---|---|---|
| 0 % | 175.56 ± 0.21 | 63.19 ± 0.66 | 2.39 / 6.69 | 0.00 % / 0.00 % |
| 2 % | 210.24 ± 4.52 | 64.98 ± 0.34 | 2.02 / 6.51 | 1.15 % / 1.41 % |
| 5 % | 289.52 ± 2.89 | 69.44 ± 2.37 | 1.47 / 6.07 | 2.33 % / 3.33 % |

<div class="pair"><img src="../results/figures/e2_dist_time_retrans.png" alt="E2 distribution time and retransmissions against loss"><img src="../results/figures/e2_subnet_tput.png" alt="E2 per-subnet throughput against loss"></div>

**What E2 shows.**

- **Client-server suffers most:** at 5 % loss it is 64.9 % slower, because every LAN C leecher must pull the whole file across the lossy link; LAN C throughput falls 38.5 %.
- **P2P is only 9.9 % slower:** its downloader shifts requests to faster connections inside LAN C. The share of LAN C's bytes that came from the other LAN C peer rose from 3.0 % to 23.6 %.
- **Retransmissions read low:** tshark reports less than the configured loss because the capture sits after netem's drop, so many repairs are labelled out-of-order. Retransmissions plus out-of-order come to about the configured rate.

### 6.3 E3: delay on the transit link (N = 8)

| RTT | Client-server (s) | P2P (s) | LAN C throughput P2P (Mbit/s) | Tracker latency P2P (ms) |
|---|---|---|---|---|
| 20 ms | 175.50 ± 0.04 | 64.30 ± 1.89 | 6.55 | 61.0 |
| 100 ms | 179.77 ± 1.24 | 68.25 ± 1.77 | 6.18 | 89.3 |
| 200 ms | 181.53 ± 0.93 | 70.79 ± 3.32 | 5.94 | 132.5 |

<img class="fig small" src="../results/figures/e3_dist_time_vs_rtt.png" alt="E3 distribution time against RTT">

**What E3 shows.**

- **Client-server barely changes (+3.4 % from 20 to 200 ms):** each leecher has one long saturated transfer, so the TCP window grows once.
- **P2P slows by 10.1 %:** its traffic is many short piece transfers over many connections, and at a long RTT each connection needs more round trips to grow its congestion window.
- **Not loss:** the 200 ms captures show no retransmissions, so the slowdown is the slow-start effect the proposal predicted. The longer announce round trip accounts for under one second of it.

## 7. Proof of concept and packet evidence

The live demo (`make demo`, `demo/run_demo.py`) runs 8 steps on the topology with 8 leechers across 3 LANs:

1. Routing evidence and the traceroute.
2. The manifest.
3. The tracker and seed.
4. Swarming, with live per-peer progress.
5. Integrity.
6. Churn.
7. SHA-256 of every output.
8. The client-server baseline.

Results of the recorded run (23 Nov 2026):

- **Speed:** P2P took **67.4 s** and client-server **191.7 s**, so P2P was 2.85× faster. That matches E1's 2.82× at N = 8.
- **Integrity:** a second seed corrupts 30 % of the pieces it sends. 24 hash failures, all detected; every one of the 8 leechers banned it after exactly 3 strikes; **0 corrupt outputs**.
- **Churn:** the seed left after uploading 84.7 MB with all 200 pieces held by peers. p1 and p2 were then killed and expired by the tracker 27.8 s later, and all survivors finished.
- **Files:** 22 output files, **0 SHA-256 mismatches**.

**Packet evidence.**

- **Captures** (`pcaps/`): `announce.pcapng`, `peerwire.pcapng` and `transit_loss5.pcapng`, with a Lua dissector, `evidence/p2pcn.lua`.
- **Annotated Wireshark screenshots** (`docs/screenshots/wireshark/`) show:
  - the announce GET and its JSON reply;
  - HANDSHAKE and BITFIELD in both directions, with the same info_hash as the announce;
  - REQUEST → PIECE → HAVE for piece 69, with p1 serving the piece onward within milliseconds;
  - TCP retransmissions at 5 % loss, all on flows involving LAN C.

## 8. Discussion, deviations and limitations

**Measured against the proposal's predictions.** P2P was 4.52× faster at N = 16 (predicted ≈5×), and the seed's share was 21.4 % (predicted ≈20 %). Two results fall outside the predicted 10–25 % overhead:

- **P2P at N = 2 (+41.6 %).** With two downloaders the seed delivered only 12.6–13.3 of its ~19 Mbit/s. Our hypothesis, unconfirmed, is that ACKs and REQUESTs queue behind each peer's own upload in its small tbf queue.
- **Client-server at N ≥ 8 (+4.6 %).** It sits closer to its bound than predicted, because one saturated tbf link leaves only header overhead.

**Deviations from the proposal.**

- **Connections:** each peer dials at most 4 connections, but connections opened to it also carry downloads. The first design, with a hard limit, stalled at N = 16 (106 s, one leecher uploaded 0 bytes).
- **Pipeline:** the request depth adapts from 1 to 5 instead of staying fixed at 5.
- **Corrupt peer:** it is a second seed, because a peer with no pieces is never asked for one.
- **Bounds:** they are 67.1/335.5 s rather than 64/320 s, because the file is 50 MiB, not 50 MB.
- **Manifest tool:** `make_manifest.py` became `python3 -m common.manifest create`.

**Limitations.**

- **One machine:** all runs used one laptop under WSL2, which pauses for 3–5 s at intervals. These pauses add variance to E1 N = 4 (σ = 4.3 s).
- **Resilience shown once:** integrity and churn appear in the demo (n = 1), not in the 60-run matrix.
- **Rarest-first evidence:** it is tested in unit tests but not logged at runtime.

## 9. Team contributions and AI-use disclosure

| Member | Features | Supporting work |
|---|---|---|
| Syed Mawahid | F1, F2, F9, F10 | Mininet topology, routing, tc setup, routing evidence, experiment harness, README |
| Naheel Muhammad | F3, F4, F7 | Packet captures, Wireshark dissector, annotated screenshots |
| Muhammad Sohaib | F5, F6, F8 | tshark analysis, result CSVs, plots |

Claude Code was used to generate the test suite, the report generator (`docs/make_report.py`), and this documentation based on our written specifications. For the proposal, Claude was used for background research and Gemini was used to generate the equation image.

**References.**

1. J. F. Kurose and K. W. Ross, *Computer Networking: A Top-Down Approach*, 9th ed., §2.5.
2. B. Cohen, "Incentives Build Robustness in BitTorrent," 2003.
3. BEP 3, The BitTorrent Protocol Specification.
4. M. Mathis et al., "The Macroscopic Behavior of the TCP Congestion Avoidance Algorithm," ACM CCR, 1997.
5. Mininet documentation; tc-netem(8) and tc-tbf(8) manual pages.
