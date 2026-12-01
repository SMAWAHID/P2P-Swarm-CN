# P2P swarm vs client-server on a Mininet routed topology

CS3001 Computer Networks, Fall 2026, Project 1.

This repository implements a BitTorrent-style file distribution system in Python: an HTTP
tracker (Flask), a custom binary peer wire protocol over TCP (`P2PCN1`), SHA-256 verification of
every 256 KiB piece, rarest-first piece selection with an endgame mode, and parallel downloading
from several peers at once. A client-server baseline distributes the same 50 MiB file over plain
HTTP from one server. Both run on a Mininet topology with two Linux routers and three subnets,
with `tc tbf` upload caps on every host and `tc netem` delay/loss on the router-to-router transit
link. A harness runs three experiments (scaling, transit loss, transit delay; 3 runs per cell),
computes the metrics, and plots them against the Kurose & Ross Section 2.5 lower bounds. The repo
also contains packet captures, a Wireshark Lua dissector for the peer protocol, routing evidence,
a scripted live demo and a test suite that runs without Mininet.

## Deliverables

| # | Deliverable | Where |
|---|---|---|
| 1 | Project proposal (PDF) | [`Project_Proposal.pdf`](Project_Proposal.pdf) |
| 2 | Architecture diagram with addressing plan: topology, subnets, IPs, ports, devices, communication flows | [`ARCHITECTURE.md`](ARCHITECTURE.md), [`docs/architecture.png`](docs/architecture.png), Packet Tracer version [`docs/P2P_Swarm_Architecture.pkt`](docs/P2P_Swarm_Architecture.pkt) |
| 3 | Packet capture evidence: `.pcapng` files and annotated screenshots | [`pcaps/`](pcaps/) (`announce.pcapng`, `peerwire.pcapng`, `transit_loss5.pcapng`); Wireshark GUI screenshots [`docs/screenshots/wireshark/`](docs/screenshots/wireshark/); tshark-rendered figures [`docs/screenshots/`](docs/screenshots/); dissector [`evidence/p2pcn.lua`](evidence/p2pcn.lua) |
| 4 | Experimental evaluation: 3 experiments, 3+ conditions each, 3 runs per condition (60 runs) | Technical report §5–6; data in [`results/`](results/) |
| 5 | Technical report and README with setup and reproducibility instructions | [`Technical_Report.pdf`](Technical_Report.pdf) (5 pages, source [`docs/Technical_Report.md`](docs/Technical_Report.md)); full report [`docs/report.docx`](docs/report.docx); this README |
| 6 | Working proof of concept, demonstrated live | `make demo` (see [Live proof of concept](#live-proof-of-concept)); captioned demo video (2 min 23 s) [`docs/demo/P2P_Swarm_Demo_2min.mp4`](docs/demo/P2P_Swarm_Demo_2min.mp4) |

## Contents

- [Repository layout](#repository-layout)
- [Requirements and installation](#requirements-and-installation)
- [Quick start: one command per step](#quick-start-one-command-per-step)
- [Architecture](#architecture)
- [Live proof of concept](#live-proof-of-concept)
- [Packet captures and the Wireshark dissector](#packet-captures-and-the-wireshark-dissector)
- [Experiments](#experiments)
- [Results](#results)
- [Design notes and deviations from the spec](#design-notes-and-deviations-from-the-spec)
- [Troubleshooting](#troubleshooting)
- [AI-use disclosure](#ai-use-disclosure)
- [Team](#team)

## Repository layout

| Path | What it is |
| --- | --- |
| `Makefile` | The user-facing commands (`make help` lists them) |
| `start.sh`, `start_swarm.py` | One command to start the swarm and watch it (`sudo bash start.sh`), see [Quick start](#quick-start-one-command-per-step) |
| `requirements.txt` | Python packages (flask, matplotlib, numpy, pandas, pytest) |
| `scripts/make_testfile.sh` | Creates the deterministic 50 MiB test file `data/file50.bin` |
| `common/protocol.py` | Peer wire frame codec and message types |
| `common/manifest.py` | Create / load / verify manifests (`python3 -m common.manifest create\|verify`) |
| `common/logutil.py` | JSON-lines event logger used by every component |
| `common/addressing.py` | The addressing plan, link caps and leecher activation order (single source of truth) |
| `tracker/tracker.py` | Flask tracker: `/announce`, `/scrape`, `/debug/state`, expiry reaper |
| `peer/peer.py` | asyncio peer (seed or leecher), CLI entry point |
| `peer/picker.py` | Piece selection: random first piece, rarest-first, endgame |
| `peer/storage.py` | Preallocated output file, `pwrite`/`pread`, piece and whole-file hashing |
| `baseline/cs_server.py`, `baseline/cs_client.py` | Client-server baseline: threaded HTTP file server and streaming client |
| `topo/topo.py` | Mininet topology (`build_net(n_leechers, mode)`), CLI with `--check` self-test and `--evidence` |
| `topo/impair.py` | netem helpers for the transit link (`apply_transit`, `clear_transit`, `show_qdiscs`) |
| `topo/netconf.py` | Router interface names, transit addressing, checked command helper |
| `topo/evidence.py` | Routing evidence (ip route / ip addr / traceroute) with checks |
| `experiments/conditions.py` | E1, E2, E3 condition table and per-run RNG seeds |
| `experiments/run_experiment.py` | Measurement harness (root) |
| `experiments/analyze.py` | Metrics: `results.csv`, `summary.csv`, `summary_table.md` |
| `experiments/plot.py` | Figures in `results/figures/` |
| `evidence/show_routing.sh` | Routing evidence entry point (root) |
| `evidence/capture_demo.sh`, `evidence/capture_demo.py` | Records the three packet captures (root) |
| `evidence/p2pcn.lua` | Wireshark / tshark dissector for the peer wire protocol |
| `demo/run_demo.py` | Scripted 8-step live demo (root) |
| `docs/architecture.png`, `docs/message_flow.png` (+ `.svg`) | Diagrams, generated by `docs/make_diagrams.py` |
| `docs/screenshots/` | Annotated capture figures generated by `docs/make_capture_figures.py`, with their own README |
| `docs/report.docx` | The technical report, generated from `results/` by `docs/make_report.py` (see below) |
| `pcaps/` | `announce.pcapng`, `peerwire.pcapng`, `transit_loss5.pcapng` and tshark text summaries (`*.txt`) |
| `tests/` | pytest suite (unit tests, local 127.0.0.1 swarm, baseline, dissector); `tests/fixtures/retrans_s96.pcap` |
| `data/` | `file50.manifest.json` (committed) and the generated `file50.bin` (not committed; `make testfile` recreates it byte for byte) |
| `results/` | Experiment runs (`raw/`), analysis (`results.csv`, `summary.csv`, `summary_table.md`), figures, demo transcript, routing evidence, the first-design run (`first_design/`) and `test_collect.txt` (the test list the report quotes) |
| `LICENSE` | Apache License 2.0 |

To rebuild the report on Windows or Linux (needs `pip install python-docx`; pandas is not
needed): `python docs/make_report.py --results results --tests-file results/test_collect.txt`.
Refresh the test list first with `python3 -m pytest --collect-only -q tests > results/test_collect.txt`.

The repository includes the captures in `pcaps/` and the measured results in `results/` (raw
logs and transit captures of all 60 runs, about 520 MB) because they are part of the submission.
`.gitignore` leaves out only the 50 MiB test file `data/file50.bin` (run `make testfile` to
recreate it byte for byte), development scratch directories `results/dev*`, and Python caches.
`results/first_design/` holds the one development run from the first peer design that the report
quotes in its discussion.

## Requirements and installation

- Linux with Mininet 2.3, Open vSwitch, `tc` (iproute2) and root access. Tested on Ubuntu 24.04
  under WSL2 (kernel 6.6.87.2-microsoft-standard-WSL2, Mininet 2.3.0, OVS 3.3.9, tshark 4.2.2).
- Python 3.8 or newer. The test suite was run on Python 3.8.20 and 3.12.3; the Mininet runs used
  the system Python 3.12.3.
- No cloud services, API keys or downloads beyond the packages below.

The root targets run `sudo python3 ...`, so the Python packages must be importable by the
system `python3` as root, not only from a per-user install.

### Ubuntu 22.04, or the official Mininet VM

```sh
sudo apt-get update
sudo apt-get install -y mininet openvswitch-switch tcpdump tshark wireshark-common \
    iproute2 traceroute iperf3 openssl python3-pip python3-venv
sudo systemctl enable --now openvswitch-switch
# from the repository root; installs for root and the normal user alike
sudo -H pip3 install -r requirements.txt
```

On the Mininet VM, `mininet` and Open vSwitch are already installed; the apt line adds the rest.
When the `tshark` package asks whether non-superusers may capture packets, either answer is fine:
all captures here are taken by `tcpdump` running as root.

### Ubuntu 24.04 (native)

Ubuntu 24.04 marks the system Python as externally managed (PEP 668), so `sudo pip3 install`
is refused. Install the same Python packages from apt instead (this is what we used; the
versions satisfy `requirements.txt`):

```sh
sudo apt-get update
sudo apt-get install -y mininet openvswitch-switch tcpdump tshark wireshark-common \
    iproute2 traceroute iperf3 openssl python3-pip python3-venv \
    python3-flask python3-matplotlib python3-numpy python3-pandas python3-pytest
sudo systemctl enable --now openvswitch-switch
```

A virtual environment works for the non-root targets (`make test`, `make analyze`, `make plots`),
for example to test on another Python version:

```sh
python3 -m venv ~/venv-p2p && ~/venv-p2p/bin/pip install -r requirements.txt
make test PYTHON=~/venv-p2p/bin/python
```

### Windows 11 + WSL2 (what this project was built and run on)

In an elevated PowerShell:

```powershell
wsl --install -d Ubuntu-24.04
```

Then, inside Ubuntu, make sure systemd is on (`/etc/wsl.conf` must contain `[boot]` and
`systemd=true`, as ours does; after changing it run `wsl --shutdown` from Windows), install the packages exactly as for Ubuntu 24.04 above, and load the kernel modules:

```sh
sudo modprobe -a openvswitch sch_netem sch_tbf
sudo systemctl enable --now openvswitch-switch
```

Notes for WSL2:

- The WSL2 6.6 kernel ships `openvswitch`, `sch_netem` and `sch_tbf` as loadable modules
  (`CONFIG_OPENVSWITCH=m`, `CONFIG_NET_SCH_NETEM=m`, `CONFIG_NET_SCH_TBF=m`). Note the `-a`:
  without it `modprobe` treats the second and third names as parameters of the first module.
  Modules are not reloaded after `wsl --shutdown`; run the `modprobe` line again after a restart.
- Running from the Windows filesystem works: this repo lived at
  `C:\Users\...\p2p-swarm` and was used as `/mnt/c/Users/.../p2p-swarm`. The harness and the demo
  stage logs and pcaps under `/tmp` during a run and copy them to `results/` afterwards, so the
  slow `/mnt/c` file system does not compete with the measurement.
- `tshark` refuses to load Lua plugins as root. Run `tshark` (and `make figures`) as your normal
  user; the capture script already drops to the repo owner for its tshark steps.
- WSL2 sometimes pauses the whole VM for about 3 s every 35 s, which inflates distribution times
  (see [Design notes](#design-notes-and-deviations-from-the-spec)). In the final matrix this
  happened only in the first two cells, E1 N = 2 and N = 4.

### Check the installation

```sh
make help                          # lists the targets
make test                          # no Mininet or root needed
sudo python3 -m topo.topo --n 16 --check
```

`--check` builds the 16-leecher topology and runs a non-interactive self-test: host and route
table checks, `pingall`, traceroute p16 to the tracker, the tbf caps on the access links, the netem
transit qdisc, iperf3 goodput (leecher upload about 5 Mbit/s, download about 100, seed upload about
20) and the transit delay/loss behaviour. It prints `CHECK PASSED` and exits 0, or lists the
failures and exits 1.

## Quick start: one command per step

Run everything from the repository root. Targets marked root call `sudo` themselves.

| Command | Root | What it does | Produces |
| --- | --- | --- | --- |
| `make testfile` | no | Generates the 50 MiB file as AES-256-CTR keystream from a fixed passphrase (`openssl enc`), so every machine gets identical bytes. An existing file of the right size is kept. | `data/file50.bin` (52,428,800 bytes); prints its SHA-256 |
| `make manifest` | no | `testfile`, then `python3 -m common.manifest create data/file50.bin -o data/file50.manifest.json` | `data/file50.manifest.json` (200 pieces of 262,144 bytes) |
| `make test` | no | `python3 -m pytest -q tests`: unit tests, tracker tests, a real tracker + seed + 3 leechers swarm on 127.0.0.1 with a corrupt-peer ban case and a seed-leaves case, baseline tests, dissector tests (skipped without tshark). About 45 s here; 346 tests on Python 3.12. | test report |
| `make topo` | yes | `sudo python3 -m topo.topo --n 16`: builds the topology, prints a summary, opens the Mininet CLI. `make topo N=8` for fewer leechers. | interactive `mininet>`  |
| `sudo bash start.sh` | yes | Starts the whole system in one go and shows it working. It builds the topology and prints the routes and a ping across both routers. It starts the tracker, the seed and N leechers (default 4) and prints a progress table every 2 s, then checks every downloaded file's SHA-256. Finally it opens `mininet>` with the swarm still running. Options: `--n 8` for more leechers; `--cs` to also run the client-server baseline and print the speed-up; `--loss 5 --delay 10` to impair the transit link; `--no-cli` to exit at the end. | progress tables, then interactive `mininet>`; logs in `/tmp/p2p-start/<time>/` |
| `make demo` | yes | `testfile`, then the 8-step live demo (see [Live proof of concept](#live-proof-of-concept)). About 7 minutes in our last run. | `results/demo/demo_<timestamp>.log` and `results/demo/demo_<timestamp>/` |
| `make experiments` | yes | `manifest`, then `run_experiment --exp all --runs 3 --out results/ --resume`: the full 60-run matrix. About 2.5 hours (see [Expected runtime](#expected-runtime)). `RUNS=1` for a quick pass. | `results/raw/<exp>/<cond>/<mode>/run<k>/` |
| `make analyze` | no | `python3 -m experiments.analyze --results results` | `results/results.csv`, `results/summary.csv`, `results/summary_table.md` |
| `make plots` | no | `python3 -m experiments.plot --results results` | `results/figures/*.png` and `*.pdf` |
| `make evidence` | yes | `evidence/show_routing.sh` then `evidence/capture_demo.sh` (see below). Runs `mn -c` first, so do not run it while another topology is up. | `results/evidence/*.txt`, `pcaps/*.pcapng`, `pcaps/*.txt` |
| `make diagrams` | no | Redraws the two diagrams from the constants in `common/` and `topo/` | `docs/architecture.{svg,png}`, `docs/message_flow.{svg,png}` |
| `make figures` | no (must not be root) | Renders the annotated capture figures from the pcaps with tshark | `docs/screenshots/*.png` and `docs/screenshots/README.md` |
| `make clean` | no | Removes only `results/dev*` directories, `__pycache__` and `.pytest_cache`, printing every path. Never touches `results/raw`, `pcaps/` or `data/`. | - |

Make variables: `PYTHON` (default `python3`), `RESULTS` (default `results`), `RUNS` (default 3),
`N` (default 16, for `make topo`), `SUDO` (default `sudo`). Example:
`make analyze plots RESULTS=results/dev`.

A full reproduction from scratch:

```sh
make testfile manifest
make test
sudo python3 -m topo.topo --n 16 --check
make demo
make experiments
make analyze plots
make evidence          # re-records pcaps/; then `make figures` as your normal user
```

## Architecture

![Architecture and addressing plan](docs/architecture.png)

### Topology and addressing

Defined in `common/addressing.py` and `topo/netconf.py`, built by `topo/topo.py`.

| Subnet | CIDR | Gateway (router interface) | Nodes and IPs |
| --- | --- | --- | --- |
| LAN A | 10.0.1.0/24 | 10.0.1.1 (r1-eth0) | tracker 10.0.1.10 (TCP 8000), seed 10.0.1.20 (TCP 6881 peer, TCP 8080 baseline HTTP), p1 to p5 10.0.1.101 to .105 |
| LAN B | 10.0.2.0/24 | 10.0.2.1 (r1-eth1) | p6 to p11 10.0.2.101 to .106 |
| LAN C | 10.0.3.0/24 | 10.0.3.1 (r2-eth0) | p12 to p16 10.0.3.101 to .105 |
| Transit | 10.0.12.0/30 | point-to-point | r1-eth2 10.0.12.1, r2-eth1 10.0.12.2 |

- r1 and r2 are `LinuxRouter` nodes with `net.ipv4.ip_forward=1`. Static routes: r1
  `10.0.3.0/24 via 10.0.12.2`; r2 `10.0.1.0/24 via 10.0.12.1` and `10.0.2.0/24 via 10.0.12.1`.
  Every host's default route is its LAN gateway. `build_net` verifies all of this after start.
- s1, s2, s3 are `OVSBridge` switches in standalone mode, no controller.
- Traceroute from p16 to the tracker: `10.0.3.1`, `10.0.12.1`, `10.0.1.10` (both routers). The
  saved output is in `results/evidence/traceroute_p16_to_tracker.txt` after `make evidence`.

### Link caps

| Link | Type | Upload (host side) | Download (switch side) |
| --- | --- | --- | --- |
| leecher to switch | `TCLink(use_tbf=True)` | 5 Mbit/s | 100 Mbit/s |
| seed to switch | `TCLink(use_tbf=True)` | 20 Mbit/s | 100 Mbit/s |
| tracker to switch | `TCLink(use_tbf=True)` | 100 Mbit/s | 100 Mbit/s |
| router to switch | plain `Link` | no qdisc | no qdisc |
| transit r1-eth2 to r2-eth1 | plain `Link` | `netem rate 100mbit delay <d>ms loss <p>% limit 10000`, installed by `topo/impair.py` on both interfaces | same |

The harness installs the netem qdisc in every run, including 0 ms / 0 %, so the transit always has
a known 100 Mbit/s capacity per direction.

### Leecher activation order

A run with N leechers creates and starts the first N hosts of this list (tracker, seed, both
routers and all switches always exist):

```
p1, p6, p12, p2, p7, p13, p3, p8, p14, p4, p9, p15, p5, p10, p16, p11
```

The order is round-robin over LANs A, B, C, so every N of 3 or more spans all three subnets.

### Peer wire protocol

![Message flow](docs/message_flow.png)

Every message is `length` (uint32 big-endian, counts the type byte plus the payload), then `type`
(uint8), then the payload. `length == 0` is a KEEPALIVE with no type byte. A frame with
`length > 262144 + 16` is rejected and the connection closed (`common/protocol.py`).

| Type | Name | Payload |
| --- | --- | --- |
| 0 | HANDSHAKE | 6-byte protocol tag `P2PCN1` + 32-byte info_hash + 20-byte peer_id |
| 1 | BITFIELD | ceil(num_pieces / 8) bytes, piece 0 is the MSB of byte 0, spare bits zero |
| 2 | REQUEST | uint32 piece index |
| 3 | PIECE | uint32 piece index + piece bytes |
| 4 | HAVE | uint32 piece index |
| (len 0) | KEEPALIVE | none |

- HANDSHAKE is the first message in both directions, BITFIELD the second (all zeros for a leecher
  with nothing). The connection is closed on a wrong tag, a different info_hash, our own peer_id,
  or a banned peer.
- Requests are for whole pieces. Every PIECE is checked against the manifest's SHA-256 before it
  is written. A failed piece is re-requested from another peer and counts a strike against the
  sender; 3 strikes ban that peer.
- The manifest's `info_hash` is the SHA-256 of the manifest JSON without `info_hash`
  (`sort_keys=True`, separators `(',', ':')`); on the wire it is the 32 raw bytes.
- peer_ids are deterministic: the first 20 bytes of SHA-256 of `"<rng_seed>:<name>"`.

### Tracker

`GET /announce` (params `info_hash`, `peer_id`, `port`, `uploaded`, `downloaded`, `left`, `event`)
returns `{"interval": 10, "peers": [...], "complete": c, "incomplete": i}` with up to 30 random
other peers. The peer IP is always the socket address. `GET /scrape?info_hash=` returns
`complete`, `incomplete` and `downloaded`; `GET /debug/state` returns the whole table. Peers silent
for 30 s are expired by a reaper thread every 5 s (`--expiry`, `--reap-every`). Bad parameters get
HTTP 400 with `{"error": ...}`.

### Logs

Every component writes JSON lines: `{"ts": time.time(), "node": ..., "event": ..., ...}`. Peer
events: `start`, `announce_sent`, `announce_recv` (with `latency_ms`), `conn_open`, `conn_close`
(with `reason`), `handshake_ok`, `piece_recv`, `piece_sent`, `hash_fail`, `ban`, `complete`
(with `elapsed_s`, `ok`, `bytes_by_source_ip`), `exit`. The tracker logs one `request` event per
HTTP request and one `expire` event per expired peer. Mininet hosts share one kernel clock, so
timestamps are comparable across hosts.

## Live proof of concept

```sh
make demo                                  # all 8 steps back to back
sudo python3 -m demo.run_demo --step       # pause (Enter) before every step
sudo python3 -m demo.run_demo --quick      # tracker expiry 15 s / reaper 2 s instead of 30 s / 5 s
```

`--out DIR` changes the output directory (default `results/demo`). The demo needs
`data/file50.bin` (`make demo` creates it). It builds the topology with all 16 leecher hosts on the
E1 transit condition (100 Mbit/s, no delay, no loss); only p1 p6 p12 p2 p7 p13 p3 p8 run leechers,
and p14 hosts the corrupt peer in step 5.

| Step | What it shows |
| --- | --- |
| 1 | Topology summary, the transit `tc -s qdisc`, routing evidence (routes on r1/r2, traceroute p16 to the tracker) |
| 2 | Creates a manifest of `data/file50.bin` and prints it (piece hashes abbreviated) |
| 3 | Starts the tracker and the seed and prints `GET /debug/state` |
| 4 | Starts 8 leechers across LANs A, B and C and prints a progress table every 2 s: pieces held, MB received from the seed and from other peers, state. Ends with the p2p distribution time. |
| 5 | Integrity: p14 runs as a second seed with `--corrupt-rate 0.3` (flips one byte in about 30 % of the PIECEs it sends) while 8 fresh leechers download. Prints every `hash_fail` and `ban`, how many PIECEs p14 corrupted, and `common.manifest verify` of every output. |
| 6 | Churn: the seed is restarted with `--leave-after-upload-bytes <file size>` and leaves once it has uploaded that much and other peers hold every piece. Two still-downloading leechers are then killed with SIGKILL (chosen so the 6 survivors still hold every piece between them). Shows the tracker table before and after, the tracker's `expire` events, and the survivors completing. |
| 7 | `sha256sum` of the original and of every output of steps 4, 5 and the step-6 survivors, with MATCH/MISMATCH |
| 8 | The client-server baseline (`cs_server` on the seed host, `cs_client` on the same 8 hosts), then a table of both distribution times next to their bounds and the speed-up |

The demo prints a summary (PASS/FAIL for integrity and churn, sha256 mismatches) and exits 0 only
if every check passed. Everything printed is also written to the transcript
`results/demo/demo_<timestamp>.log`; every component's log, the demo manifest, the routing
evidence and `demo_results.json` go to `results/demo/demo_<timestamp>/` (step prefixes `s4_`,
`s5_`, `s6_`, `cs_`).

## Packet captures and the Wireshark dissector

`make evidence` (or `sudo bash evidence/capture_demo.sh [--outdir pcaps] [--window 60]`) runs an
N = 8 p2p swarm on the E2 `loss5` condition (10 ms each way, 5 % loss both directions) and records
three captures with tcpdump, converted with `editcap -F pcapng`. It then writes a tshark text
summary next to each one and fails unless each capture shows what it must.

| File | Captured on | Shows |
| --- | --- | --- |
| `pcaps/announce.pcapng` | tracker host, `tcp port 8000`, full snaplen | HTTP `GET /announce?...&event=started` from the seed and every leecher and the JSON replies with the peer lists |
| `pcaps/peerwire.pcapng` | leecher p1, `tcp port 6881` (to/from LANs A and B), full snaplen | HANDSHAKE and BITFIELD both ways, pipelined REQUESTs, full 262,144-byte PIECEs reassembled from many TCP segments, HAVE to every connected peer |
| `pcaps/transit_loss5.pcapng` | r1-eth2, snaplen 96, first 60 s | TCP fast retransmissions, timeout retransmissions and duplicate ACKs caused by the netem loss (3.48 % of payload bytes retransmitted in the saved capture) |

The text summaries `pcaps/announce.txt`, `pcaps/peerwire.txt` and `pcaps/transit_loss5.txt`
contain the tshark output and the checks.

### Loading the dissector

`evidence/p2pcn.lua` registers the protocol `P2PCN` on TCP port 6881 and reassembles messages
across TCP segments (`dissect_tcp_pdus`). It shows length, type name, piece index, protocol tag,
info_hash, peer_id and the bitfield (with the number of pieces set).

For one Wireshark session:

```sh
wireshark -X lua_script:evidence/p2pcn.lua pcaps/peerwire.pcapng
```

Permanently: open **Help > About Wireshark > Folders**, find **Personal Lua Plugins**
(on Linux usually `~/.local/lib/wireshark/plugins/`), copy `evidence/p2pcn.lua` there and restart
Wireshark or use **Analyze > Reload Lua Plugins** (Ctrl+Shift+L). On Windows the pcaps can be
opened directly from the repo folder on `C:` with Windows Wireshark; use the folder that the same
About dialog shows.

tshark equivalent (as a normal user, not root):

```sh
tshark -X lua_script:evidence/p2pcn.lua -r pcaps/peerwire.pcapng -Y p2pcn
tshark -r pcaps/announce.pcapng -Y http
tshark -r pcaps/transit_loss5.pcapng -Y tcp.analysis.retransmission
```

Useful display filters:

| Filter | Shows |
| --- | --- |
| `http` or `http.request.uri contains "/announce?"` | tracker announces (announce.pcapng) |
| `p2pcn` | every peer wire message |
| `p2pcn.type == 0 \|\| p2pcn.type == 1` | HANDSHAKE and BITFIELD |
| `p2pcn.type == 2`, `p2pcn.type == 3`, `p2pcn.type == 4` | REQUEST, PIECE, HAVE |
| `p2pcn.index == 69` | everything about one piece |
| `tcp.analysis.retransmission \|\| tcp.analysis.duplicate_ack \|\| tcp.analysis.lost_segment` | loss recovery on the transit |

Other fields: `p2pcn.length`, `p2pcn.keepalive`, `p2pcn.tag`, `p2pcn.info_hash`, `p2pcn.peer_id`,
`p2pcn.bitfield`, `p2pcn.bitfield_set`, `p2pcn.piece_len`, `p2pcn.truncated`.

Without the dissector, Wireshark's built-in BitTorrent heuristic claims port 6881 and labels the
traffic "BitTorrent ... Continuation data". For the snaplen-96 transit capture, disable that
heuristic (**Analyze > Enabled Protocols**, untick BitTorrent) and read it as TCP; if the Lua
dissector is loaded on it, cut segments are marked `[truncated capture: N of M bytes]` instead of
being decoded.

### Capture figures

`docs/screenshots/` holds five annotated figures (announce request, announce response, handshake
and bitfield, request/piece/have, transit retransmissions). They are rendered from tshark
output by `docs/make_capture_figures.py` (packet list from `-T fields`, protocol trees from
`-T pdml`), not screenshots of the Wireshark GUI; every frame number and value in them comes from
the pcaps. [docs/screenshots/README.md](docs/screenshots/README.md) lists each figure's capture,
display filter and frames, and how to take real GUI screenshots of the same packets. Run
`make figures` as a normal user after re-capturing.

## Experiments

### Conditions

| Experiment | Condition ids | Conditions | Held constant | Modes | Runs |
| --- | --- | --- | --- | --- | --- |
| E1 Scaling | `N2`, `N4`, `N8`, `N16` | N = 2, 4, 8, 16 | transit rate 100mbit, no delay, no loss | cs, p2p | 3 per cell |
| E2 Loss | `loss0`, `loss2`, `loss5` | transit loss 0 %, 2 %, 5 % (both directions) | N = 8, delay 10 ms each way (20 ms RTT) | cs, p2p | 3 per cell |
| E3 Delay | `rtt20`, `rtt100`, `rtt200` | transit delay 10, 50, 100 ms each way (20, 100, 200 ms RTT) | N = 8, 0 % loss | cs, p2p | 3 per cell |

That is 20 cells and 60 runs (E1 24, E2 18, E3 18).

### Running

```sh
make experiments                     # all 60 runs, resumable
sudo python3 -m experiments.run_experiment --exp E1 --runs 3 --out results/
sudo python3 -m experiments.run_experiment --exp E1 --cond N16 --mode p2p --runs 1 --out results/dev/
```

Options: `--exp {E1,E2,E3,all}`, `--runs`, `--out`, `--cond <id>`, `--mode {cs,p2p}`,
`--resume`, `--timeout` (default 900 s from leecher launch), `--analyze` (run the analysis as the
normal user at the end).

Per run the harness: runs `mn -c`; builds a fresh network; installs the transit netem qdisc and
saves `tc -s qdisc` before and after; empties `/tmp/p2p`; derives the RNG seed from
(exp, condition, mode, run) and passes it to every process; reads the r1-eth2 byte counters;
starts `tcpdump -i r1-eth2 -s 96`; starts the tracker and the seed (p2p) or `cs_server` (cs) and
waits until it listens; launches all N leechers back to back (the spread is recorded); waits
until every leecher logs `complete` or the timeout; reads the counters again, stops everything,
checks each output file's SHA-256, and copies the logs, pcap and qdisc files to
`results/raw/<exp>/<cond_id>/<mode>/run<k>/` with a `meta.json` (condition, N, seed, file size,
start/end times, status, load average at start and end, peer options, launch spread, tcpdump drop
counts, output hash checks).

Runs of a condition are interleaved across modes (run 1 cs, run 1 p2p, run 2 cs, ...) so slow
drift in machine load affects both modes alike. A run whose leechers do not all complete is marked
`timeout` or `error` and kept, never dropped. `--resume` (always used by `make experiments`) skips
runs whose `meta.json` already says `ok`, so after an interruption just run `make experiments`
again; failed runs are retried. To start over, move the old tree aside
(`mv results/raw results/raw.old`). The harness chowns the results tree to the repository owner so
the analysis runs as a normal user.

### Metrics

Computed by `experiments/analyze.py` from the logs (all timestamps are `time.time()` values):

| Column | Definition |
| --- | --- |
| `dist_time_s` | max(leecher `complete` ts) minus min(leecher `start` ts); empty unless every leecher completed |
| `mean_peer_tput_mbps`, `min_peer_tput_mbps` | file bits / each leecher's elapsed time, where elapsed = `complete.ts - start.ts` from the log timestamps (not the logged `elapsed_s`), so peers and the cs client are measured on the same ruler |
| `tput_lan_a/b/c_mbps` | mean leecher throughput per subnet (empty for a LAN with no leecher, e.g. LAN C at N = 2) |
| `seed_share_pct` | bytes received from the seed IP / all bytes received by leechers, from `complete.bytes_by_source_ip` (or summed `piece_recv` events for a leecher that did not complete); 100 in cs mode by construction |
| `transit_tput_mbps` | (tx + rx byte delta on r1-eth2) * 8 / `dist_time_s`. The window is the distribution time; the counters are read before the tracker starts and after the last leecher completes, so they include a little tracker and teardown traffic |
| `transit_util_pct` | `transit_tput_mbps` / 100 Mbit/s * 100. netem's rate applies per direction, so tx + rx can in principle exceed 100 % |
| `tracker_latency_ms_mean`, `_p95` | `announce_recv.latency_ms` of every successful announce from the leechers and the seed (numpy linear-interpolation percentile) |
| `retrans_pct` | 100 * sum of `tcp.len` of packets tshark flags `tcp.analysis.retransmission` / sum of `tcp.len` of all TCP packets in `transit.pcap`. tshark derives `tcp.len` from the IP total length, so the 96-byte snaplen capture gives the same sums as a full capture (checked on `tests/fixtures/retrans_s96.pcap`). The tap is after netem, so packets netem drops are never in the pcap. Cached per run in `retrans.json`. `--no-tshark` leaves it empty |
| `hash_failures` | count of `hash_fail` events |
| `all_files_ok` | every leecher's `complete.ok` is true |
| `bound_cs_s`, `bound_p2p_s` | the textbook lower bounds below |

`results.csv` has one row per run directory with a `meta.json`, whatever its status; `included`
is true only for runs with status `ok` whose logs show every leecher completing. `summary.csv`
aggregates included runs only: `<metric>_mean` and `<metric>_std` (sample standard deviation)
per (exp, condition, mode), plus `n_runs` and `n_failed`. `summary_table.md` is a readable version.

### Textbook bounds

Kurose & Ross Section 2.5, with F = 52,428,800 * 8 bits, u_s = 20 Mbit/s (seed upload),
u_i = 5 Mbit/s (leecher upload), d_min = 100 Mbit/s:

```
D_cs  = max(N*F/u_s, F/d_min)
D_p2p = max(F/u_s, F/d_min, N*F/(u_s + N*u_i))
```

| N | D_cs (s) | D_p2p (s) |
| --- | --- | --- |
| 2 | 41.9 | 28.0 |
| 4 | 83.9 | 41.9 |
| 8 | 167.8 | 55.9 |
| 16 | 335.5 | 67.1 |

E2 and E3 use N = 8. The bounds do not model RTT or loss.

### Outputs

| Path | Content |
| --- | --- |
| `results/raw/<exp>/<cond_id>/<mode>/run<k>/` | `meta.json`, `tracker.jsonl`, `seed.jsonl`, `p<i>.jsonl`, `*.out` (stdout/stderr), `transit.pcap`, `qdisc_before.txt`, `qdisc_after.txt`, `tcpdump.out`, `retrans.json` (after analysis) |
| `results/results.csv` | one row per run |
| `results/summary.csv` | mean and std per cell |
| `results/summary_table.md` | the summary as Markdown tables |
| `results/figures/` | `e1_dist_time`, `e1_seed_share`, `e2_dist_time_retrans`, `e3_dist_time_vs_rtt`, `e2_subnet_tput`, each as PNG (150 dpi) and PDF |

Figures show the mean over included runs with one-standard-deviation error bars; E1 distribution
time also shows both bounds as dashed lines. A figure whose data is missing is skipped with a
warning; nothing is interpolated.

### Expected runtime

The full matrix (60 runs) took 2.2 hours on our machine (WSL2, 12 logical CPUs; 16:15 to 18:26
on 18 October 2026). Single runs range from under a minute (E1 N2 cs, p2p at small N) to
about 6.5 minutes (E1 N16 cs, which is bounded by the seed's 20 Mbit/s upload: 335.5 s at the
bound). `make analyze` also runs tshark over 60 transit captures (4 in parallel by default,
`--jobs`), cached after the first pass.

## Results

Full matrix, 18 October 2026: 60 of 60 runs completed, every leecher's file matched the
manifest SHA-256 in every run, and there were no hash failures. Times are mean ± sample standard
deviation over 3 runs; "ratio" is the measured time divided by the Kurose & Ross bound. The
complete table with every metric is `results/summary_table.md`, and per-run rows are in
`results/results.csv`.

| Exp | Condition | Client-server time (s) | D_cs (s) | ratio | P2P time (s) | D_p2p (s) | ratio | P2P seed share (%) | Retrans cs / p2p (%) |
|---|---|---|---|---|---|---|---|---|---|
| E1 | N2 | 48.48 ± 1.89 | 41.9 | 1.16 | 39.60 ± 0.37 | 28.0 | 1.42 | 61.6 ± 1.3 | n/a / n/a |
| E1 | N4 | 94.01 ± 4.32 | 83.9 | 1.12 | 50.51 ± 2.94 | 41.9 | 1.20 | 48.8 ± 0.3 | 0.00 / 0.04 |
| E1 | N8 | 175.42 ± 0.00 | 167.8 | 1.05 | 62.12 ± 0.38 | 55.9 | 1.11 | 34.2 ± 0.2 | 0.00 / 0.07 |
| E1 | N16 | 350.86 ± 0.01 | 335.5 | 1.05 | 77.60 ± 1.30 | 67.1 | 1.16 | 21.4 ± 0.5 | 0.00 / 0.07 |
| E2 | loss0 | 175.56 ± 0.21 | 167.8 | 1.05 | 63.19 ± 0.66 | 55.9 | 1.13 | 34.9 ± 0.5 | 0.00 / 0.00 |
| E2 | loss2 | 210.24 ± 4.52 | 167.8 | 1.25 | 64.98 ± 0.34 | 55.9 | 1.16 | 33.6 ± 0.6 | 1.15 / 1.41 |
| E2 | loss5 | 289.52 ± 2.89 | 167.8 | 1.73 | 69.44 ± 2.37 | 55.9 | 1.24 | 33.6 ± 0.5 | 2.33 / 3.33 |
| E3 | rtt20 | 175.50 ± 0.04 | 167.8 | 1.05 | 64.30 ± 1.89 | 55.9 | 1.15 | 34.7 ± 0.5 | 0.00 / 0.00 |
| E3 | rtt100 | 179.77 ± 1.24 | 167.8 | 1.07 | 68.25 ± 1.77 | 55.9 | 1.22 | 34.4 ± 1.4 | 0.00 / 0.00 |
| E3 | rtt200 | 181.53 ± 0.93 | 167.8 | 1.08 | 70.79 ± 3.32 | 55.9 | 1.27 | 35.2 ± 2.1 | 0.00 / 0.00 |

Retransmissions are n/a at N = 2 because neither leecher is in LAN C, so no data crosses the
transit link that is captured.

What the numbers show:

- **Scaling (E1).** Client-server time grows linearly with N and sits 5 % above its bound from
  N = 8 up. That 5 % is the TCP/IP header cost under tbf: 1514 bytes on the wire carry 1448 bytes
  of payload, a factor of 1.046. P2P grows much more slowly. At N = 16 it is 4.5 times faster
  than client-server and 1.16 times its own bound, inside the spec's 25 % target. The seed's
  share of the bytes falls from 62 % at N = 2 to 21 % at N = 16, close to its 20 % share of the
  total upload capacity (20 of 100 Mbit/s).
- **Loss (E2).** At 5 % loss each way, client-server takes 65 % longer and P2P 10 % longer. In
  client-server mode every LAN C client has to pull the whole file across the lossy link. In P2P
  mode the two LAN C leechers (p12, p13) shift towards each other: the share of their bytes that
  came from the other LAN C peer rose from 3 % at 0 % loss to 24 % at 5 % loss (summed over the
  3 runs of each cell), because the request depth follows each connection's measured rate. LAN C
  is still hit hardest in both modes (see `results/figures/e2_subnet_tput.png`).
- **Delay (E3).** Going from 20 to 200 ms RTT adds 3 % to client-server and 10 % to P2P. It is
  not packet loss: the six 200 ms transit captures retransmitted at most 9 bytes of about 100 MB
  each (`retrans.json` in `results/raw/E3/rtt200/`). Client-server is one long saturated transfer
  per leecher, so its TCP window ramps up once. P2P moves the file as many short piece transfers
  over many connections, and at a long RTT each connection needs more round trips to grow its
  congestion window. That is the slow-start effect the proposal predicted. The longer announce
  round trip (61 to 133 ms mean) accounts for under a second of it.
- **N = 2.** This is P2P's weakest cell, at 1.42 times its bound. The cause is explained in the
  [Design notes](#design-notes-and-deviations-from-the-spec).

Figures (PNG and PDF) are in `results/figures/`: `e1_dist_time`, `e1_seed_share`,
`e2_dist_time_retrans`, `e2_subnet_tput`, `e3_dist_time_vs_rtt`. Regenerate everything from the
raw logs with `make analyze plots`.

## Design notes and deviations from the spec

These are the places where the code does something the spec does not say, or says differently.
Each is stated as the code implements it.

**Connections carry data both ways.** On every TCP connection a peer requests pieces the remote
has and it lacks, and serves the remote's REQUESTs for pieces it holds, whichever side dialled.
`--max-conns` (4) limits connections a peer opens and `--max-incoming` (20) those it accepts. Each
connection has a reader task and a separate upload task that serves queued REQUESTs in order, so a
tc-paced upload never stops the same connection's downloads; a remote with more than 64 unanswered
REQUESTs is disconnected. There is at most one connection per pair of peers: if both dial each
other, both keep the connection dialled by the lower peer_id; a second connection claiming an
already-connected peer_id from a different IP is refused, so nobody can cut a connection by
spoofing a peer_id. Availability for rarest-first counts each remote peer once.

Complete peers (the seed and finished leechers) also dial out, up to `--max-conns`, skipping peers
already seen complete, so their upload capacity keeps finding peers that still need pieces. A
connection is closed once both ends are complete.

Why: the first version downloaded only over connections a peer had dialled itself, choosing
sources from the first tracker reply. Peers that announced late were missing from most early
lists, so few or none dialled them, and they could not upload. In a development run (E1 N16, one
run, Mininet) p11, the last to announce, uploaded 0 bytes and p2p took 106.1 s, 1.58 times the
67.1 s bound. With the change, the full matrix measured N16 at 77.60 ± 1.30 s (1.16 times the
bound), N8 at 62.12 ± 0.38 s (1.11 times) and N4 at 50.51 ± 2.94 s (1.20 times).

**Adaptive request depth.** `--pipeline` (default 5) is a maximum, not a fixed depth. Each
connection keeps about 3 s of its measured delivery rate outstanding (smoothed per second),
between 1 and `--pipeline`. A source shared by many downloaders delivers slowly and so holds few
of our requests, instead of parking pieces in its queue while another holder sits idle.

**Endgame.** When every remaining piece is already in flight, a duplicate request may go to a
different peer, at most 2 copies of a piece in flight, and only on a connection with nothing else
outstanding. There is no CANCEL message, so a duplicate queued behind other work would usually be
uploaded after the first copy arrived; the first copy wins and the duplicate is dropped.

**Request timeout is stall-based.** Instead of a deadline per request, the oldest outstanding
request on a connection is timed from max(time it was sent, time the last PIECE arrived on that
connection). PIECEs on one TCP connection arrive in request order, so only the oldest can be
late. A connection that delivers nothing for `--request-timeout` seconds (15) is closed and its
in-flight pieces return to the pool; an uploader that is slow because it serves many peers but
keeps delivering is not cut off. Separately, a connection with nothing received for 120 s is
dropped and a KEEPALIVE is sent after 30 s with nothing sent.

**Replacing useless connections.** A connection this peer dialled that has been useless in both
directions (the remote has nothing we want, we have nothing it lacks, no queued uploads) for 5 s
is closed and replaced, but only when the tracker list offers another candidate. A closed address
is not redialled for 10 s.

**Seed leaving.** With `--leave-after-upload-bytes B`, a peer announces `stopped` and exits once
it has uploaded B bytes. A seed also waits until other peers have advertised (BITFIELD or
HAVE, so verified) every piece. Bytes uploaded alone do not prove a full copy exists outside the
seed: duplicate uploads can leave a piece that only the seed holds, and a PIECE handed to the
kernel can still be lost if its connection resets.

**Leechers keep seeding during experiments.** The harness starts p2p leechers with `--linger 0`
(keep running until killed), so a finished leecher keeps uploading until the run ends, as
BitTorrent clients do and as the textbook model assumes (every peer uploads for the whole
distribution). Recorded as `leecher_linger` in `meta.json`.

**Corrupt peer in the demo is a seed.** The spec says "start one extra peer with
`--corrupt-rate 0.3`". A leecher that starts with nothing would never be asked for a piece, so the
demo starts p14 as a second seed (`--seed --file`) with `--corrupt-rate 0.3`; it advertises every
piece and is picked like any other uploader.

**Demo `--quick`** only shortens the tracker's expiry (15 s instead of 30 s) and reaper period
(2 s instead of 5 s), so the churn step waits less for the killed peers to expire.

**Tracker hardening and extras.** The announce reply also carries `complete` and `incomplete`
counts. A peer_id is bound to the IP that registered it: an announce for that peer_id from a
different IP gets HTTP 403. Memory is bounded (64 swarms, 1000 peers per swarm). The tracker logs
one `request` event per HTTP request (with path, ip, status, peer_id, info_hash, announce event
and `n_peers_returned`) and one `expire` event per expired peer.

**netem `limit 10000`.** netem holds every packet for the configured delay, so its queue must hold
a full bandwidth-delay product or it tail-drops on its own and adds loss nobody asked for. At
100 Mbit/s and 100 ms one way that is 1.25 MB, about 830 full-size packets; netem's default limit
of 1000 packets leaves almost no headroom once ACKs and bursts share the queue. 10000 packets is
about 12 times the BDP and still bounded.

**Mininet's tbf queue is small.** With `use_tbf=True` Mininet installs
`tbf rate <bw>Mbit burst 15000 latency <120/bw>ms`, which is about 15 KB of queue plus a 15 KB
burst on every shaped port, whatever the rate: roughly 15 to 30 KB. That is far below the
bandwidth-delay product at long RTTs: at 200 ms RTT a 5 Mbit/s uploader's BDP is 125 KB and the
seed's (20 Mbit/s) is 500 KB. We did not change Mininet's default. In our E3 runs this queue did
not overflow: the 200 ms transit captures show at most 9 retransmitted bytes per run, so the
growth of distribution time with RTT comes from TCP window ramp-up, not drops (see
[Results](#results)). The bounds ignore RTT.

**96-byte snaplen.** The harness captures the transit with `-s 96` so a 60-run matrix of 50 MiB
transfers does not write gigabytes of payload. `retrans_pct` only needs TCP headers and the IP
total length, so it is unaffected (see the metric definition). The dissector handles cut
segments: it marks them `[truncated capture: N of M bytes]` (`p2pcn.truncated`), and after the
first cut segment in a direction, decodes a later full segment only if it is exactly a chain of
well-formed messages, otherwise it shows it as continuation data rather than misreading the
middle of a PIECE as a header.

**WSL2 pauses.** During development WSL2 sometimes froze the whole VM for about 2.0 to 3.2 s
roughly every 35.2 s (seen in the pcaps and with a plain sleep loop without Mininet). In a run
with these pauses, client-server at N = 16 took 383.9 s, 1.14 times the bound. We did not find
the cause. In the final matrix they appear only in the first two cells, E1 N = 2 and N = 4:
silences of 1.9 to 4.3 s across every process log, about 35 s apart, in all six N = 2 runs and
five of the six N = 4 runs. We found none in the later, longer cells. The P2P runs at N = 8 and
16 log several events per second and have no such gap, and client-server at N = 16 took
350.86 ± 0.01 s in all three runs, 1.046 times the bound, which is exactly the TCP/IP header
overhead of full-size segments under tbf (1514 bytes on the wire for 1448 bytes of payload). We
kept the N = 2 and N = 4 runs as measured rather than re-running only the cells that looked
worse. If your own times come out well above the bounds on WSL, check for these pauses before
anything else.

**Why N = 2 is P2P's weakest cell (1.42 times the bound).** Two things add up. About 3 s of each
run is a VM pause (above). The larger part is the seed: it averaged about 13 Mbit/s of useful
upload against a ceiling of about 19, because it serves only two TCP flows and each one keeps
stalling for 0.3 to 1 s while requests are queued. A single seed flow reaches 18.7 to 19.1
Mbit/s when the other is idle, and the requester keeps the full 5 requests queued 85 to 95 % of
the time, so neither TCP windows nor our request depth limit it. With more flows the stalls
overlap and the seed stays busy: its useful rate is 16.5 Mbit/s at N = 4, 18.7 at N = 8 and
19.0 at N = 16. Our best explanation, which these logs cannot confirm (at N = 2 nothing crosses
the captured transit link), is that each leecher's 5 Mbit/s uplink is full with its upload to the
other leecher, so the ACKs and REQUESTs for its download from the seed queue behind that data in
a roughly 30 KB tbf queue and are delayed or dropped. Client-server at N = 2 does not show this
(17.3 Mbit/s from the same seed, measured the same way) because its clients upload nothing.
Putting fq_codel under each host's tbf, or setting `TCP_NOTSENT_LOWAT` on peer sockets, should
help; we have not tried either.

## Troubleshooting

**Leftover Mininet state** (errors such as "File exists" or "RTNETLINK answers" when building the
topology): run `sudo mn -c`. Know what it does first, because it is not limited to this project:
it kills every process whose command line contains `mininet:` (`pkill -9 -f mininet:`, which
includes any other running Mininet topology), runs `killall` on `controller`, `ping`, `mnexec`
and similar names system-wide, deletes **every** Open vSwitch bridge, deletes leftover Mininet-style
veth links and removes `/tmp/*.out` and `/tmp/*.log`. Check read-only before running it:

```sh
pgrep -af 'mininet:'          # other topologies' node shells
sudo ovs-vsctl list-br        # bridges it would delete (ours are s1, s2, s3)
ls /tmp/*.out /tmp/*.log 2>/dev/null
```

The harness, `make evidence` and the demo run `mn -c` themselves, so do not run them on a machine
where another Mininet topology or OVS bridge is in use.

**Stale processes** from an interrupted run (a peer, tracker or server still holding a port). Find
them read-only, then stop each one by its explicit PID after checking it is ours:

```sh
pgrep -af 'peer.peer|tracker.tracker|cs_server|cs_client'
sudo kill <pid>               # one PID at a time, only after checking its command line
```

The harness prints a warning listing such processes at start but never kills them.

**Port in use** (`listen_error`, "Address already in use"): see what listens, read-only:

```sh
ss -ltnp | grep -E ':(6881|8000|8080)\b'
```

Inside Mininet each host has its own network namespace, so a conflict there means a stale
process inside the namespace, which `mn -c` removes along with the namespace's shell. For the
local tests on 127.0.0.1 the ports are picked free at random.

**Python version.** The code needs Python 3.8 or newer; check with `python3 --version` and
`sudo python3 --version` (root targets use root's `python3`). `ModuleNotFoundError: flask` (or
pandas, matplotlib) under `sudo` means the packages are installed for your user or a venv only;
install them system-wide as described in [Requirements](#requirements-and-installation).
`make test PYTHON=/path/to/python` tests another interpreter.

**WSL: Open vSwitch or tc fails** ("openvswitch kernel module not loaded", `ovs-vsctl` cannot
connect, "Specified qdisc kind is unknown"): load the modules and start the service, then check:

```sh
sudo modprobe -a openvswitch sch_netem sch_tbf
sudo systemctl enable --now openvswitch-switch
lsmod | grep -E 'openvswitch|sch_netem|sch_tbf'
systemctl is-active openvswitch-switch
```

If `systemctl` says systemd is not running, enable systemd in `/etc/wsl.conf` and run
`wsl --shutdown` from Windows.

**Results files owned by root.** The harness and the demo chown what they write to the owner of
the repository directory. If a run was killed before that, `make analyze` may fail with
"Permission denied"; fix it with `sudo chown -R $USER results`.

**tshark and Lua as root.** tshark refuses to run Lua plugins as root, so run
`tshark -X lua_script:...`, `make figures` and `make analyze` as your normal user.

**CPU contention skews results.** Every host, switch and router shares one kernel and the machine's
CPUs. Close other heavy programs before `make experiments` and check the load with `uptime`. Each
run records `load_avg_start` and `load_avg_end` in its `meta.json`, and the harness prints the
1-minute load for every run; rerun cells measured under high load. On WSL, also watch for the VM
pauses described in the design notes.

**A run timed out or failed.** Read `error` and `errors` in its `meta.json` and the `*.out` files
in the run directory; `make experiments` retries non-`ok` runs.

## AI-use disclosure

Claude Code was used to generate the test suite, the report generator (`docs/make_report.py`), and this documentation based on our written specifications. For the proposal, Claude was used for background research and Gemini was used to generate the equation image.

## Team

CS3001 Computer Networks, Fall 2026, BCS-5D, FAST-NUCES Karachi. Instructor: Dr Ghufran Ahmed.

| Name | Roll number | Components |
| --- | --- | --- |
| Syed Mawahid | 24K-1041 | F1 manifest, F2 tracker, F9 client-server baseline, F10 churn handling; Mininet topology, routing and tc setup; experiment harness |
| Naheel Muhammad | 24K-0830 | F3 handshake and bitfield, F4 parallel downloader, F7 uploader and HAVE; packet captures and Wireshark dissector |
| Muhammad Sohaib | 24K-0577 | F5 rarest-first piece selection, F6 verification and banning, F8 reassembly; metrics analysis and plots |
