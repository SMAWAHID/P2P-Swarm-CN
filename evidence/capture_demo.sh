#!/usr/bin/env bash
# Packet-capture evidence (spec 11.2). Run as root from anywhere:
#   sudo bash evidence/capture_demo.sh [--outdir pcaps] [--window 60]
#
# Builds an N=8 p2p swarm on the 5%-loss transit condition and writes
#   pcaps/announce.pcapng       tracker host, tcp port 8000 (GET /announce + JSON reply)
#   pcaps/peerwire.pcapng       leecher p1, tcp port 6881 (HANDSHAKE BITFIELD REQUEST PIECE HAVE)
#   pcaps/transit_loss5.pcapng  r1-eth2, snaplen 96 (TCP retransmissions)
# captured with tcpdump and converted with `editcap -F pcapng`, plus tshark text
# summaries pcaps/{announce,peerwire,transit_loss5}.txt (tshark runs as the
# repository owner, because it refuses Lua plugins as root). Exits non-zero
# unless every capture shows what it must. Uses `mn -c` first, so do not run it
# while another Mininet topology is in use.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [ "$(id -u)" -ne 0 ]; then
    echo "capture_demo.sh: must be run as root (sudo)" >&2
    exit 2
fi
for tool in tcpdump editcap tshark mn; do
    command -v "$tool" >/dev/null || { echo "capture_demo.sh: $tool not installed" >&2; exit 2; }
done
cd "$REPO"
exec python3 -m evidence.capture_demo "$@"
