#!/usr/bin/env bash
# Routing evidence (spec 11.1): ip route + ip addr on r1/r2 and
# traceroute -n 10.0.1.10 from the last LAN C leecher (p16 at N=16),
# printed and saved to results/evidence/ (or the directory given as $1).
#
# Run as root.  If a topology is already up (e.g. from the Mininet CLI:
#   mininet> sh bash evidence/show_routing.sh
# ) it attaches to the running router/host namespaces with mnexec -a.
# Otherwise it builds a 16-leecher topology, collects, and tears it down.
# Exits non-zero if routes or traceroute hops do not match the spec.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTDIR="${1:-$REPO/results/evidence}"

if [ "$(id -u)" -ne 0 ]; then
    echo "show_routing.sh: must be run as root (sudo)" >&2
    exit 2
fi

cd "$REPO"
# Mininet names each node's shell "bash ... -is mininet:<node>".
if pgrep -f -- '-is mininet:r1$' >/dev/null && pgrep -f -- '-is mininet:r2$' >/dev/null; then
    echo "*** attaching to running topology"
    exec python3 -m topo.evidence --outdir "$OUTDIR"
fi
echo "*** no topology running: starting one (N=16) for the evidence run"
exec python3 -m topo.topo --n 16 --evidence "$OUTDIR"
