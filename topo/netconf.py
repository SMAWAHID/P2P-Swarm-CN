"""Router interface names, transit addressing and a checked command helper.

Shared by topo.topo, topo.impair and topo.evidence.  Kept free of any
import of topo.topo so that ``python3 -m topo.topo`` never loads that module
twice (once as ``__main__`` and once by name).
"""

import os
import subprocess
from typing import Iterable, Sequence

# Interface names, exactly as in spec section 4.1.
R1_LAN_A = "r1-eth0"
R1_LAN_B = "r1-eth1"
R1_TRANSIT = "r1-eth2"
R2_LAN_C = "r2-eth0"
R2_TRANSIT = "r2-eth1"

# Point-to-point transit 10.0.12.0/30.
TRANSIT_PREFIX = "10.0.12.0/30"
R1_TRANSIT_IP = "10.0.12.1"
R2_TRANSIT_IP = "10.0.12.2"
TRANSIT_PREFIXLEN = 30

# (router node name, interface) pairs whose root qdisc impair.py owns.
TRANSIT_IFACES = (("r1", R1_TRANSIT), ("r2", R2_TRANSIT))


class CommandError(RuntimeError):
    """A command run inside a Mininet node exited with an unexpected code."""


def run_checked(node, argv, ok_codes=(0,)):
    # type: (object, Sequence[str], Iterable[int]) -> str
    """Run ``argv`` (a list, never a shell string) in ``node``'s namespace.

    Uses Mininet's ``Node.pexec`` so nothing is interpreted by a shell and
    the exit code is available.  Returns stdout; raises CommandError with
    the node name, command and stderr if the exit code is not in ok_codes.
    """
    argv = [str(a) for a in argv]
    out, err, code = node.pexec(argv)
    if code not in tuple(ok_codes):
        raise CommandError("%s: `%s` exited %d: %s" % (
            node.name, " ".join(argv), code, (err or out).strip()))
    return out


def run_in_pid(pid, argv, ok_codes=(0,)):
    # type: (int, Sequence[str], Iterable[int]) -> str
    """Run ``argv`` in the network namespace of process ``pid`` via mnexec.

    Used when attaching to a topology started by another process, where no
    Mininet object is available.
    """
    cmd = ["mnexec", "-a", str(int(pid))] + [str(a) for a in argv]
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          universal_newlines=True)
    if proc.returncode not in tuple(ok_codes):
        raise CommandError("pid %d: `%s` exited %d: %s" % (
            pid, " ".join(cmd), proc.returncode,
            (proc.stderr or proc.stdout).strip()))
    return proc.stdout


def _owned_by_root(proc_dir):
    # type: (str) -> bool
    """True if real, effective, saved and fs uid of the process are all 0."""
    with open(os.path.join(proc_dir, "status")) as fh:
        for line in fh:
            if line.startswith("Uid:"):
                return all(u == "0" for u in line.split()[1:])
    return False


def find_node_pids(names, proc_root="/proc"):
    # type: (Iterable[str], str) -> dict
    """Map Mininet node names to the pid of their running shell.

    Mininet starts every node as ``bash --norc --noediting -is mininet:<name>``;
    the last argv element identifies the node exactly (so ``p1`` never matches
    ``p12``).  Only processes owned by root count: the caller is root and is
    about to ``mnexec -a`` into the process's network *and mount* namespaces,
    so a look-alike process started by an unprivileged user (whose mount
    namespace could put its own binary at /usr/bin/ip) must never be chosen.
    Nodes with no running shell are absent from the result; if a name has
    several shells (two topologies at once) a RuntimeError is raised because
    it would be ambiguous which one to report on.
    """
    wanted = {"mininet:" + n: n for n in names}
    found = {}  # type: dict
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        proc_dir = os.path.join(proc_root, entry)
        try:
            with open(os.path.join(proc_dir, "cmdline"), "rb") as fh:
                argv = fh.read().split(b"\0")
            argv = [a.decode("utf-8", "replace") for a in argv if a]
            if len(argv) < 2 or os.path.basename(argv[0]) != "bash":
                continue
            name = wanted.get(argv[-1])
            if name is None or not _owned_by_root(proc_dir):
                continue
        except (IOError, OSError):
            continue  # process exited or is not readable
        if name in found:
            raise RuntimeError("more than one running Mininet node named %r "
                               "(pids %d and %s); run `mn -c` first"
                               % (name, found[name], entry))
        found[name] = int(entry)
    return found
