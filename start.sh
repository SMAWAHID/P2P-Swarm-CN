#!/usr/bin/env bash
# One command to start the swarm and watch it: bash start.sh  (as root: wsl -u root)
# Options: --n 8   --cs   --loss 5   --delay 100   --no-cli   (bash start.sh --help)
cd "$(dirname "$0")" || exit 1
exec python3 start_swarm.py "$@"
