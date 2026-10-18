#!/usr/bin/env bash
# Create the deterministic test file (spec Section 5.1).
#
# Usage: scripts/make_testfile.sh [--force] [SIZE_BYTES] [OUTPUT_PATH]
#   SIZE_BYTES   default 52428800 (50 MiB = 200 pieces of 256 KiB)
#   OUTPUT_PATH  default <repo>/data/file50.bin
#
# The bytes are AES-256-CTR keystream from a fixed passphrase, so every machine
# produces an identical file. An existing file of the right size is kept unless
# --force is given. Prints "<sha256>  <path>" on stdout.
set -euo pipefail

usage() { sed -n '2,10s/^# \{0,1\}//p' "$0"; }

force=0
positional=()
for arg in "$@"; do
    case "$arg" in
        --force) force=1 ;;
        -h|--help) usage; exit 0 ;;
        -*) echo "unknown option: $arg" >&2; usage >&2; exit 2 ;;
        *) positional+=("$arg") ;;
    esac
done
if [ "${#positional[@]}" -gt 2 ]; then
    usage >&2
    exit 2
fi

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
size="${positional[0]:-52428800}"
out="${positional[1]:-$repo_root/data/file50.bin}"

if ! [[ "$size" =~ ^[0-9]+$ ]]; then
    echo "SIZE_BYTES must be a non-negative integer, got: $size" >&2
    exit 2
fi
if [ -d "$out" ]; then
    echo "OUTPUT_PATH is a directory: $out" >&2
    exit 2
fi
command -v openssl >/dev/null || { echo "openssl is required" >&2; exit 1; }

if [ "$force" -eq 0 ] && [ -f "$out" ] && [ "$(stat -c %s "$out")" -eq "$size" ]; then
    echo "exists with correct size, keeping: $out" >&2
else
    mkdir -p "$(dirname "$out")"
    tmp="$out.tmp.$$"
    trap 'rm -f "$tmp"' EXIT
    head -c "$size" /dev/zero \
        | openssl enc -aes-256-ctr -pass pass:CS3001-P2P -nosalt -pbkdf2 -iter 1 > "$tmp"
    actual="$(stat -c %s "$tmp")"
    if [ "$actual" -ne "$size" ]; then
        echo "generated $actual bytes, expected $size" >&2
        exit 1
    fi
    mv -f "$tmp" "$out"
    trap - EXIT
    echo "created $out ($size bytes)" >&2
fi

sha256sum "$out"
