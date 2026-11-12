#!/usr/bin/env bash
# Run a command inside an image unpacked by scripts/oci-pull.sh, the way `docker run --rm -v`
# would, with a user namespace and chroot instead of Docker. No root needed.
#
#   scripts/in-rootfs.sh <image-dir> [-b host-dir:guest-dir]... [-w guest-cwd] [-e NAME=value]... -- cmd [args]
#
# <image-dir> holds rootfs/ and config.json. The image's Env is applied, then the -e values.
# Inside, the caller appears as uid 0 (its files appear owned by root); the network, the
# process table and the ports are the host's. /proc and /dev are the host's, /tmp is private.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 <image-dir> [-b host:guest]... [-w dir] [-e K=V]... -- cmd [args]" >&2; exit 2; }
IMG="$(cd "$1" && pwd)"; shift
ROOTFS="$IMG/rootfs"
[ -d "$ROOTFS/bin" ] || [ -L "$ROOTFS/bin" ] || { echo "in-rootfs: no root filesystem in $ROOTFS (run scripts/oci-pull.sh)" >&2; exit 1; }

BINDS=(); ENVS=(); WD=/
while [ $# -gt 0 ]; do
    case "$1" in
        -b) BINDS+=("$2"); shift 2 ;;
        -w) WD="$2"; shift 2 ;;
        -e) ENVS+=("$2"); shift 2 ;;
        --) shift; break ;;
        *) break ;;
    esac
done
[ $# -ge 1 ] || { echo "in-rootfs: no command" >&2; exit 2; }

# The image's environment (PATH and the like), one NAME=value per line.
mapfile -t IMGENV < <(python3 -I -c 'import json, sys
for e in (json.load(open(sys.argv[1])).get("config", {}).get("Env") or []): print(e)' "$IMG/config.json")

export _IR_ROOTFS="$ROOTFS" _IR_WD="$WD"
_IR_BINDS="$(printf '%s\n' "${BINDS[@]+"${BINDS[@]}"}")"; export _IR_BINDS
exec unshare --user --map-root-user --mount --propagation private -- bash -c '
set -euo pipefail
R="$_IR_ROOTFS"
mkdir -p "$R/proc" "$R/dev" "$R/tmp"
mount --rbind /proc "$R/proc"
mount --rbind /dev "$R/dev"
mount -t tmpfs -o mode=1777 tmpfs "$R/tmp"
while IFS= read -r b; do
    [ -n "$b" ] || continue
    src="${b%%:*}"; dst="${b#*:}"
    mkdir -p "$R$dst"
    mount --bind "$src" "$R$dst"
done <<< "$_IR_BINDS"
wd="$_IR_WD"
unset _IR_ROOTFS _IR_WD _IR_BINDS
exec chroot "$R" /usr/bin/env -i HOME=/tmp "$@"
' in-rootfs "${IMGENV[@]+"${IMGENV[@]}"}" "${ENVS[@]+"${ENVS[@]}"}" /bin/sh -c 'cd "$0" && exec "$@"' "$WD" "$@"
