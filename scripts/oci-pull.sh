#!/usr/bin/env bash
# Pull an OCI image from ghcr.io with curl (anonymous token) and unpack it into a plain
# directory, without Docker and without root.
#
#   scripts/oci-pull.sh <repository> <reference> <dest-dir>
#   scripts/oci-pull.sh ledgerhq/ledger-app-builder/ledger-app-builder-lite sha256:442b6f... env/builder
#
# <reference> is a digest (sha256:...) or a tag. A digest reference is checked against the
# bytes received; every blob is checked against its digest. The linux/amd64 image is taken
# from a multi-platform index. Result:
#   <dest-dir>/rootfs        the unpacked root filesystem (all files owned by the caller)
#   <dest-dir>/config.json   the image config (Env, WorkingDir, ...)
#   <dest-dir>/image.txt     repository, reference, resolved digests
# Device nodes and ownership are not reproduced (not needed to run a compiler).
# Needs: curl, tar, python3, sha256sum. Honours https_proxy.
set -euo pipefail

[ $# -eq 3 ] || { echo "usage: $0 <repository> <reference> <dest-dir>" >&2; exit 2; }
REPO="$1"; REF="$2"; DEST="$3"
REGISTRY="${REGISTRY:-ghcr.io}"
mkdir -p "$DEST/blobs"
DEST="$(cd "$DEST" && pwd)"
if [ -f "$DEST/.complete" ] && [ "$(cat "$DEST/.complete")" = "$REPO@$REF" ]; then
    echo "oci-pull: $DEST already holds $REPO@$REF"; exit 0
fi

ACCEPT="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
token() {
    curl -fsS "https://$REGISTRY/token?scope=repository:$REPO:pull&service=$REGISTRY" |
        python3 -I -c 'import sys, json; print(json.load(sys.stdin)["token"])'
}
check() {  # check <file> <sha256:hex>
    local got; got="sha256:$(sha256sum "$1" | cut -d' ' -f1)"
    [ "$got" = "$2" ] || { echo "oci-pull: digest mismatch for $1: got $got, want $2" >&2; return 1; }
}
blob() {  # blob <sha256:hex>  -> $DEST/blobs/<hex>
    local d="$1" f="$DEST/blobs/${1#sha256:}"
    if [ -f "$f" ] && check "$f" "$d" 2>/dev/null; then return 0; fi
    local i
    for i in 1 2 3 4 5; do
        curl -fsSL -C - --retry 3 -H "Authorization: Bearer $(token)" \
            "https://$REGISTRY/v2/$REPO/blobs/$d" -o "$f.part" && break
        echo "oci-pull: retry $i for $d" >&2; sleep 2
    done
    check "$f.part" "$d" && mv "$f.part" "$f"
}

TOKEN="$(token)"
curl -fsS -H "Authorization: Bearer $TOKEN" -H "Accept: $ACCEPT" \
    "https://$REGISTRY/v2/$REPO/manifests/$REF" -o "$DEST/top.json"
case "$REF" in sha256:*) check "$DEST/top.json" "$REF" ;; esac
TOP_DIGEST="sha256:$(sha256sum "$DEST/top.json" | cut -d' ' -f1)"

# An index lists one manifest per platform: take linux/amd64.
PLAT_DIGEST="$(python3 -I - "$DEST/top.json" <<'EOF'
import json, sys
m = json.load(open(sys.argv[1]))
if "manifests" in m:
    for e in m["manifests"]:
        p = e.get("platform", {})
        if p.get("os") == "linux" and p.get("architecture") == "amd64":
            print(e["digest"]); break
    else:
        sys.exit("no linux/amd64 manifest in the index")
EOF
)"
if [ -n "$PLAT_DIGEST" ]; then
    curl -fsS -H "Authorization: Bearer $TOKEN" -H "Accept: $ACCEPT" \
        "https://$REGISTRY/v2/$REPO/manifests/$PLAT_DIGEST" -o "$DEST/manifest.json"
    check "$DEST/manifest.json" "$PLAT_DIGEST"
else
    cp "$DEST/top.json" "$DEST/manifest.json"; PLAT_DIGEST="$TOP_DIGEST"
fi

CONFIG_DIGEST="$(python3 -I -c 'import json, sys; print(json.load(open(sys.argv[1]))["config"]["digest"])' "$DEST/manifest.json")"
mapfile -t LAYERS < <(python3 -I -c 'import json, sys
for l in json.load(open(sys.argv[1]))["layers"]: print(l["digest"])' "$DEST/manifest.json")

blob "$CONFIG_DIGEST"
cp "$DEST/blobs/${CONFIG_DIGEST#sha256:}" "$DEST/config.json"

echo "oci-pull: $REPO@$REF: ${#LAYERS[@]} layers"
pids=()
for d in "${LAYERS[@]}"; do blob "$d" & pids+=($!); done
for p in "${pids[@]}"; do wait "$p"; done

# Unpack in order. A layer's whiteouts (.wh.<name>, .wh..wh..opq) delete what lower layers
# put there, so they are applied before the layer's own files are extracted.
ROOTFS="$DEST/rootfs"
[ -d "$ROOTFS" ] && { chmod -R u+rwX "$ROOTFS" 2>/dev/null || true; rm -rf "$ROOTFS"; }
mkdir -p "$ROOTFS"
for d in "${LAYERS[@]}"; do
    f="$DEST/blobs/${d#sha256:}"
    echo "oci-pull: unpack ${d:7:12} ($(du -h "$f" | cut -f1))"
    tar -tzf "$f" | python3 -I -c '
import os, shutil, sys
root = sys.argv[1]
for line in sys.stdin:
    p = line.rstrip("\n").rstrip("/")
    d, b = os.path.split(p)
    if not b.startswith(".wh."):
        continue
    full = os.path.normpath(os.path.join(root, d))
    if not (full + "/").startswith(root + "/"):
        continue
    if b == ".wh..wh..opq":
        if os.path.isdir(full) and not os.path.islink(full):
            for e in os.listdir(full):
                t = os.path.join(full, e)
                shutil.rmtree(t) if os.path.isdir(t) and not os.path.islink(t) else os.unlink(t)
    else:
        t = os.path.join(full, b[4:])
        if os.path.isdir(t) and not os.path.islink(t):
            shutil.rmtree(t)
        elif os.path.lexists(t):
            os.unlink(t)
' "$ROOTFS"
    # Directories arrive read-only in some layers: keep them writable for later layers.
    tar -xzf "$f" -C "$ROOTFS" --no-same-owner --no-same-permissions --delay-directory-restore \
        --exclude='.wh.*' --exclude='dev/*' --exclude='./dev/*' 2>"$DEST/untar.err" ||
        { grep -v -E "Cannot mknod|Exiting with failure status" "$DEST/untar.err" >&2 || true; }
    chmod -R u+rwX "$ROOTFS" 2>/dev/null || true
done

{
    echo "repository: $REGISTRY/$REPO"
    echo "reference:  $REF"
    echo "top digest (index or manifest): $TOP_DIGEST"
    echo "linux/amd64 manifest:           $PLAT_DIGEST"
    echo "config:                         $CONFIG_DIGEST"
    for d in "${LAYERS[@]}"; do echo "layer:                          $d"; done
} > "$DEST/image.txt"
echo "$REPO@$REF" > "$DEST/.complete"
echo "oci-pull: done: $ROOTFS ($(du -sh "$ROOTFS" | cut -f1))"
