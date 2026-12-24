#!/usr/bin/env bash
# build-vm.sh — render one MeshToad VM's disk + cloud-init seed for UTM import.
#
# Reproducible IaC: nothing binary is committed. This downloads the pinned
# Ubuntu cloud image (verified against Canonical's SHA256SUMS), renders the
# cloud-init templates for the named node, and produces two artifacts under
# build/<node>/ ready to attach in UTM (QEMU backend):
#   disk.qcow2  — the node's boot disk (cloud image, resized)
#   seed.iso    — the CIDATA cloud-init seed (user-data + meta-data)
#
# SSH key resolution: a local pubkey file (SSH_KEY) if set, otherwise 1Password
# if OP_SSH_PUBKEY_REF is set and `op` is signed in. Neither set? Point SSH_KEY
# at a key you already have, or generate one with `ssh-keygen -t ed25519`.
#
# Usage:   ./build-vm.sh <node-name>          e.g. ./build-vm.sh meshtoad-attacker
# Deps:    qemu-img (brew install qemu); one of xorriso / mkisofs / hdiutil.
#          Plus: SSH_KEY=/path/to/key.pub, or the `op` CLI signed in with
#          OP_SSH_PUBKEY_REF set to your own 1Password item reference.
set -euo pipefail

UBUNTU_RELEASE="${UBUNTU_RELEASE:-24.04}"
ARCH="${ARCH:-arm64}"
DISK_SIZE="${DISK_SIZE:-16G}"
SSH_KEY="${SSH_KEY:-}"
OP_SSH_PUBKEY_REF="${OP_SSH_PUBKEY_REF:-}"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cache="$here/.cache"
img="ubuntu-${UBUNTU_RELEASE}-server-cloudimg-${ARCH}.img"
base_url="https://cloud-images.ubuntu.com/releases/${UBUNTU_RELEASE}/release"

die() { echo "error: $*" >&2; exit 1; }

[ $# -eq 1 ] || die "usage: $0 <node-name>"
node="$1"

# SSH_KEY (a local file) always wins if set; otherwise pull from 1Password if
# OP_SSH_PUBKEY_REF is set.
if [ -n "$SSH_KEY" ]; then
  [ -f "$SSH_KEY" ] || die "SSH public key not found: $SSH_KEY"
  pubkey="$(cat "$SSH_KEY")"
elif [ -n "$OP_SSH_PUBKEY_REF" ]; then
  command -v op >/dev/null 2>&1 || die "OP_SSH_PUBKEY_REF is set but op (1Password CLI) is not found or not signed in"
  pubkey="$(op read "$OP_SSH_PUBKEY_REF")" || die "failed to read SSH key from 1Password ($OP_SSH_PUBKEY_REF) — is 'op' signed in?"
  [ -n "$pubkey" ] || die "empty SSH key from $OP_SSH_PUBKEY_REF"
else
  die "no SSH key available: set SSH_KEY=/path/to/key.pub, or set OP_SSH_PUBKEY_REF to your own 1Password item reference"
fi
command -v qemu-img >/dev/null || die "qemu-img not found — run: brew install qemu"

# 1. Download + verify the Ubuntu cloud image (cached across builds).
mkdir -p "$cache"
if [ ! -f "$cache/$img" ]; then
  echo "==> downloading $img"
  curl -fL "$base_url/$img" -o "$cache/$img"
fi
echo "==> verifying checksum against Canonical SHA256SUMS"
curl -fsSL "$base_url/SHA256SUMS" -o "$cache/SHA256SUMS"
( cd "$cache" && grep " \*\?$img\$" SHA256SUMS | shasum -a 256 -c - ) \
  || die "checksum verification failed for $img"

# 2. Per-node build dir + disk (copy the cloud image, grow it; cloud-init's
#    growpart expands the root filesystem to fill it on first boot).
out="$here/build/$node"
mkdir -p "$out"
echo "==> preparing disk.qcow2 ($DISK_SIZE)"
cp "$cache/$img" "$out/disk.qcow2"
qemu-img resize "$out/disk.qcow2" "$DISK_SIZE"

# 3. Render cloud-init templates (@@NAME@@ placeholders — never $ / ${}).
instance_id="${node}-$(uuidgen | tr 'A-Z' 'a-z')"
render() {
  sed -e "s|@@HOSTNAME@@|$node|g" \
      -e "s|@@INSTANCE_ID@@|$instance_id|g" \
      -e "s|@@SSH_AUTHORIZED_KEY@@|$pubkey|g" "$1"
}
seed="$out/seed"
mkdir -p "$seed"
render "$here/cloud-init/user-data.tmpl" > "$seed/user-data"
render "$here/cloud-init/meta-data.tmpl" > "$seed/meta-data"

# 4. Build the CIDATA seed ISO (label matters — NoCloud matches it).
echo "==> building seed.iso (CIDATA)"
if command -v xorriso >/dev/null; then
  xorriso -as mkisofs -V CIDATA -J -r -o "$out/seed.iso" "$seed" >/dev/null 2>&1
elif command -v mkisofs >/dev/null; then
  mkisofs -V CIDATA -J -r -o "$out/seed.iso" "$seed" >/dev/null 2>&1
else
  hdiutil makehybrid -quiet -iso -joliet -default-volume-name CIDATA \
    -o "$out/seed.iso" "$seed"
fi

echo
echo "Built $node:"
echo "  disk: $out/disk.qcow2"
echo "  seed: $out/seed.iso"
echo "Next: import both into a UTM QEMU/arm64 VM — see README.md's 'Run in UTM' section."
