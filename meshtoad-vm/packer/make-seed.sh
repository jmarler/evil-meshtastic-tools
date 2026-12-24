#!/usr/bin/env bash
# make-seed.sh — render a per-node runtime identity seed ISO for a Packer golden
# image. Unlike ../build-vm.sh (the raw-cloud-image path, which installs
# meshtasticd via cloud-init), this seed only sets the node's hostname; the golden
# image already carries meshtasticd and the meshtoad user.
#
# Usage:  ./make-seed.sh <node-name>          e.g. ./make-seed.sh meshtoad-attacker
# Output: build/<node>/seed.iso   (attach as a second CD/removable drive in UTM)
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

die() { echo "error: $*" >&2; exit 1; }
[ $# -eq 1 ] || die "usage: $0 <node-name>"
node="$1"

out="$here/build/$node"
seed="$out/seed"
mkdir -p "$seed"

instance_id="${node}-$(uuidgen | tr 'A-Z' 'a-z')"
render() { sed -e "s|@@HOSTNAME@@|$node|g" -e "s|@@INSTANCE_ID@@|$instance_id|g" "$1"; }
render "$here/identity-user-data.tmpl" > "$seed/user-data"
render "$here/../cloud-init/meta-data.tmpl" > "$seed/meta-data"

# Label must be CIDATA for the NoCloud datasource to find the seed.
if command -v xorriso >/dev/null; then
  xorriso -as mkisofs -V CIDATA -J -r -o "$out/seed.iso" "$seed" >/dev/null 2>&1
elif command -v mkisofs >/dev/null; then
  mkisofs -V CIDATA -J -r -o "$out/seed.iso" "$seed" >/dev/null 2>&1
else
  hdiutil makehybrid -quiet -iso -joliet -default-volume-name CIDATA -o "$out/seed.iso" "$seed"
fi

echo "seed for $node: $out/seed.iso"
