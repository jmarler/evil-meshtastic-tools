#!/usr/bin/env bash
# build.sh — build a MeshToad image, resolving per-machine environment quirks
# automatically: the arm64 UEFI firmware located from the devbox-installed QEMU
# (the qemu plugin's built-in default path doesn't exist under nix on macOS), and
# optionally the SSH key (and, for a private firmware fork, a clone token) pulled
# from 1Password instead of pasted by hand.
#
# By default this clones the public firmware repo (below), which needs no
# credentials at all — 1Password is only required if you set OP_SSH_PUBKEY_REF
# (or OP_TEA_TOKEN_REF, for a private fork). No 1Password? See README.md's
# "Manual (no 1Password)" path, which uses `packer build` directly instead.
#
# Usage:   ./build.sh -only='qemu.attacker'       # flags pass through to `packer build`
#          ./build.sh -only='qemu.victim'
#          ./build.sh                             # both images
# Pass only flags, not the config dir — this script appends it.
set -euo pipefail

FIRMWARE_REPO="${FIRMWARE_REPO:-https://github.com/jmarler/evil-meshtastic-firmware}"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Resolve the arm64 UEFI firmware from whichever qemu is actually on PATH (devbox's
# nix-installed build), instead of the qemu plugin's hardcoded /usr/share/OVMF/...
# default, which does not exist under nix on macOS and fails the build immediately.
# python3's realpath walks the multi-level devbox->nix-store symlink chain; macOS
# ships no python-free equivalent to `readlink -f`.
qemu_bin="$(command -v qemu-system-aarch64)" \
  || { echo "error: qemu-system-aarch64 not found (devbox/direnv not active?)" >&2; exit 1; }
qemu_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$qemu_bin")"
qemu_share="$(dirname "$(dirname "$qemu_real")")/share/qemu"
export PKR_VAR_efi_firmware_code="$qemu_share/edk2-aarch64-code.fd"
# QEMU's own firmware descriptor (share/qemu/firmware/60-edk2-aarch64.json) pairs
# the aarch64 code file with the arm (not aarch64-specific) vars template — nix's
# qemu package ships no separate edk2-aarch64-vars.fd.
export PKR_VAR_efi_firmware_vars="$qemu_share/edk2-arm-vars.fd"
for f in "$PKR_VAR_efi_firmware_code" "$PKR_VAR_efi_firmware_vars"; do
  [ -f "$f" ] || { echo "error: EFI firmware not found at $f — unexpected qemu layout, see meshtoad-vm/README.md First-Build Gotchas" >&2; exit 1; }
done

# SSH key: only pulled from 1Password if OP_SSH_PUBKEY_REF is set (no default —
# there's no vault everyone has access to). Otherwise Packer falls back to the
# ssh_public_key_path variable's own default (~/.ssh/id_ed25519.pub); see
# meshtoad.pkr.hcl and README.md's "Manual (no 1Password)" path.
if [ -n "${OP_SSH_PUBKEY_REF:-}" ]; then
  command -v op >/dev/null || { echo "error: OP_SSH_PUBKEY_REF is set but op (1Password CLI) is not found or not signed in" >&2; exit 1; }
  export PKR_VAR_ssh_public_key="$(op read "$OP_SSH_PUBKEY_REF")"
  [ -n "$PKR_VAR_ssh_public_key" ] || { echo "error: empty SSH key from $OP_SSH_PUBKEY_REF" >&2; exit 1; }
fi

# Firmware clone URL: the public repo needs no credentials, so this is a no-op
# unless OP_TEA_TOKEN_REF is set (building against a private fork). Kept out of
# argv and off the terminal either way; Packer marks firmware_git_url sensitive.
if [ -n "${OP_TEA_TOKEN_REF:-}" ]; then
  command -v op >/dev/null || { echo "error: OP_TEA_TOKEN_REF is set but op (1Password CLI) is not found or not signed in" >&2; exit 1; }
  token="$(op read "$OP_TEA_TOKEN_REF")"
  [ -n "$token" ] || { echo "error: empty token from $OP_TEA_TOKEN_REF" >&2; exit 1; }
  export PKR_VAR_firmware_git_url="${FIRMWARE_REPO%%://*}://${token}@${FIRMWARE_REPO#*://}"
else
  export PKR_VAR_firmware_git_url="$FIRMWARE_REPO"
fi

cd "$here"
packer init .
exec packer build "$@" .
