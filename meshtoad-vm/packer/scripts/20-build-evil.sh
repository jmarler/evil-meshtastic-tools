#!/usr/bin/env bash
# 20-build-evil.sh — compile native-evil meshtasticd and overwrite the stock binary
# installed by 10-install-meshtasticd.sh. Evil image only.
#
# This is the reason Packer exists in this project: a multi-minute PlatformIO
# compile that would be absurd to re-run on every VM boot via cloud-init. It runs
# once here and the result is baked into the golden image. The build toolchain is
# stripped again by 99-prune.sh, so it never ships in the final image.
#
# Runs as the packer user; pio must not run as root. Sudo is used only for apt and
# the final binary install.
set -euo pipefail

: "${FIRMWARE_GIT_URL:?FIRMWARE_GIT_URL must be set for the evil image (token-bearing clone URL)}"
: "${FIRMWARE_REF:?FIRMWARE_REF must be set (branch or, preferably, a pinned commit SHA)}"

export DEBIAN_FRONTEND=noninteractive

# Build dependencies (from README.md "Building evil meshtasticd"). The optional set
# only adds link flags guarded by pkg-config's || : fallback, but installing them
# keeps the build identical to the proven Parallels build.
sudo apt-get update
sudo apt-get install -y \
  git build-essential pkg-config cmake pipx \
  libusb-1.0-0-dev libuv1-dev \
  libyaml-cpp-dev libgpiod-dev \
  libbluetooth-dev libssl-dev \
  libprotobuf-dev protobuf-compiler \
  nlohmann-json3-dev libi2c-dev \
  libulfius-dev libsdl2-dev libbsd-dev

# PlatformIO via pipx (Ubuntu 24.04 blocks pip --user under PEP 668).
pipx install platformio
export PATH="$HOME/.local/bin:$PATH"

# Clone into the packer user's home, pinned to FIRMWARE_REF. Checkout after clone
# so FIRMWARE_REF may be either a branch or a commit SHA. Submodule URLs are public
# GitHub (protobufs, meshtestic), so no token is needed for them.
src="$HOME/firmware-build"
rm -rf "$src"
git clone "$FIRMWARE_GIT_URL" "$src"
cd "$src"
git checkout "$FIRMWARE_REF"
git submodule update --init --recursive

pio run -e native-evil
sudo cp .pio/build/native-evil/program /usr/bin/meshtasticd

# Scrub the source tree now: its .git/config holds the token-bearing remote URL.
# Do not wait for 99-prune — the token should not linger on disk any longer than
# the build needs it.
cd "$HOME"
rm -rf "$src"

echo "native-evil meshtasticd installed at /usr/bin/meshtasticd"
