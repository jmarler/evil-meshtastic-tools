#!/usr/bin/env bash
# 99-prune.sh — shrink and de-clone the golden image. Runs for both images.
#
# Two jobs: strip the build toolchain and caches so the shipped image carries only
# the runtime meshtasticd plus its shared libraries, and wipe per-instance identity
# so every clone regenerates its own machine-id and SSH host keys on first boot.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive

# Remove the compile toolchain (present on the evil image only). Purge the explicit
# packages 20-build-evil.sh installed rather than a glob: apt never autoremoves
# manually-installed -dev packages, so they must be named. The runtime shared libs
# (libbluetooth3, libgpiod2, libyaml-cpp0.8, libuv1, ...) are separate packages the
# meshtasticd package depends on, so purging the -dev headers leaves them in place.
# On the vanilla image these names are simply "not installed" — a purge no-op.
sudo apt-get purge -y \
  build-essential cmake pipx protobuf-compiler \
  libusb-1.0-0-dev libuv1-dev libyaml-cpp-dev libgpiod-dev \
  libbluetooth-dev libssl-dev libprotobuf-dev nlohmann-json3-dev libi2c-dev \
  libulfius-dev libsdl2-dev libbsd-dev
sudo apt-get autoremove --purge -y
sudo apt-get clean
sudo rm -rf /var/lib/apt/lists/*
sudo rm -rf /home/packer/.platformio /home/packer/.local /home/packer/.cache /root/.cache

# Reset identity so clones are not copies of one machine. cloud-init regenerates
# host keys and systemd regenerates machine-id on first boot from the runtime seed.
sudo cloud-init clean --logs --seed 2>/dev/null || sudo cloud-init clean --logs || true
sudo rm -f /etc/ssh/ssh_host_*
sudo truncate -s 0 /etc/machine-id
sudo rm -f /var/lib/dbus/machine-id
sudo ln -sf /etc/machine-id /var/lib/dbus/machine-id

# Lock the build login. It cannot delete itself while logged in; locking removes the
# password path, and cloud-init's runtime seed owns the real (meshtoad) login.
sudo passwd -l packer || true

sudo rm -f /var/log/*.log /var/log/cloud-init*.log 2>/dev/null || true
sync
