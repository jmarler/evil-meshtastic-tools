#!/usr/bin/env bash
# 10-install-meshtasticd.sh — stock meshtasticd from the Meshtastic PPA. Runs for
# BOTH images: it is the whole vanilla node, and for the evil node it lays down the
# service unit, meshtasticd user, and config.yaml that 20-build-evil then reuses by
# overwriting just the /usr/bin/meshtasticd binary. Baked once so first boot needs
# no network.
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
sudo add-apt-repository -y ppa:meshtastic/beta
sudo apt-get update

# --force-confnew: 00-common.sh already wrote real LoRa config content at the same
# path the package ships its own example under
# (/etc/meshtasticd/available.d/lora-usb-meshtoad-e22.yaml), which collides with
# dpkg's conffile handling. DEBIAN_FRONTEND suppresses debconf prompts but not
# dpkg's own conffile prompt, which otherwise blocks non-interactively with "end of
# file on stdin at conffile prompt". An earlier version of this script used
# --force-confold, which kept our file and discarded the package's — backwards,
# since it silently left the LoRa config as an unused stub instead of the package's
# real content. confnew defers to the package's own file, the authoritative source.
sudo apt-get install -y \
  -o Dpkg::Options::="--force-confdef" \
  -o Dpkg::Options::="--force-confnew" \
  meshtasticd
sudo usermod -a -G dialout,plugdev meshtasticd || true

# Enable but do not start — meshtasticd needs the USB radio, which is attached at
# run time, not during the build. It starts on first boot once the radio is bound.
sudo systemctl enable meshtasticd
