#!/usr/bin/env bash
# 00-common.sh — base config shared by both golden images. Runs as the packer
# user under Packer's shell provisioner; sudos for the privileged parts.
#
# Creates the runtime `meshtoad` user, binds the MeshToad's CH341 USB-serial
# bridge, and lays down the meshtasticd config.d files (LoRa hardware profile, node
# identity). It does NOT install meshtasticd — that is the install step's job
# (stock vs native-evil).
set -euo pipefail

: "${MESHTOAD_SSH_KEY:?MESHTOAD_SSH_KEY must be passed from the operator public key}"

export DEBIAN_FRONTEND=noninteractive
sudo apt-get update
sudo apt-get install -y ca-certificates software-properties-common

# Runtime login: key-only, passwordless sudo, in the groups meshtasticd needs to
# reach the serial device.
if ! id meshtoad >/dev/null 2>&1; then
  sudo useradd --create-home --shell /bin/bash --groups sudo,dialout,plugdev meshtoad
fi
sudo passwd -l meshtoad
sudo install -d -m 0700 -o meshtoad -g meshtoad /home/meshtoad/.ssh
printf '%s\n' "$MESHTOAD_SSH_KEY" | sudo tee /home/meshtoad/.ssh/authorized_keys >/dev/null
sudo chown meshtoad:meshtoad /home/meshtoad/.ssh/authorized_keys
sudo chmod 0600 /home/meshtoad/.ssh/authorized_keys
echo "meshtoad ALL=(ALL) NOPASSWD:ALL" | sudo tee /etc/sudoers.d/90-meshtoad >/dev/null
sudo chmod 0440 /etc/sudoers.d/90-meshtoad

# Load the serial drivers at boot.
sudo tee /etc/modules-load.d/meshtoad.conf >/dev/null <<'EOF'
usbserial
ch341
EOF

# Bind the CH341 (PID 0x5512) to the generic usbserial driver. This PID is not in
# the ch341 driver's table, so it needs an explicit new_id write on each boot.
sudo tee /etc/systemd/system/meshtoad-bind.service >/dev/null <<'EOF'
[Unit]
Description=MeshToad CH341 USB-serial binding
After=systemd-modules-load.service

[Service]
Type=oneshot
ExecStart=/bin/sh -c 'echo "1a86 5512" > /sys/bus/usb-serial/drivers/generic/new_id'
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

# Stable device node regardless of ttyUSB enumeration order.
sudo tee /etc/udev/rules.d/99-meshtoad.rules >/dev/null <<'EOF'
SUBSYSTEM=="tty", ATTRS{idVendor}=="1a86", ATTRS{idProduct}=="5512", SYMLINK+="meshtoad"
EOF

# meshtasticd config.d placeholders. Created before install so both install paths
# converge on the same layout; the package install adds config.yaml alongside.
sudo install -d /etc/meshtasticd/config.d /etc/meshtasticd/available.d

# Confirmed working on the meshtoad-attacker bench build (2026-07-27): sx1262 init
# success, TCP API on 4403. Written here so the image is self-contained instead of
# depending on a package-shipped example — see 10-install-meshtasticd.sh for why
# this content, not the flag choice, is what actually avoids the dpkg conffile
# collision at this same path.
sudo tee /etc/meshtasticd/available.d/lora-usb-meshtoad-e22.yaml >/dev/null <<'EOF'
# This config works with all revisions of the Meshtoad USB radio.

Meta:
  name: meshtoad-e22
  support: official
  compatible:
    - usb

Lora:
  Module: sx1262
  CS: 0
  IRQ: 6
  Reset: 2
  Busy: 4
  RXen: 1
  DIO2_AS_RF_SWITCH: true
  DIO3_TCXO_VOLTAGE: true
  spidev: ch341
  USB_PID: 0x5512
  USB_VID: 0x1A86
  # Optional: Reduce power to 10 dBm to
  # avoid over-drawing the USB port
  # SX126X_MAX_POWER: 10
  # Optional: Set the serial number for multi-radio support
  # USB_Serialnum: 13374201
EOF
sudo ln -sf /etc/meshtasticd/available.d/lora-usb-meshtoad-e22.yaml \
  /etc/meshtasticd/config.d/lora-usb-meshtoad-e22.yaml

# Confirmed on the meshtoad-attacker bench build (2026-07-27): QEMU's aarch64
# "virt" machine gives this VM a single virtio-net-pci NIC that always enumerates
# as enp0s1. Without a real value here, meshtasticd refuses to start at all
# ("Blank MAC Address not allowed!"). If a future QEMU/UTM version changes PCI
# enumeration, re-check with `ip -o link show` in the guest.
sudo tee /etc/meshtasticd/config.d/00-node-identity.yaml >/dev/null <<'EOF'
General:
  MACAddressSource: enp0s1
EOF

sudo systemctl enable meshtoad-bind.service
