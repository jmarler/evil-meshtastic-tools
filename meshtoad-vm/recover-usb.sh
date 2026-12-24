#!/usr/bin/env bash
# recover-usb.sh — recover meshtasticd after a MeshToad USB replug
#
# meshtasticd does not notice a USB-serial replug on its own: its open file
# descriptor to the old /dev/meshtoad goes stale and it never reopens the new
# one. Worse, if it crashed/restarted repeatedly (e.g. during radio trouble),
# systemd's start-limit protection can leave it "failed (Result:
# start-limit-hit)", which a plain `systemctl restart` will NOT clear -- you
# have to `reset-failed` it first. This script does that, then verifies each
# step actually succeeded instead of assuming so.
#
# Run this on the guest (not the Mac host) right after replugging the
# MeshToad dongle. Safe to run even if nothing actually needed recovering.
set -uo pipefail  # no -e: failures here are diagnosed and reported, not silently aborted on

echo "==> clearing any start-limit-hit 'failed' state"
sudo systemctl reset-failed meshtoad-bind.service 2>/dev/null || true
sudo systemctl reset-failed meshtasticd 2>/dev/null || true

echo "==> ensuring usbserial/ch341 kernel modules are loaded"
# meshtoad-bind.service assumes these are already loaded (normally via
# modules-load.d at boot); the generic driver's new_id sysfs path doesn't
# exist at all until usbserial is loaded, which fails the bind with
# "Directory nonexistent" if that boot-time load didn't happen.
sudo modprobe usbserial 2>/dev/null || true
sudo modprobe ch341 2>/dev/null || true
if [ ! -d /sys/bus/usb-serial/drivers/generic ]; then
    echo "ERROR: /sys/bus/usb-serial/drivers/generic still missing after modprobe." >&2
    echo "lsmod usbserial/ch341:" >&2
    lsmod | grep -E "usbserial|ch341" >&2 || echo "  (neither module loaded)" >&2
    exit 1
fi

echo "==> re-binding CH341 (1a86:5512) in case the driver registration didn't survive the replug"
sudo systemctl restart meshtoad-bind.service
if ! systemctl is-active --quiet meshtoad-bind.service; then
    echo "ERROR: meshtoad-bind.service did not come up. Status:" >&2
    sudo systemctl status meshtoad-bind.service --no-pager >&2
    exit 1
fi
sudo udevadm trigger

echo "==> waiting for /dev/meshtoad to appear"
for _ in $(seq 1 10); do
    if [ -e /dev/meshtoad ]; then
        break
    fi
    sleep 1
done

if [ ! -e /dev/meshtoad ]; then
    echo "ERROR: /dev/meshtoad never appeared. lsusb:" >&2
    lsusb | grep -i 1a86 >&2 || echo "  (1a86:5512 not seen by lsusb at all -- check the physical connection)" >&2
    exit 1
fi
ls -l /dev/meshtoad

echo "==> restarting meshtasticd so it reopens the device"
sudo systemctl reset-failed meshtasticd 2>/dev/null || true
sudo systemctl restart meshtasticd
sleep 2

if ! systemctl is-active --quiet meshtasticd; then
    echo "ERROR: meshtasticd failed to (re)start. Status:" >&2
    sudo systemctl status meshtasticd --no-pager >&2
    echo "Last 30 log lines:" >&2
    journalctl -u meshtasticd -n 30 --no-pager >&2
    exit 1
fi

echo "==> checking for a clean radio init"
if timeout 15 journalctl -u meshtasticd -f --since "10 seconds ago" | grep -m1 -q "sx1262 init success"; then
    echo "OK: radio initialized cleanly"
else
    echo "WARNING: did not see 'sx1262 init success' within 15s -- check 'journalctl -u meshtasticd -b' manually" >&2
fi
