# MeshToad Demo VMs

Headless Ubuntu 24.04 arm64 VMs that run `meshtasticd` against a real USB LoRa radio (E22/SX1262 on a CH341 bridge) passed through
from the Mac, so they key up the RF mesh like a physical node but are reachable over IP for the Python tools and screen-shareable for
the demo. Two images, built with Packer, run in UTM on the QEMU backend: `meshtoad-victim` (stock firmware) and
`meshtoad-attacker` (`native-evil` firmware).

## Quick Start

Prereqs: Packer, QEMU, and UTM. No extra accounts or vaults needed — the defaults clone the public firmware repo and use
`~/.ssh/id_ed25519.pub` for the runtime login.

```bash
cd meshtoad-vm/packer
./build.sh -only='qemu.attacker'     # or 'qemu.victim', or ./build.sh for both
./make-seed.sh meshtoad-attacker     # per-node identity seed, run once per node
./make-seed.sh meshtoad-victim
```

In UTM (QEMU backend, **not** Apple Virtualization):

1. New VM > Virtualize > Linux. Skip the install ISO. In Settings confirm Apple Virtualization is **off**, delete the empty default
   disk.
2. Import `build/meshtoad-attacker/meshtoad-attacker.qcow2` as the primary drive (VirtIO).
3. Import `build/meshtoad-attacker/seed.iso` as a second CD/removable drive, then boot.

```bash
ssh meshtoad@<vm-ip>
# then in UTM's USB menu, attach the MeshToad (1a86:5512) and reboot the VM
ls -l /dev/meshtoad && systemctl status meshtasticd     # verify, in the guest
```

```bash
./tools/capture.py --host <vm-ip>          # drive it from the Mac
./tools/evil_ctrl.py --host <vm-ip> --status
```

**Before the radio works:** the VM needs two UTM settings changed from their defaults (USB controller, network mode) — see
[Runtime Gotchas](#runtime-gotchas). Build stuck or failing? See [First-Build Gotchas](#first-build-gotchas).

## Details

### Why This Shape

Only UTM's **QEMU** backend does generic USB passthrough (Apple's Virtualization backend does not), so the VM must run on QEMU or
it can never see the radio. `meshtoad-victim` is a plain package install — cloud-init alone handles it, no Packer needed.
`meshtoad-attacker` needs Packer because `native-evil` is a multi-minute PlatformIO compile linking Linux-only libraries
(`libbluetooth`, `libgpiod`, `libi2c`) — it cannot build on the macOS host at all, only inside a Linux guest, and re-running the
compile on every VM boot would be absurd. Packer runs it once, inside the QEMU guest, and bakes the binary into the image; the heavy
toolchain is stripped again before the image is finalized (`99-prune.sh`), so it never ships.

The raw-cloud-image path (`../build-vm.sh`, no Packer, no golden image, `meshtasticd` installed via cloud-init on first boot) still
exists as the quickest way to a throwaway victim node — see its own header comments for the full workflow. This Packer path
supersedes it when you want the attacker node baked or want two operators on byte-identical images. Both coexist; pick per need.

### Prerequisites

| Tool    | Install                                                 | Used For                                           |
|---------|---------------------------------------------------------|----------------------------------------------------|
| Packer  | `brew install packer`                                   | Builds the golden images                           |
| QEMU    | `brew install qemu`                                     | `qemu-system-aarch64` build + run                  |
| UTM     | `brew install --cask utm`                               | Runs the image (QEMU backend, for USB passthrough) |
| SSH key | `ssh-keygen -t ed25519` (if you don't already have one) | Baked into the runtime `meshtoad` login            |

Optional, only if you want it:

| Tool           | Install                                 | Used For                                                                                                  |
|----------------|-----------------------------------------|-----------------------------------------------------------------------------------------------------------|
| 1Password `op` | `brew install 1password-cli`, signed in | Lets `build.sh` pull the SSH key (and a private fork's token) from your own vault instead of a local file |

[devbox](https://www.jetify.com/devbox) works too if you already use it (`devbox add packer qemu`), but isn't required — plain
`brew install` is enough.

### Build

Everything runs from `meshtoad-vm/packer/`. `build.sh` is the recommended entry point either way — it resolves the arm64 UEFI
firmware from whatever QEMU is on `PATH` (see [First-Build Gotchas](#first-build-gotchas)), which `packer build` invoked directly
does not do for you.

**Default (no extra setup).** Nothing to configure: the SSH key comes from `~/.ssh/id_ed25519.pub` (generate one first if you don't
have it) and the firmware clones from the public `evil-meshtastic-firmware` repo, no credentials needed.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519 -N ""     # only if you have no key yet
./build.sh -only='qemu.victim'     # stock victim node
./build.sh -only='qemu.attacker'   # native-evil attacker node
./build.sh                         # both
```

**With 1Password, if you already use it.** Point `build.sh` at your own vault instead of a key file on disk. These env vars have
no default — set the ones you want:

| Purpose                           | Env var             | Example                            |
|-----------------------------------|---------------------|------------------------------------|
| SSH public key from your vault    | `OP_SSH_PUBKEY_REF` | `op://Personal/my-key/public key`  |
| Token for a private firmware fork | `OP_TEA_TOKEN_REF`  | `op://Personal/my-fork/credential` |

```bash
OP_SSH_PUBKEY_REF="op://Personal/my-key/public key" ./build.sh -only='qemu.attacker'
```

**Building against your own firmware fork instead of the public repo**, private or not:

```bash
FIRMWARE_REPO="https://YOUR_USER:YOUR_TOKEN@your-git-host/your-fork" ./build.sh -only='qemu.attacker'
# or, without a token (public fork):
FIRMWARE_REPO="https://github.com/YOUR_USER/your-fork" ./build.sh -only='qemu.attacker'
```

**Without `build.sh`, calling `packer build` directly.** Only needed if you don't want `build.sh`'s EFI-firmware auto-resolution;
you'll set those two vars yourself. Copy `meshtoad.auto.pkrvars.hcl.example` to `meshtoad.auto.pkrvars.hcl` (gitignored) only if you
need to override a default — see the file's own comments — then:

```bash
packer init .
packer build -only='qemu.attacker' .     # or 'qemu.victim', or drop -only for both
```

Either way, the first build downloads the ~600 MB Ubuntu cloud image and checksum-verifies it against Canonical's `SHA256SUMS`.
Output images land in `build/<name>/` (gitignored).

### Rebuilding an Image

Packer refuses to build into an output directory that already holds a prior artifact: `Output directory
'./build/meshtoad-attacker' already exists. It must not exist.` Two ways through it: `packer build -force` (pass `-force` through
`build.sh`, e.g. `./build.sh -only='qemu.attacker' -force`) deletes the existing artifact outright. Safer for a working golden
image is moving the old `build/<node>/` directory aside first (e.g. `build/meshtoad-attacker.bak/`), so a bad rebuild still has a
known-good fallback to fly on.

### What Each Build Does

Both images share one provisioner pipeline (`meshtoad.pkr.hcl`); only the install step differs.

| Step                                | Runs on       | What It Does                                                                    |
|-------------------------------------|---------------|---------------------------------------------------------------------------------|
| `scripts/00-common.sh`              | both          | Runtime `meshtoad` user, CH341 bind service, udev rule, `meshtasticd` config.d  |
| `scripts/10-install-meshtasticd.sh` | both          | Stock `meshtasticd` from the PPA — the whole victim node, the base for attacker |
| `scripts/20-build-evil.sh`          | attacker only | Compile `native-evil`, overwrite `/usr/bin/meshtasticd`, scrub the token clone  |
| `scripts/99-prune.sh`               | both          | Strip the toolchain and caches, reset machine-id and SSH host keys              |

The attacker image installs the stock package first on purpose — that provides the systemd unit, the `meshtasticd` user, and
`config.yaml`. `20-build-evil.sh` then overwrites only the binary.

### Firmware Auth

`20-build-evil.sh` clones the firmware inside the guest via the URL passed as the Packer sensitive variable `firmware_git_url`.
Against the public repo (the default) this is a plain, credential-free HTTPS clone. Against a private fork, embed a token in the
URL instead (see [Build](#build)) — the clone's `.git/config` would then hold that URL inside the guest, so `20-build-evil.sh`
deletes the source tree immediately after installing the binary rather than waiting for the prune step, regardless of which URL was
used. The firmware's two submodules (`protobufs`, `meshtestic`) point at public GitHub, so they never need a token either way. Pin
`firmware_ref` to a commit SHA for a byte-reproducible image — combined with the pinned `platform-native` commit already in the
firmware's `platformio.ini`, the same SHA yields the same binary on both machines.

To validate a firmware change before merging, override `firmware_ref` on the command line instead of editing
`meshtoad.auto.pkrvars.hcl` — the `build.sh` path passes extra flags straight through to `packer build`: `./build.sh
-only='qemu.attacker' -var='firmware_ref=<branch-or-sha>'`.

### Per-Node Identity Seed

Packer bakes *software*; cloud-init handles *per-node identity*. The golden image already carries `meshtasticd`, the `meshtoad`
user, and the CH341 binding, and `99-prune.sh` wipes its machine-id and SSH host keys, so every clone regenerates its own on first
boot. `make-seed.sh <node>` renders a minimal NoCloud seed that sets only the hostname — it deliberately does not install
`meshtasticd`, since doing so on the attacker image would overwrite the `native-evil` binary with the stock one.

```bash
./make-seed.sh meshtoad-attacker
./make-seed.sh meshtoad-victim
```

Each writes `build/<node>/seed.iso`. UTM assigns each VM a distinct NIC MAC, which `meshtasticd` derives its node id from, so two
VMs off the same image do not collide on the mesh.

### Run in UTM

1. New VM > Virtualize > Linux. Skip the install ISO.
2. After creation, open Settings and confirm the VM uses QEMU (Apple Virtualization **off**). Remove the empty default disk.
3. In VM Settings > USB, set **USB Support to USB 2.0**, not the default USB 3.0 (XHCI). Confirmed bench finding (2026-07-27): the
   MeshToad's CH341 bridge is a slow, full-speed device, and XHCI passthrough for it never completes enumeration — the guest logs
   `usb 3-3: device descriptor read/64, error -110` in an endless loop. USB 2.0 passthrough works.
4. In VM Settings > Network, set **Network Mode to Bridged (Advanced)** against your physical interface, not the default Shared
   Network. Bridged puts the guest on your real LAN with a real DHCP lease, reachable from any device on that LAN, not just the
   build Mac. Correction (2026-08-04): an earlier version of this note claimed Shared Network is unreachable by IP at all — false.
   UTM's Shared mode is backed by Apple's vmnet framework, not classic SLIRP user-mode NAT, so the build Mac reaches the guest
   directly (ping and TCP both verified, including the meshtastic API port). Shared just keeps the guest off the physical LAN,
   invisible to any device but this one — use Bridged so other operators' devices can reach it too.
5. Import `build/meshtoad-attacker/meshtoad-attacker.qcow2` as the primary VirtIO drive.
6. Import `build/meshtoad-attacker/seed.iso` as a second CD/removable drive, **Interface set to SCSI** (see First-Build Gotchas —
   the aarch64 `virt` machine has no legacy IDE controller, so a CD-ROM left on the default Interface is invisible to cloud-init).
7. Boot. arm64 guests boot via UEFI, which UTM configures automatically. cloud-init applies the seed on first boot.
8. Console login only works if you know the account has no password — this image is SSH-key-only, so a console password prompt
   will always reject any input. Get the guest's IP from `arp -a | grep -i <mac-from-the-VM-info-panel>` (Bridged mode only; on
   Shared it will show a `bridge102`/`192.168.64.x` UTM-internal address, not a real LAN IP) and log in with
   `ssh meshtoad@<vm-ip>` using the key you supplied.

### USB Passthrough

With the VM running, use UTM's USB menu in the window toolbar to attach the MeshToad (`1a86:5512`), then reboot so `meshtasticd`
finds `/dev/meshtoad` at startup. Confirm in the guest:

```bash
ls -l /dev/meshtoad
journalctl -u meshtasticd -b
```

macOS gotcha: if the radio never appears after attaching, set **System Settings > Privacy & Security > Wired Accessories >
"Allow accessories to connect"** to **Automatically allow when unlocked** (not "Always ask"), or the replug never reaches the VM.

### Connect the Tools

From the Mac, target the VM's IP; TCP port 4403 is the Meshtastic API:

```bash
./tools/capture.py --host <vm-ip>
./tools/spam.py --host <vm-ip> --message test
./tools/evil_ctrl.py --host <vm-ip> --status      # attacker image only
```

### Watching a Build Live (VNC)

The build VM runs headless, but Packer still starts a VNC server regardless — no config change needed to watch boot, cloud-init, or
a login prompt live. Packer prints the address in its own build output:

```text
==> qemu.victim: view the screen of the VM, connect via VNC without a password to
==> qemu.victim: vnc://127.0.0.1:5977
```

That message is stale — the template sets a fixed VNC password (`vnc_debug_password`, default `meshtoad`) because macOS's Screen
Sharing app keeps its Sign In button disabled until something is typed into the password field, so a truly unauthenticated server
can never actually be reached through it. Open the address with macOS's built-in VNC client (Screen Sharing.app), directly from
the terminal:

```bash
open vnc://127.0.0.1:5977
```

Enter `meshtoad` (or your `vnc_debug_password` override) when prompted. This is loopback-only and lives only for the build's
duration, so it is not a real secret. The port differs every run — Packer picks a free one — so read it from your own build's
output. Watching live is the fastest way to tell whether a stuck build is actually hung versus waiting at a login prompt with no
valid credentials yet; the two look identical from
the outside (this is exactly how the seed-detection bug below was diagnosed).

### First-Build Gotchas

The arm64-QEMU-on-Apple-Silicon path had a few sharp edges, all found and fixed by actually running the build. Both
`meshtoad-victim` and `meshtoad-attacker` now build clean end to end, and `meshtoad-attacker` has been confirmed working as a live
runtime VM against a real MeshToad radio (2026-07-27): `sx1262 init success`, TCP API on 4403, `evil_ctrl.py` round-trip against the
`native-evil` `EvilCtrlModule`. See Runtime Gotchas below for what it took to get from a booted VM to a working radio.

- **UEFI firmware (confirmed, fixed by `build.sh`).** The qemu plugin's built-in default (`/usr/share/OVMF/OVMF_VARS.fd`) does not
  exist under `brew`-or-`devbox`-installed QEMU on macOS and fails immediately with `failed to read from efivars file`. `build.sh`
  resolves the real `edk2-aarch64-code.fd` / `edk2-arm-vars.fd` (QEMU's own firmware descriptor pairs the aarch64 code file with the
  arm vars template — there is no separate aarch64 vars file) from whichever `qemu` is on `PATH` and passes them as
  `efi_firmware_code` / `efi_firmware_vars`. Invoking `packer build` directly instead of `build.sh` hits this error; set the two
  vars yourself using the same lookup: `qemu_bin=$(command -v qemu-system-aarch64); share=$(dirname $(dirname $(python3 -c
  'import os,sys; print(os.path.realpath(sys.argv[1]))' "$qemu_bin")))/share/qemu`.
- **Build-time seed never applies, cloud-init logs `Datasource DataSourceNone` (confirmed, fixed in the template).** QEMU's aarch64
  `virt` machine has no legacy IDE controller. Packer's `cd_files` seed ISO attaches on the plugin's default interface, which
  resolves to IDE, so the guest never sees it — cloud-init falls back to no datasource, the `packer` user is never created, and the
  build sits at "Waiting for SSH to become available" until `ssh_timeout` (20m) kills it. Fixed by setting
  `cdrom_interface = "virtio-scsi"` on both sources, matching `disk_interface`. `packer/build-seed/user-data` also carries an
  explicit `sshd_config.d/01-packer-pwauth.conf` drop-in from an earlier (wrong) theory that Ubuntu's own `50-cloud-init.conf` was
  blocking password auth; left in place as harmless belt-and-suspenders since the real bug was upstream of cloud-init ever reading
  the seed at all.
- **`apt-get install meshtasticd` fails, dpkg conffile prompt, `end of file on stdin` (confirmed, fixed).** `00-common.sh` writes
  LoRa config content to `/etc/meshtasticd/available.d/lora-usb-meshtoad-e22.yaml` before the package installs; the package ships
  its own file at that same path, and `DEBIAN_FRONTEND=noninteractive` suppresses debconf prompts but not dpkg's separate conffile
  prompt. An earlier fix used `-o Dpkg::Options::="--force-confold"`, which kept our file — at the time a stub, so this silently
  shipped a non-functional LoRa config with no install-time error. Now `10-install-meshtasticd.sh` uses `--force-confnew`, deferring
  to the package's own file, and `00-common.sh` writes the real, confirmed-working E22/SX1262 fragment rather than a stub.
- **`native-evil` compile fails, `fatal error: i2c/smbus.h: No such file or directory` (confirmed, fixed).** Portduino's
  `portduino_base` build unconditionally links `-li2c`, but `libi2c-dev` (the package that ships that header on Ubuntu) was
  missing from the build-dependency list — a gap in both `20-build-evil.sh` and the root `README.md`'s manual instructions,
  presumably unnoticed because the working Parallels build already had it installed for an unrelated reason. Added to both, plus
  to `99-prune.sh`'s purge list so it's still stripped from the final image.
- **hvf acceleration.** `accelerator = "hvf"` with `-cpu host` is the Apple-Silicon combination and has worked in every build so
  far. If QEMU rejects it, confirm your `qemu` build has hvf support, or set `-var accelerator=tcg` for a slow but portable
  emulated build to prove the pipeline first.
- **Seed not detected on the runtime VM.** Confirm the guest sees the ISO as `LABEL=cidata` with `blkid`; the NoCloud datasource
  matches on that label. If a runtime seed built by `make-seed.sh` doesn't apply in UTM, the same underlying cause as the
  build-time gotcha above is worth checking first — UTM may need its CD-ROM drive set to a non-IDE bus as well.

### Runtime Gotchas

Found getting `meshtoad-attacker` from a booted VM to a live radio. The two placeholders formerly tracked here (LoRa config,
`MACAddressSource`) are resolved — real values are baked into `packer/scripts/00-common.sh` now (and mirrored in
`cloud-init/user-data.tmpl` for the raw-cloud-image path). This list is the gotchas, in the order you'd hit them:

1. **USB 3.0 passthrough never enumerates the CH341.** See step 3 under Run in UTM above — switch to USB 2.0 in VM settings.
2. **Shared Network keeps the guest off the physical LAN.** See step 4 under Run in UTM above — switch to Bridged so devices
   other than the build Mac can reach it. UTM's Shared mode is backed by Apple's vmnet framework, not classic SLIRP user-mode
   NAT, so the build Mac itself can still reach the guest either way — Bridged is what makes it reachable from other devices too.
3. **Blank MAC address, `meshtasticd` refuses to start.** Fixed at the image level now (`00-node-identity.yaml` sets
   `MACAddressSource: enp0s1`, confirmed stable across boots on this QEMU `virt` topology). Only resurfaces if a future QEMU/UTM
   version changes PCI enumeration — recheck with `ip -o link show` in the guest.
4. **`lora.region` defaults to `UNSET`, which silently blocks all transmit.** The radio still inits fine (`sx1262 init success`)
   and receives, but every outgoing packet is dropped rather than keyed — no error, just nothing on the air. Fix once per node:
   `meshtastic --host <vm-ip> --set lora.region US` (or your region code).
5. **`lora.tx_power` of `0` does not mean 0 dBm.** It is a sentinel for "use the default max power for the region." To actually
   drop power (for example, for two nodes ~3 in apart in the demo cage, where full power risks receiver front-end overload rather
   than any RF leak), set an explicit low value: `meshtastic --host <vm-ip> --set lora.tx_power 1`. Confirm what was actually
   applied in `journalctl -u meshtasticd -b | grep -i 'tx power'` — the hardware silently clamps out-of-range requests (a `30`
   request became `22 dBm` applied on this build).

### Files

| Path                                       | Role                                                              |
|--------------------------------------------|-------------------------------------------------------------------|
| `packer/meshtoad.pkr.hcl`                  | Builder, two sources, provisioner pipeline, variables             |
| `packer/build.sh`                          | 1Password-driven build wrapper (recommended entry point)          |
| `packer/meshtoad.auto.pkrvars.hcl.example` | Manual-path vars; copy to `meshtoad.auto.pkrvars.hcl` and fill in |
| `packer/build-seed/`                       | Build-time cloud-init seed for the throwaway `packer` login       |
| `packer/scripts/`                          | The four provisioner scripts                                      |
| `packer/identity-user-data.tmpl`           | Runtime per-node identity seed template                           |
| `packer/make-seed.sh`                      | Render a per-node `seed.iso` for a finished golden image          |
| `packer/build/`                            | Generated qcow2 images and seeds (gitignored)                     |
| `build-vm.sh`                              | The raw-cloud-image path (no Packer); see Why This Shape          |
