# meshtoad.pkr.hcl — bake the two MeshToad golden images from the upstream Ubuntu
# cloud image. Packer installs the software once (heavy for the attacker node, which
# compiles native-evil meshtasticd); per-node identity stays in a runtime
# cloud-init seed (see make-seed.sh). See ../README.md for the full rationale.
#
# Two images, one shared base and provisioner set:
#   meshtoad-victim   — stock meshtasticd from ppa:meshtastic/beta (package install)
#   meshtoad-attacker — native-evil meshtasticd compiled from the evil-meshtastic-firmware repo
#
# Build host is Apple Silicon: arm64 guest under qemu-system-aarch64 with the hvf
# accelerator so the compile runs at near-native speed instead of emulated.

packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = ">= 1.1.0"
    }
  }
}

variable "ubuntu_release" {
  type    = string
  default = "24.04"
}

variable "ubuntu_arch" {
  type    = string
  default = "arm64"
}

variable "disk_size" {
  type    = string
  default = "16G"
}

variable "ssh_public_key_path" {
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
  description = "Operator public key file, baked into the runtime `meshtoad` user. Used only when ssh_public_key is empty."
}

variable "ssh_public_key" {
  type        = string
  default     = ""
  description = "Operator public key content (e.g. from `op read`). Takes precedence over ssh_public_key_path. Set via PKR_VAR_ssh_public_key; build.sh does this from 1Password."
}

variable "firmware_git_url" {
  type        = string
  default     = "https://github.com/jmarler/evil-meshtastic-firmware"
  sensitive   = true
  description = "Clone URL for the firmware. Defaults to the public repo (no credentials needed). For a private fork, embed a token, e.g. https://USER:TOKEN@your-git-host/your-fork. Required for the attacker image only."
}

variable "firmware_ref" {
  type        = string
  default     = "main"
  description = "Git ref to build. Pin to a commit SHA for a reproducible image."
}

# hvf + -cpu host is the arm64-on-Apple-Silicon combination. Anything else either
# fails to accelerate or boots a CPU the guest kernel rejects.
variable "accelerator" {
  type    = string
  default = "hvf"
}

# Left empty by default, which reproduces the qemu plugin's broken built-in
# /usr/share/OVMF/... default (nonexistent under nix on macOS) — set by build.sh
# from the devbox-installed qemu's own share/qemu/ directory. Set manually if
# invoking `packer build` directly instead of build.sh.
variable "efi_firmware_code" {
  type        = string
  default     = ""
  description = "Path to the arm64 EDK2 UEFI code firmware (edk2-aarch64-code.fd). Auto-resolved by build.sh."
}

variable "efi_firmware_vars" {
  type        = string
  default     = ""
  description = "Path to the EDK2 UEFI vars template (edk2-arm-vars.fd — qemu reuses the arm template for aarch64). Auto-resolved by build.sh."
}

# Not a real secret: this VNC server is loopback-only (127.0.0.1) and only exists
# for the lifetime of the build. macOS Screen Sharing's Sign In button stays
# disabled with an empty password field, so a bare unauthenticated VNC server
# cannot actually be reached through it — set a fixed, documented password instead
# of fighting that UI.
variable "vnc_debug_password" {
  type        = string
  default     = "meshtoad"
  description = "Password for the build-time VNC console (loopback-only, not a real secret). See README Watching a Build Live."
}

locals {
  cloud_image_base = "https://cloud-images.ubuntu.com/releases/${var.ubuntu_release}/release"
  cloud_image_url  = "${local.cloud_image_base}/ubuntu-${var.ubuntu_release}-server-cloudimg-${var.ubuntu_arch}.img"
  # "file:" makes Packer fetch Canonical's SHA256SUMS and match our image by name,
  # so the checksum is always the published one without hardcoding a hash here.
  cloud_image_checksum = "file:${local.cloud_image_base}/SHA256SUMS"
  # Prefer inline content (from op read via build.sh); fall back to the key file.
  # try() keeps a missing key file from erroring when the content var is supplied.
  ssh_authorized_key = coalesce(var.ssh_public_key, try(file(pathexpand(var.ssh_public_key_path)), ""))
}

# Shared source. The two builds below differ only in name, output dir, and which
# install provisioner runs — so the base config lives here once.
source "qemu" "victim" {
  iso_url          = local.cloud_image_url
  iso_checksum     = local.cloud_image_checksum
  disk_image       = true
  disk_size        = var.disk_size
  format           = "qcow2"
  disk_compression = true
  disk_interface   = "virtio"
  # aarch64 "virt" has no legacy IDE controller; without this, the cd_files seed
  # ISO attaches on an interface the guest cannot see, so cloud-init never finds
  # it and silently falls back to DataSourceNone (confirmed via serial console).
  cdrom_interface = "virtio-scsi"
  net_device      = "virtio-net"

  qemu_binary       = "qemu-system-aarch64"
  machine_type      = "virt"
  accelerator       = var.accelerator
  qemuargs          = [["-cpu", "host"]]
  efi_boot          = true
  efi_firmware_code = var.efi_firmware_code
  efi_firmware_vars = var.efi_firmware_vars
  headless          = true
  vnc_use_password  = true
  vnc_password      = var.vnc_debug_password
  cpus              = 2
  memory            = 2048

  # Build-time cloud-init seed: creates the `packer` login cloud-init applies on
  # first boot. Label must be cidata for the NoCloud datasource to pick it up.
  cd_files = ["${path.root}/build-seed/user-data", "${path.root}/build-seed/meta-data"]
  cd_label = "cidata"

  ssh_username     = "packer"
  ssh_password     = "packer"
  ssh_timeout      = "20m"
  boot_wait        = "45s"
  shutdown_command = "sudo shutdown -P now"

  vm_name          = "meshtoad-victim.qcow2"
  output_directory = "${path.root}/build/meshtoad-victim"
}

source "qemu" "attacker" {
  iso_url          = local.cloud_image_url
  iso_checksum     = local.cloud_image_checksum
  disk_image       = true
  disk_size        = var.disk_size
  format           = "qcow2"
  disk_compression = true
  disk_interface   = "virtio"
  # aarch64 "virt" has no legacy IDE controller; without this, the cd_files seed
  # ISO attaches on an interface the guest cannot see, so cloud-init never finds
  # it and silently falls back to DataSourceNone (confirmed via serial console).
  cdrom_interface = "virtio-scsi"
  net_device      = "virtio-net"

  qemu_binary       = "qemu-system-aarch64"
  machine_type      = "virt"
  accelerator       = var.accelerator
  qemuargs          = [["-cpu", "host"]]
  efi_boot          = true
  efi_firmware_code = var.efi_firmware_code
  efi_firmware_vars = var.efi_firmware_vars
  headless          = true
  vnc_use_password  = true
  vnc_password      = var.vnc_debug_password
  cpus              = 2
  memory            = 2048

  cd_files = ["${path.root}/build-seed/user-data", "${path.root}/build-seed/meta-data"]
  cd_label = "cidata"

  ssh_username     = "packer"
  ssh_password     = "packer"
  ssh_timeout      = "20m"
  boot_wait        = "45s"
  shutdown_command = "sudo shutdown -P now"

  vm_name          = "meshtoad-attacker.qcow2"
  output_directory = "${path.root}/build/meshtoad-attacker"
}

build {
  sources = ["source.qemu.victim", "source.qemu.attacker"]

  # Base config both images share: runtime meshtoad user, CH341 bind, udev,
  # meshtasticd LoRa/identity placeholders. Runs as the packer user; the script
  # sudos where it needs root.
  provisioner "shell" {
    script           = "${path.root}/scripts/00-common.sh"
    environment_vars = ["MESHTOAD_SSH_KEY=${local.ssh_authorized_key}"]
  }

  # Stock meshtasticd for both images. It is the whole victim node; for the attacker
  # node it provides the service unit, user, and config that 20-build-evil reuses.
  provisioner "shell" {
    script = "${path.root}/scripts/10-install-meshtasticd.sh"
  }

  # The heavy path: compile native-evil once and overwrite the stock binary. The
  # token-bearing URL rides in as an env var and is scrubbed by the script itself.
  provisioner "shell" {
    only   = ["qemu.attacker"]
    script = "${path.root}/scripts/20-build-evil.sh"
    environment_vars = [
      "FIRMWARE_GIT_URL=${var.firmware_git_url}",
      "FIRMWARE_REF=${var.firmware_ref}",
    ]
  }

  # Strip the build toolchain, clear caches, and reset per-instance identity so
  # every clone regenerates its own machine-id and SSH host keys.
  provisioner "shell" {
    script = "${path.root}/scripts/99-prune.sh"
  }
}
