# Host readiness preflight

Run `scripts/host-readiness.sh` from a running Linux host or guest to screen
the current environment for the Oxidation UEFI/GPT install path. The script
only reads system information and prints a report. It requires Bash 4.4 or
later, `awk`, and the GNU coreutils `uname`, `stat`, `od`, and `df`. Run it as
your current user. The shipped image uses systemd as PID 1. `oxidation-init`
is a supervisor prototype.

```sh
scripts/host-readiness.sh
scripts/host-readiness.sh --json --disk-path /mnt/staging
```

| Probe | How it affects the result |
| --- | --- |
| Architecture | `x86_64` and `aarch64` pass the architecture check. Other architectures block. Choose an artifact that matches the reported architecture. |
| Firmware | An EFI directory indicates the running kernel booted using UEFI. An accessible firmware view without EFI is reported as `bios` and blocks this install path. A masked or unavailable view can be `unknown`. A container or VM can expose a different view from the physical host. |
| Secure Boot | Reports `enabled`, `disabled`, `unknown`, or `not_applicable` on BIOS. On UEFI, an unreadable or invalid variable is inconclusive. Enabled is also inconclusive because the script cannot establish whether the chosen artifact is trusted by that firmware. |
| Disk free space | Requires 10 GiB available on the filesystem containing `--disk-path`, which defaults to `/`. Use an existing staging directory. This is a local screening threshold for staging space. Target disk capacity, partition layout, and space needed by a particular artifact are separate checks. |
| RAM | Requires 2 GiB of kernel-reported `MemTotal`. This is a screening threshold based on the VPS starting estimate. Usable RAM can be below the amount configured in firmware or a VM. |
| CPU flags on x86_64 | Checks the same five EL10 flags as the installer probe (`avx2`, `bmi2`, `fma`, `movbe`, `popcnt`) on each reported flags row. This is a partial x86-64-v3 screen. The virtualization report shows exposed `vmx` or `svm` flags and whether the `hypervisor` flag appears. These are advisory and do not establish KVM access or nested virtualization. On ARM64 these flags are `not_reported`. |

The script does not run an installer, select or write to a target disk,
verify artifact trust, or boot an image. For target disk checks, see
[installer safety](installer-safety.md). For artifact and boot checks, see
[testing](testing.md) and [Secure Boot](secure-boot.md). The UEFI/GPT layout
and EL10 flag screen come from the [installer guide](installer.md). See
[VPS deployment](vps.md) for image-size and memory considerations.

## Exit codes and JSON output

| Exit | Meaning |
| --- | --- |
| `0` | `ready`. All required screening checks passed. `--help` also exits `0` after printing usage. |
| `1` | `blocked`. At least one known blocker exists. The report also includes inconclusive readings if any. |
| `2` | `inconclusive`. A required reading is unknown or Secure Boot compatibility is unverified. An output write failure also returns `2`. |
| `64` | Invalid invocation, with usage on stderr. |

`--json` emits one object on stdout for a completed probe, including when it
exits `1` or `2`. The object has `schema` set to `1`, an overall `status`,
the probe readings, the two thresholds in KiB, and `blockers` and `unknowns`
arrays of reason codes. An unavailable numeric reading is JSON `null`.
Automation should require both exit `0` and `status` equal to `ready`.

## Fixture tests

Run `tests/host-readiness-check.sh` with Python 3 available to validate the
JSON reports and exit codes offline. The suite uses these environment
overrides for synthetic readings. Unset them when checking a real host.

| Variable | Fixture value |
| --- | --- |
| `OX_HOST_ARCH` | Machine architecture as returned by `uname -m`. |
| `OX_HOST_FIRMWARE_DIR` | Directory standing in for `/sys/firmware`. An accessible fixture directory without `efi` simulates BIOS. The UEFI fixture may contain the standard `efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c` file with four attribute bytes and a value byte. |
| `OX_HOST_MEMINFO` | Path to a fixture in `/proc/meminfo` format. |
| `OX_HOST_CPUINFO` | Path to a fixture in `/proc/cpuinfo` format. |
| `OX_HOST_DISK_FREE_KIB` | Available KiB as a decimal integer. `--disk-path` must still name an existing directory. |
