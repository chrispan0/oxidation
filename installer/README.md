# Installer

The [terminal wizard](../docs/installer.md#terminal-wizard) (`--tui`) and
[localhost browser prototype](../docs/installer.md#browser-gui-prototype)
(`--gui`) walk through a dry run. The browser Install button is disabled.
The [live GUI prototype guide](../docs/installer-live.md) covers boot
activation, server validation, and answer-file export.

[oxidation.ks.in](oxidation.ks.in) is the template embedded in
`oxidation-installer`. Render it from a reviewed answer file, or pass
`--kickstart` alone to inspect the example.

```sh
cargo run -p oxidation-installer -- --kickstart --answer-file answers.toml --output locked.ks &&
  scripts/build-iso.sh --dry-run --kickstart locked.ks
```

The answer file, `--interactive`, TUI review, GUI form and Kickstart renderer
all go through one validation core (`validate()`, field rules in
`rules.rs`), and parity tests feed the same values to each. Timezone, locale
and SSH key rules mirror `oxidation-firstboot` but are duplicated, not shared
code. `--answer-file FILE --preflight` runs validation, the answer-file round
trip, plan and Kickstart rendering and lists blockers deterministically; it
probes no disk and executes nothing (`--safety-check` does the disk probe).
Not at parity: the GUI is SSH-key-only, the TUI requires `wipe=yes`,
and the GUI and TUI do not expose SELinux, Secure Boot or the safety
pins. The GUI page's client-side checks are
hints only; the server-side validator is authoritative.

The shipped example's placeholder SSH key never validates: only
`--print-example`, `--kickstart` alone, `--dry-run` alone and `--tui-frame`
use the example. Image digests need 64 lowercase hex digits, as does
`safety.backup_sha256`. Unlike the other fields, SSH key rules are stricter
than `oxidation-firstboot` (quotes, backslashes and `@@` are also refused).
`--interactive --output` refuses to write (exit 2) when answers are invalid.

Replace all placeholders and supply a real admin SSH public key.
By default both passwords are locked and the key-only admin has
NOPASSWD sudo (the key is root-equivalent).
For password-backed sudo instead, follow [password-backed sudo](../docs/installer.md#password-backed-sudo)
and keep the private Kickstart out of build-iso dry runs. Root stays locked
and SSH stays key-only. **Anaconda's `clearpart` erases the selected disk.**
The Rust installer renders configuration and plans. Its destructive
install path is unimplemented.

For ISO builds, `bootc-image-builder` selects the installation image and
adds the image-source directive. ISO boot testing remains pending because
the rootful Podman build was blocked on the sudo password.
`scripts/build-iso.sh --dry-run --live-gui` previews the live GUI ISO
wiring (kernel append plus a non-destructive guard Kickstart); real
`--live-gui` builds are refused until an ISO boot test proves the append
scope. See the [live GUI guide](../docs/installer-live.md).

See the [installer guide](../docs/installer.md) for answer files, Kickstart
requirements, and ISO commands. The [first-boot guide](../docs/first-boot.md)
covers `oxidation-firstboot`. Its `--apply` mode stages files under
`--root` and prints commands for review without executing them.
