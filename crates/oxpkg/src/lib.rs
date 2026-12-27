//! oxpkg: RPM-compatible package CLI for an immutable-rootfs OS.
//!
//! Std-only. Oxidation is image-mode (bootc/OSTree): packages belong in
//! the image, not layered onto a read-only /usr at runtime. So oxpkg is
//! a read-only window onto rpm/dnf (search/info/list/query/provides/
//! requires/verify) plus an honest refusal for install/remove/upgrade
//! on immutable hosts, with the image-rebuild path spelled out. It does
//! not reimplement dnf's solver (see docs/decisions.md).
//!
//! `oxpkg extra` (2026-12-25 decision) is the separate extra-tools
//! package manager for Oxidation Pure: signed index/manifests,
//! content-addressed store, generation profiles with rollback, and no
//! unsigned packages. See `extra.rs` and docs/oxpkg-extra.md.

mod auto_update;
mod deployment;
mod extra;
mod extra_net;
mod history;
mod package_query;
mod reboot_window;
mod state;

// Pure parsers for untrusted repository input, exposed so the fuzz
// crate (fuzz/fuzz_targets/oxpkg_parsers.rs) can drive them without
// a filesystem or network. Everything else stays crate-private:
// the signed-document parsers verify before they parse, and the
// `*_body_unverified` variants are structural parses for fuzzing
// and already-vetted stored documents only (see their docs).
pub use extra::{
    parse_index_body_unverified, parse_manifest_body_unverified, parse_pubkeys, parse_signed_index,
    parse_signed_manifest, valid_extra_name, FileEntry, IndexEntry, PackageManifest, SignedIndex,
};
pub use extra_net::{read_response, HttpResponse, Url};

use std::ffi::OsStr;
use std::path::Path;
use std::process::{Command, Output};

/// Directories a root run may take helper binaries (`dnf`, `rpm`,
/// …) from, in order — the same fixed list oxidation-fw and
/// oxidation-web's mutation executor use.
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// [`TRUSTED_DIRS`] as a `PATH` value, pinned into root helpers'
/// environment so their own subprocess lookups (dnf/rpm plugins
/// and scriptlets, bootc/ostree helpers) cannot resolve through
/// an inherited, possibly spoofed, search path either.
pub(crate) const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Pin `command`'s child `PATH` to [`TRUSTED_PATH`] for a root
/// run; unprivileged runs inherit `PATH` unchanged.
pub(crate) fn pin_child_path(command: &mut Command, root: bool) {
    if root {
        command.env("PATH", TRUSTED_PATH);
    }
}

/// [`pin_child_path`] with the live effective-uid check.
pub(crate) fn pin_root_child_path(command: &mut Command) {
    pin_child_path(command, euid_is_root());
}

/// Effective uid is root, from `/proc/self/status`. Unreadable or
/// unparsable counts as root (fail closed, as in oxidation-fw):
/// the trusted-directory restriction below then applies.
fn euid_is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .map(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("Uid:"))
                .and_then(|uids| uids.split_whitespace().nth(1))
                .is_none_or(|euid| euid == "0")
        })
        .unwrap_or(true)
}

/// Resolve `prog` to the path that will be exec'd. Root never
/// resolves through the inherited `PATH` — a spoofed `PATH` could
/// redirect e.g. `sudo oxpkg search` to an attacker binary — and
/// takes the first existing candidate in [`TRUSTED_DIRS`] only,
/// failing closed (`None`) when none exists. Unprivileged runs
/// keep the plain `PATH` lookup. Callers must exec the returned
/// path, not the bare name, or the lookup is repeated against
/// `PATH` at spawn time. `exists` is the filesystem seam for tests.
fn resolve_program(
    prog: &str,
    root: bool,
    path_var: Option<&OsStr>,
    exists: impl Fn(&Path) -> bool,
) -> Option<String> {
    if root {
        return TRUSTED_DIRS
            .iter()
            .map(|dir| Path::new(dir).join(prog))
            .find(|candidate| exists(candidate))
            .map(|candidate| candidate.to_string_lossy().into_owned());
    }
    std::env::split_paths(path_var?)
        .map(|dir| dir.join(prog))
        .find(|candidate| exists(candidate))
        .map(|candidate| candidate.to_string_lossy().into_owned())
}

fn which(prog: &str) -> Option<String> {
    resolve_program(
        prog,
        euid_is_root(),
        std::env::var_os("PATH").as_deref(),
        |candidate| candidate.is_file(),
    )
}

/// /usr mounted read-only? (longest mountpoint match, as in oxctl)
pub fn mount_readonly(mounts: &str, target: &str) -> Option<bool> {
    let mut best: Option<(usize, bool)> = None;
    for line in mounts.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            continue;
        }
        let mp = f[1].replace("\\040", " ");
        if target == mp || target.starts_with(&format!("{}/", mp.trim_end_matches('/'))) {
            let ro = f[3].split(',').any(|o| o == "ro");
            if best.is_none_or(|(len, _)| mp.len() >= len) {
                best = Some((mp.len(), ro));
            }
        }
    }
    best.map(|(_, ro)| ro)
}

#[derive(Debug, Clone, PartialEq)]
pub struct Host {
    pub ostree_booted: bool,
    pub usr_readonly: Option<bool>,
    pub bootc_present: bool,
    pub rpm_ostree_present: bool,
}

impl Host {
    fn probe() -> Host {
        let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
        Host {
            ostree_booted: Path::new("/run/ostree-booted").exists(),
            usr_readonly: mount_readonly(&mounts, "/usr"),
            bootc_present: deployment::find_binary("bootc", "OXPKG_BOOTC_BIN").is_some(),
            rpm_ostree_present: which("rpm-ostree").is_some(),
        }
    }
    /// Immutable = image-mode deployment or a read-only /usr. Either one
    /// means a runtime `dnf install` is the wrong tool.
    pub fn immutable(&self) -> bool {
        self.ostree_booted || self.usr_readonly == Some(true)
    }
}

pub fn valid_package_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+' | ':' | '~'))
}

/// The refusal text: why, and the three supported paths instead.
pub fn immutable_guidance(verb: &str, pkgs: &[String], host: &Host) -> String {
    let list = if pkgs.is_empty() {
        "<package>".to_string()
    } else {
        pkgs.join(" ")
    };
    // The image-rebuild step must perform the operation that was asked
    // for: telling `remove htop` to `dnf install -y htop` does the
    // opposite of the request.
    let (step, dnf_verb) = match verb {
        "remove" => ("Remove it from the image", "remove"),
        "upgrade" => ("Upgrade it in the image", "upgrade"),
        _ => ("Add it to the image", "install"),
    };
    let mut s = format!(
        "oxpkg {verb}: refused - this host has an immutable rootfs{}\n\
         Packages are part of the signed OS image, not installed onto a\n\
         read-only /usr at runtime. Supported paths:\n\
         \n\
         1. {step} (the normal path):\n\
         \x20    # Containerfile\n\
         \x20    RUN dnf {dnf_verb} -y {list} && dnf clean all\n\
         \x20  rebuild + push the image, then on this host:\n\
         \x20    oxctl update-check && sudo oxctl update --apply   # bootc upgrade\n\
         \x20  Rollback stays one command: sudo oxctl rollback --apply\n\
         \n\
         2. User-space app: flatpak install <app>   (if flatpak is present)\n\
         3. Dev tools / mutable sandbox: toolbox or distrobox container,\n\
         \x20  or podman run -it <image> - none of these touch the host /usr.\n",
        if host.ostree_booted {
            " (OSTree-booted deployment)"
        } else {
            " (/usr read-only)"
        }
    );
    if host.rpm_ostree_present {
        s += "\nNote: rpm-ostree is present; `rpm-ostree install` layering exists\n\
              but is deliberately not wrapped - layered packages complicate\n\
              upgrades/rollback. Prefer the image path above.\n";
    }
    s.trim_end().to_string()
}

/// Stream a read-only command's output straight through; return its code.
fn passthrough(prog: &str, args: &[&str]) -> (String, u8) {
    let Some(resolved) = which(prog) else {
        return (format!("oxpkg: {prog} not found on this host"), 1);
    };
    let mut command = Command::new(&resolved);
    pin_root_child_path(&mut command);
    match command.args(args).status() {
        Ok(st) => (String::new(), st.code().unwrap_or(1) as u8),
        Err(e) => (format!("oxpkg: cannot run {prog}: {e}"), 1),
    }
}

/// Capture output (for fallbacks / decisions).
fn capture(prog: &str, args: &[&str]) -> Option<(bool, String)> {
    let out = capture_output(prog, args, false)?;
    Some((out.status.success(), output_text(&out)))
}

fn capture_output(prog: &str, args: &[&str], c_locale: bool) -> Option<Output> {
    let resolved = which(prog)?;
    let mut command = Command::new(&resolved);
    pin_root_child_path(&mut command);
    if c_locale {
        command.env("LC_ALL", "C");
    }
    command.args(args).output().ok()
}

fn output_text(out: &Output) -> String {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    let err = String::from_utf8_lossy(&out.stderr);
    if !err.trim().is_empty() {
        text.push_str(&err);
    }
    text.trim().to_string()
}

fn check_pkgs(pkgs: &[String]) -> Result<(), String> {
    if pkgs.is_empty() {
        return Err("expected at least one package name".into());
    }
    for p in pkgs {
        if !valid_package_name(p) {
            return Err(format!("invalid package name {p:?}"));
        }
    }
    Ok(())
}

const USAGE: &str = "\
oxpkg - RPM-compatible package CLI and bootc deployment manager
oxpkg <list|search|info|history|query|provides|requires|verify|status|install|remove|upgrade|update|rollback|auto-update|reboot-window|extra>

USAGE:
  oxpkg status                     host and bootc deployment state
  oxpkg update [--dry-run|--apply] [--reboot] [--force]
  oxpkg rollback [--dry-run|--apply] [--reboot] [--force]
  oxpkg auto-update [--config PATH] [--dry-run|--apply]
        stage the next deployment if auto_update=true (shipped enabled
        in /etc/oxidation/update.conf; missing config fails closed,
        local image origin is a no-op); preview by default
  oxpkg reboot-window [--config PATH] [--dry-run|--apply]
        staged-reboot window policy; preview by default, shipped
        shipped auto_reboot=false (reboot is user-chosen, opt-in)
        deployment changes preview by default; --apply requires root
        exit codes: 0 ok, 1 refused/failed, 2 usage, 3 compensating
        rollback failed or unverified (manual intervention required)
  oxpkg search <term> [--refresh]   dnf search (cache-only unless --refresh)
  oxpkg info <pkg> [--refresh] [--json]  rpm -qi if installed, else dnf info
  oxpkg history <pkg> [--json]      install times of installed versions (rpm -q)
  oxpkg list [pattern] [--json]     installed packages (rpm -qa)
  oxpkg query <pkg>                 rpm -q (is it installed, which version)
  oxpkg provides <pkg>              rpm --provides / dnf repoquery fallback
  oxpkg requires <pkg>              rpm --requires / dnf repoquery fallback
  oxpkg verify [pkg]                rpm -V <pkg>, or rpm --verifydb
  oxpkg install|remove|upgrade <pkg>...
        refused on immutable hosts with image-rebuild guidance;
        on a mutable dev host requires --allow-mutable-host (+ root for dnf)
  oxpkg extra install|remove|list|verify|rollback ...
        signed extra-tool packages for Oxidation Pure (content-addressed
        store + generation profiles; unsigned packages refused).
        `oxpkg extra --help` for the full surface. See docs/oxpkg-extra.md.
See docs/oxctl.md (oxpkg section).";

/// `rpm --verifydb` is a low-level database integrity check only; it
/// does not verify package signatures, and the report must not claim it
/// does.
const VERIFYDB_CLEAN: &str = "rpm database integrity check clean (rpm --verifydb); \
                              package signatures were not checked";

/// Read-only verification must not execute package code: `rpm -V` runs
/// a package's %verifyscript unless --noscripts disables it.
fn verify_args(pkg: &str) -> [&str; 3] {
    ["-V", "--noscripts", pkg]
}

/// CLI entry point: `args` excludes argv[0]. Returns the text to
/// print and the process exit code; `main.rs` is a thin wrapper.
pub fn run(args: &[String]) -> (String, u8) {
    let json = args.iter().any(|a| a == "--json");
    let refresh = args.iter().any(|a| a == "--refresh");
    let allow_mutable = args.iter().any(|a| a == "--allow-mutable-host");
    let rest: Vec<String> = args
        .iter()
        .skip(1)
        .filter(|a| !matches!(a.as_str(), "--refresh" | "--allow-mutable-host" | "--json"))
        .cloned()
        .collect();
    let host = Host::probe();
    // dnf read-only: --cacheonly never writes/refreshes metadata unless
    // the user explicitly asked with --refresh.
    let dnf_ro: Vec<&str> = if refresh { vec![] } else { vec!["--cacheonly"] };

    match args.first().map(String::as_str) {
        Some("extra") => extra::run(&args[1..]),
        Some("update") => deployment::run(deployment::Action::Update, &args[1..]),
        Some("rollback") => deployment::run(deployment::Action::Rollback, &args[1..]),
        Some("auto-update") => auto_update::run(&args[1..]),
        Some("reboot-window") => reboot_window::run(&args[1..]),
        Some("status") => {
            let mut status = format!(
                "immutable rootfs: {}\nostree-booted:    {}\n/usr read-only:   {}\nbootc:            {}\nrpm-ostree:       {}\nrpm:              {}\ndnf:              {}",
                host.immutable(),
                host.ostree_booted,
                match host.usr_readonly { Some(b) => b.to_string(), None => "unknown".into() },
                if host.bootc_present { "present" } else { "not found" },
                if host.rpm_ostree_present { "present" } else { "not found" },
                if which("rpm").is_some() { "present" } else { "not found" },
                if which("dnf").is_some() { "present" } else { "not found" },
            );
            if let Some(bootc) = deployment::find_binary("bootc", "OXPKG_BOOTC_BIN") {
                status.push('\n');
                status.push_str(&deployment::status(&bootc));
            }
            (status, 0)
        }
        Some("search") => {
            let Some(term) = rest.first() else {
                return ("usage: oxpkg search <term> [--refresh]".into(), 2);
            };
            if term.starts_with('-') {
                return ("usage: oxpkg search <term> [--refresh]".into(), 2);
            }
            let mut a = dnf_ro.clone();
            a.extend(["search", term.as_str()]);
            let (out, code) = passthrough("dnf", &a);
            if code != 0 && !refresh {
                eprintln!("hint: cache-only search found nothing/failed; retry with --refresh to update metadata");
            }
            (out, code)
        }
        Some("info") => {
            if let Err(e) = check_pkgs(&rest) {
                return (format!("oxpkg info: {e}"), 2);
            }
            let pkg = &rest[0];
            // Installed? rpm is authoritative and fully offline. JSON
            // uses an explicitly framed queryformat: record boundaries
            // in human -qi output cannot be told apart from description
            // text. Human output stays plain -qi.
            let rpm_args: Vec<&str> = if json {
                vec!["-q", "--qf", package_query::INFO_QUERYFORMAT, pkg]
            } else {
                vec!["-qi", pkg]
            };
            if let Some(out) = capture_output("rpm", &rpm_args, json) {
                if out.status.success() {
                    if json {
                        let fields =
                            package_query::parse_framed_info(&String::from_utf8_lossy(&out.stdout));
                        if fields.is_empty() {
                            return (format!("oxpkg info: no parseable rpm output for {pkg}"), 1);
                        }
                        eprint!("{}", String::from_utf8_lossy(&out.stderr));
                        return (package_query::info_json(&fields), 0);
                    }
                    return (output_text(&out), 0);
                }
            }
            let mut a = dnf_ro.clone();
            a.extend(["info", pkg.as_str()]);
            let (out, code) = if json {
                package_query::dnf_info_json(&a)
            } else {
                passthrough("dnf", &a)
            };
            if code != 0 && !refresh {
                eprintln!(
                    "hint: not installed and cache-only dnf info failed; retry with --refresh"
                );
            }
            (out, code)
        }
        Some("history") => history::run(&rest, json),
        Some("list") => {
            let pattern = rest.first().map(String::as_str).unwrap_or("");
            if pattern.starts_with('-') {
                return ("usage: oxpkg list [pattern] [--json]".into(), 2);
            }
            match capture_output(
                "rpm",
                &["-qa", "--qf", package_query::LIST_QUERYFORMAT],
                false,
            ) {
                Some(out) if out.status.success() => {
                    eprint!("{}", String::from_utf8_lossy(&out.stderr));
                    package_query::list_output(&String::from_utf8_lossy(&out.stdout), pattern, json)
                }
                Some(out) => (
                    format!("oxpkg list: rpm -qa failed: {}", output_text(&out)),
                    1,
                ),
                None => ("oxpkg list: rpm not found on this host".into(), 1),
            }
        }
        Some("query") => {
            if let Err(e) = check_pkgs(&rest) {
                return (format!("oxpkg query: {e}"), 2);
            }
            match capture("rpm", &["-q", &rest[0]]) {
                Some((true, t)) => (t, 0),
                Some((false, _)) => (format!("{} is not installed", rest[0]), 1),
                None => ("oxpkg query: rpm not found on this host".into(), 1),
            }
        }
        Some(cmd @ ("provides" | "requires")) => {
            if let Err(e) = check_pkgs(&rest) {
                return (format!("oxpkg {cmd}: {e}"), 2);
            }
            let flag = if cmd == "provides" {
                "--provides"
            } else {
                "--requires"
            };
            if let Some((true, t)) = capture("rpm", &["-q", flag, &rest[0]]) {
                return (t, 0);
            }
            // Not installed: ask the repos (cache-only unless --refresh).
            let mut a = dnf_ro.clone();
            a.extend(["repoquery", flag, rest[0].as_str()]);
            passthrough("dnf", &a)
        }
        Some("verify") => {
            if rest.is_empty() {
                match capture("rpm", &["--verifydb"]) {
                    Some((true, t)) if t.is_empty() => (VERIFYDB_CLEAN.into(), 0),
                    Some((ok, t)) => (t, u8::from(!ok)),
                    None => ("oxpkg verify: rpm not found on this host".into(), 1),
                }
            } else if let Err(e) = check_pkgs(&rest) {
                (format!("oxpkg verify: {e}"), 2)
            } else {
                // rpm -V prints only discrepancies; silence + exit 0 = clean.
                match capture("rpm", &verify_args(&rest[0])) {
                    Some((true, t)) if t.is_empty() => {
                        (format!("{}: verified, no discrepancies", rest[0]), 0)
                    }
                    Some((ok, t)) => (t, u8::from(!ok)),
                    None => ("oxpkg verify: rpm not found on this host".into(), 1),
                }
            }
        }
        Some(verb @ ("install" | "remove" | "upgrade")) => {
            if host.immutable() {
                return (immutable_guidance(verb, &rest, &host), 1);
            }
            if !allow_mutable {
                return (
                    format!(
                        "oxpkg {verb}: this host is mutable (not image-mode), but oxpkg\n\
                         still won't mutate it by default - Oxidation packages belong\n\
                         in the image (see `oxpkg status`). On a dev host where you\n\
                         really mean it: oxpkg {verb} {} --allow-mutable-host\n\
                         (delegates to dnf; needs root).",
                        rest.join(" ")
                    ),
                    1,
                );
            }
            if let Err(e) = check_pkgs(&rest) {
                return (format!("oxpkg {verb}: {e}"), 2);
            }
            let dnf_verb = if verb == "upgrade" { "upgrade" } else { verb };
            let mut a: Vec<&str> = vec![dnf_verb];
            a.extend(rest.iter().map(String::as_str));
            eprintln!("running: dnf {}", a.join(" "));
            passthrough("dnf", &a)
        }
        Some("--help" | "-h" | "help") | None => (USAGE.into(), 0),
        Some(other) => (format!("oxpkg: unknown command {other:?}\n\n{USAGE}"), 2),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(ostree: bool, ro: Option<bool>) -> Host {
        Host {
            ostree_booted: ostree,
            usr_readonly: ro,
            bootc_present: ostree,
            rpm_ostree_present: false,
        }
    }

    #[test]
    fn immutable_decision() {
        assert!(host(true, Some(false)).immutable());
        assert!(host(false, Some(true)).immutable());
        assert!(!host(false, Some(false)).immutable());
        assert!(!host(false, None).immutable());
    }

    #[test]
    fn guidance_names_image_path_and_packages() {
        let g = immutable_guidance("install", &["htop".into()], &host(true, Some(true)));
        assert!(g.contains("refused"), "{g}");
        assert!(g.contains("dnf install -y htop"), "{g}");
        assert!(g.contains("bootc upgrade"), "{g}");
        assert!(g.contains("flatpak"), "{g}");
    }

    #[test]
    fn guidance_matches_the_requested_operation() {
        let remove = immutable_guidance("remove", &["htop".into()], &host(true, Some(true)));
        assert!(remove.contains("dnf remove -y htop"), "{remove}");
        assert!(!remove.contains("dnf install"), "{remove}");
        let upgrade = immutable_guidance("upgrade", &["htop".into()], &host(true, Some(true)));
        assert!(upgrade.contains("dnf upgrade -y htop"), "{upgrade}");
    }

    #[test]
    fn verify_is_read_only_and_honest_about_signatures() {
        assert_eq!(verify_args("htop"), ["-V", "--noscripts", "htop"]);
        assert!(
            VERIFYDB_CLEAN.contains("database integrity"),
            "{VERIFYDB_CLEAN}"
        );
        assert!(
            VERIFYDB_CLEAN.contains("signatures were not checked"),
            "{VERIFYDB_CLEAN}"
        );
        assert!(
            !VERIFYDB_CLEAN.contains("signature/integrity"),
            "{VERIFYDB_CLEAN}"
        );
    }

    #[test]
    fn package_names_validated() {
        assert!(valid_package_name("NetworkManager"));
        assert!(valid_package_name("python3.12"));
        assert!(!valid_package_name("--allowerasing"));
        assert!(!valid_package_name("a;rm"));
        assert!(!valid_package_name(""));
    }

    #[test]
    fn mount_readonly_matches_oxctl_semantics() {
        let mounts = "/dev/vda3 / xfs rw 0 0\n/dev/vda3 /usr xfs ro 0 0\n";
        assert_eq!(mount_readonly(mounts, "/usr"), Some(true));
        assert_eq!(mount_readonly(mounts, "/var"), Some(false));
    }

    #[test]
    fn root_resolves_helpers_from_trusted_dirs_only() {
        use std::ffi::OsString;
        let hostile = OsString::from("/tmp/evil:/usr/bin");
        // Root ignores the hostile PATH entry entirely and takes
        // the first trusted candidate that exists.
        assert_eq!(
            resolve_program("dnf", true, Some(&hostile), |candidate| {
                candidate == Path::new("/usr/bin/dnf") || candidate == Path::new("/tmp/evil/dnf")
            })
            .as_deref(),
            Some("/usr/bin/dnf")
        );
        // Only the hostile copy exists: fail closed, never PATH.
        assert_eq!(
            resolve_program("dnf", true, Some(&hostile), |candidate| {
                candidate == Path::new("/tmp/evil/dnf")
            }),
            None
        );
        // Unprivileged: plain PATH lookup, first hit wins as before.
        assert_eq!(
            resolve_program("dnf", false, Some(&hostile), |candidate| {
                candidate == Path::new("/tmp/evil/dnf")
            })
            .as_deref(),
            Some("/tmp/evil/dnf")
        );
        assert_eq!(resolve_program("dnf", false, None, |_| true), None);
    }

    #[test]
    fn root_child_path_is_pinned_to_trusted_dirs() {
        assert_eq!(TRUSTED_PATH, TRUSTED_DIRS.join(":"));
        let mut root_cmd = Command::new("/usr/bin/bootc");
        pin_child_path(&mut root_cmd, true);
        assert!(root_cmd.get_envs().any(|(key, value)| {
            key == "PATH" && value.is_some_and(|value| value == TRUSTED_PATH)
        }));
        let mut user_cmd = Command::new("bootc");
        pin_child_path(&mut user_cmd, false);
        assert_eq!(user_cmd.get_envs().count(), 0, "non-root inherits PATH");
    }

    #[test]
    fn status_runs_on_this_host() {
        let _guard = deployment::tests::SCRIPT_TESTS
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let (out, code) = run(&["status".to_string()]);
        assert_eq!(code, 0);
        assert!(out.contains("immutable rootfs:"), "{out}");
    }
}
