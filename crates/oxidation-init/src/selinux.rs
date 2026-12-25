//! Oxidation Pure SELinux runtime: policy load, enforcement
//! mode, service domain transitions and known-path relabel.
//!
//! Pure ships its own monolithic policy (selinux/pure/policy.conf,
//! compiled on the build host by checkpolicy into
//! `/etc/oxidation/selinux/policy.bin`) and no libselinux: PID 1
//! loads it by writing the binary policy to
//! `/sys/fs/selinux/load`, flips `/sys/fs/selinux/enforce`, and
//! transitions each service with setexeccon
//! (`/proc/self/attr/exec`) through the exec launcher, because
//! the read-only slot root cannot carry per-binary labels a build
//! host could stamp. Contexts are non-MLS `user:role:type`.
//!
//! Posture (Chris, 2026-12-24/25; docs/pure-selinux-gates.md):
//! alpha tries enforcing, with a documented permissive fallback
//! (`ox.selinux=permissive` on the kernel command line or
//! `selinux=permissive` in pure.conf). A policy that fails to
//! load in alpha falls back to permissive loudly (log marker +
//! ready-file field), never silently; the beta gate requires
//! that fallback to become fail-closed before beta ships.
//! No `unsafe`: file writes and rustix xattr calls only.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

/// Where the builder installs the compiled Pure policy.
pub const POLICY_PATH: &str = "/etc/oxidation/selinux/policy.bin";
const SELINUXFS: &str = "/sys/fs/selinux";

/// Enforcement mode from pure.conf / `ox.selinux=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Enforcing,
    Permissive,
    Off,
}

impl Mode {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "enforcing" => Some(Self::Enforcing),
            "permissive" => Some(Self::Permissive),
            "off" => Some(Self::Off),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforcing => "enforcing",
            Self::Permissive => "permissive",
            Self::Off => "off",
        }
    }
}

/// What actually happened at boot, for the log/ready markers and
/// for deciding whether service transitions can be requested.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// `enforcing`, `permissive`, `permissive-fallback`, `off`
    /// or `unavailable`.
    pub state: &'static str,
    pub policy_loaded: bool,
    pub detail: String,
}

impl Outcome {
    fn new(state: &'static str, policy_loaded: bool, detail: String) -> Self {
        Self {
            state,
            policy_loaded,
            detail,
        }
    }

    /// Service/getty/oneshot transitions only work with a loaded
    /// policy; without one the alpha fallback runs unconfined and
    /// says so, instead of failing every spawn on attr/exec.
    pub fn transitions_active(&self) -> bool {
        self.policy_loaded
    }
}

/// Domain context for a Pure service name, or `None` for a
/// service the policy does not know (it would run in init_t;
/// the caller logs that loudly).
pub fn service_context(name: &str) -> Option<&'static str> {
    Some(match name {
        "agent" => "system_u:system_r:agent_t",
        "web" => "system_u:system_r:web_t",
        "ssh" => "system_u:system_r:ssh_t",
        "netd" => "system_u:system_r:netd_t",
        "wpa" => "system_u:system_r:wpa_t",
        "guard" => "system_u:system_r:guard_t",
        "firstboot" => "system_u:system_r:firstboot_t",
        "contain" => "system_u:user_r:contain_t",
        "installer" => "system_u:system_r:installer_t",
        _ => return None,
    })
}

pub const GETTY_CONTEXT: &str = "system_u:system_r:getty_t";
pub const ADMIN_CONTEXT: &str = "user_u:user_r:admin_t";
pub const ROOT_CONTEXT: &str = "user_u:user_r:root_t";

/// setexeccon: the next exec in this process transitions to
/// `context`. Used by the exec launcher trampoline and by the
/// console getty before exec'ing the login shell.
pub fn set_exec_context(context: &str) -> io::Result<()> {
    fs::write("/proc/self/attr/exec", context)
}

/// True when the kernel is currently enforcing. A missing or
/// unreadable enforce file is not enforcing.
pub fn is_enforcing() -> bool {
    fs::read_to_string(format!("{SELINUXFS}/enforce"))
        .map(|text| text.trim() == "1")
        .unwrap_or(false)
}

/// True when a policy is already loaded (stage 2 after
/// switch_root): our own context names a Pure domain instead of
/// the pre-policy `kernel` initial context.
fn policy_already_loaded() -> bool {
    fs::read_to_string("/proc/self/attr/current")
        .map(|text| text.trim().ends_with("_t") && text.trim() != "kernel")
        .unwrap_or(false)
}

/// Load the Pure policy (once) and set the enforcement mode.
/// Relabel is separate: var is not mounted yet when this runs in
/// stage 1, and init_t may relabel under enforcing anyway.
pub fn apply(mode: Mode) -> Outcome {
    let enforce = Path::new(SELINUXFS).join("enforce");
    if !enforce.exists() {
        return Outcome::new(
            "unavailable",
            false,
            "no selinuxfs; no policy loaded".into(),
        );
    }
    if mode == Mode::Off {
        let _ = fs::write(&enforce, "0\n");
        return Outcome::new("off", false, "disabled by config".into());
    }
    let loaded = if policy_already_loaded() {
        true
    } else {
        match load_policy().and_then(|()| setcon_init()) {
            Ok(()) => true,
            Err(error) => {
                // Alpha fallback: permissive, loud, services run.
                // Beta gate item 5 turns this into fail-closed.
                let _ = fs::write(&enforce, "0\n");
                return Outcome::new(
                    "permissive-fallback",
                    false,
                    format!("policy load failed: {error}"),
                );
            }
        }
    };
    let want = if mode == Mode::Enforcing {
        "1\n"
    } else {
        "0\n"
    };
    match fs::write(&enforce, want) {
        Ok(()) => Outcome::new(mode.as_str(), loaded, format!("policy={POLICY_PATH}")),
        Err(error) => Outcome::new(
            "permissive-fallback",
            loaded,
            format!("enforce write failed: {error}"),
        ),
    }
}

/// PID 1 execs before any policy exists, so it starts in
/// kernel_t; after loading the policy it setcons itself to
/// init_t (the same transition systemd makes) before flipping
/// enforcement or spawning anything.
fn setcon_init() -> io::Result<()> {
    let current = fs::read_to_string("/proc/self/attr/current").unwrap_or_default();
    if current.trim() == "system_u:system_r:init_t" {
        return Ok(());
    }
    fs::write("/proc/self/attr/current", "system_u:system_r:init_t")
}

fn load_policy() -> io::Result<()> {
    let policy = fs::read(POLICY_PATH)?;
    if policy.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{POLICY_PATH} is empty"),
        ));
    }
    fs::write(Path::new(SELINUXFS).join("load"), policy)
}

/// Known-path relabel map for the writable trees. The slot root
/// is read-only and keeps the rootfs_t filesystem default; var,
/// run and tmp are relabelled here and kept correct afterwards
/// by the policy's filename transitions. Returns (path, type)
/// pairs; `admin_user` expands the home entries.
pub fn relabel_map(admin_user: &str) -> Vec<(PathBuf, &'static str)> {
    let home = format!("/var/home/{admin_user}");
    let entries: Vec<(String, &'static str)> = vec![
        ("/var".into(), "var_t"),
        ("/var/lib".into(), "var_lib_t"),
        ("/var/lib/oxidation".into(), "var_lib_t"),
        ("/var/lib/oxidation/ssh".into(), "ssh_conf_t"),
        ("/var/lib/oxidation/ssh/host_key".into(), "ssh_host_key_t"),
        ("/var/lib/oxidation/ssh/config".into(), "ssh_conf_t"),
        ("/var/lib/oxidation/web-token".into(), "web_token_t"),
        ("/var/lib/oxidation/console".into(), "var_lib_t"),
        ("/var/lib/oxidation/console/shadow".into(), "shadow_t"),
        ("/var/lib/oxidation/wifi.conf".into(), "wifi_conf_t"),
        ("/var/log".into(), "log_t"),
        ("/var/log/oxidation-init.log".into(), "log_t"),
        ("/var/home".into(), "home_t"),
        (home.clone(), "home_t"),
        (format!("{home}/.ssh"), "ssh_home_t"),
        (format!("{home}/.ssh/authorized_keys"), "authorized_keys_t"),
        ("/run/oxidation".into(), "run_t"),
        ("/run/oxidation/ready".into(), "run_t"),
        ("/run/oxidation/address".into(), "run_t"),
        ("/run/oxidation/resolv.conf".into(), "run_t"),
        ("/run/oxidation-init".into(), "run_t"),
        ("/tmp".into(), "tmp_t"),
    ];
    entries
        .into_iter()
        .map(|(path, ty)| (PathBuf::from(path), ty))
        .collect()
}

/// Apply the relabel map to paths that exist. Best-effort per
/// path (a missing crown jewel is normal before firstboot);
/// returns (labelled, failed) counts for the boot log. Only
/// meaningful with a loaded policy: without one the kernel
/// rejects Pure contexts and every path counts as failed, so
/// callers skip this when transitions are inactive.
pub fn relabel_known_paths(admin_user: &str) -> (usize, usize, Option<String>) {
    let mut labelled = 0;
    let mut failed = 0;
    let mut first_error = None;
    for (path, ty) in relabel_map(admin_user) {
        if !path.exists() && fs::symlink_metadata(&path).is_err() {
            continue;
        }
        let context = format!("system_u:object_r:{ty}");
        match rustix::fs::setxattr(
            &path,
            "security.selinux",
            context.as_bytes(),
            rustix::fs::XattrFlags::empty(),
        ) {
            Ok(()) => labelled += 1,
            Err(error) => {
                failed += 1;
                if first_error.is_none() {
                    first_error = Some(format!("{}: {error}", path.display()));
                }
            }
        }
    }
    (labelled, failed, first_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parse_is_exact() {
        assert_eq!(Mode::parse("enforcing"), Some(Mode::Enforcing));
        assert_eq!(Mode::parse("permissive"), Some(Mode::Permissive));
        assert_eq!(Mode::parse("off"), Some(Mode::Off));
        assert_eq!(Mode::parse("Enforcing"), None);
        assert_eq!(Mode::parse(""), None);
    }

    #[test]
    fn shipped_services_have_domains() {
        for name in ["agent", "web", "ssh", "guard", "firstboot"] {
            let context = service_context(name).expect(name);
            assert!(context.ends_with("_t"), "{name}: {context}");
        }
        assert_eq!(service_context("mystery"), None);
    }

    #[test]
    fn relabel_map_covers_crown_jewels() {
        let map = relabel_map("oxidation");
        let lookup = |path: &str| {
            map.iter()
                .find(|(candidate, _)| candidate == Path::new(path))
                .map(|(_, ty)| *ty)
        };
        assert_eq!(
            lookup("/var/lib/oxidation/ssh/host_key"),
            Some("ssh_host_key_t")
        );
        assert_eq!(lookup("/var/lib/oxidation/web-token"), Some("web_token_t"));
        assert_eq!(
            lookup("/var/lib/oxidation/console/shadow"),
            Some("shadow_t")
        );
        assert_eq!(
            lookup("/var/home/oxidation/.ssh/authorized_keys"),
            Some("authorized_keys_t")
        );
    }
}
