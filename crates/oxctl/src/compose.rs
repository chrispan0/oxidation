//! `oxctl compose` alpha subset: up/down/ps/config over
//! oxidation-contain (parse/plan/spec/unpack) + youki.
//!
//! Networking (wired): one project bridge inside a holder
//! user+network namespace owned by a per-project daemon
//! (`net-daemon`/`net-holder`/`net-child`, internal actions).
//! Each service joins its own netns on the bridge with a
//! deterministic address; service-name DNS is served by the
//! holder on the gateway (authoritative-only, no upstream, so
//! no egress and no rebinding) plus generated /etc/hosts and
//! /etc/resolv.conf binds. Published ports are proxied by the
//! daemon parent from the exact host address/port to the
//! declared container port only; the bridge has no external
//! interface, so egress and host-LAN access are impossible by
//! construction, not merely filtered. The holder also applies
//! the nft guard (forward + input chains, direct nfnetlink, no
//! `nft` binary) inside its own netns before reporting ready --
//! rootful and rootless alike, since the holder owns that
//! netns in both modes; a guard failure fails the network
//! setup closed. No table is installed in the host netns (the
//! bridge is not there) and no DNAT is installed anywhere:
//! publishing stays proxied, so containers see the gateway as
//! the publish source address. Named volumes live under
//! the state dir and persist across down (`down --volumes`
//! removes them). If networking cannot be set up and the file
//! declares ports or multiple services, up fails closed rather
//! than silently running unnetworked. Images must
//! already be in the store (`oxidation-contain-pull`); compose
//! never pulls silently and never runs an unsigned image it
//! cannot account for — the ref index records whether pull
//! verified it, and up prints that state.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use oxidation_contain::compose::{
    network_plan, oci_spec, parse_compose, parse_image_config, validate_publish, ComposeFile,
    NetworkPlan, Service, SpecParams, Volume, VolumeKind,
};
use oxidation_contain::dns::{answer_query, render_hosts, render_resolv_conf, DnsZone};
use oxidation_contain::guard::{GuardApplyPlan, COMPOSE_GUARD_TABLE};
use oxidation_contain::netlink;
use oxidation_contain::pull::{load_stored_image, verify_stored_blob};
use oxidation_contain::unpack::{unpack_layer_gzip, unpack_tar, DevicePolicy, UnpackPolicy};
use oxidation_contain::NetworkGuard;

const USAGE: &str = "usage: oxctl compose [--file FILE] [--project NAME] [--state-dir DIR] \
[--store DIR] [--youki PATH] <up|down [--volumes]|ps|config>";

struct Options {
    file: Option<PathBuf>,
    project: Option<String>,
    state_dir: Option<PathBuf>,
    store: Option<PathBuf>,
    youki: Option<String>,
    cgroups_path: Option<String>,
    down_volumes: bool,
    service: Option<String>,
    action: String,
}

pub(crate) fn run(args: &[String]) -> (String, u8) {
    match run_inner(args) {
        Ok(out) => (out, 0),
        Err((out, code)) => (out, code),
    }
}

fn parse_options(args: &[String]) -> Result<Options, (String, u8)> {
    let mut options = Options {
        file: None,
        project: None,
        state_dir: None,
        store: None,
        youki: None,
        cgroups_path: None,
        down_volumes: false,
        service: None,
        action: String::new(),
    };
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| -> Result<String, (String, u8)> {
            iter.next()
                .cloned()
                .ok_or_else(|| (format!("oxctl compose: {name} needs a value\n{USAGE}"), 2))
        };
        match arg.as_str() {
            "--file" | "-f" => options.file = Some(PathBuf::from(value("--file")?)),
            "--project" | "-p" => options.project = Some(value("--project")?),
            "--state-dir" => options.state_dir = Some(PathBuf::from(value("--state-dir")?)),
            "--store" => options.store = Some(PathBuf::from(value("--store")?)),
            "--youki" => options.youki = Some(value("--youki")?),
            "--cgroups-path" => options.cgroups_path = Some(value("--cgroups-path")?),
            "--volumes" | "-v" => options.down_volumes = true,
            "--service" => options.service = Some(value("--service")?),
            "up" | "down" | "ps" | "config" | "net-daemon" | "net-holder" | "net-child"
                if options.action.is_empty() =>
            {
                options.action = arg.clone();
            }
            other => {
                return Err((
                    format!("oxctl compose: unknown argument {other:?}\n{USAGE}"),
                    2,
                ));
            }
        }
    }
    if options.action.is_empty() {
        return Err((USAGE.to_string(), 2));
    }
    Ok(options)
}

struct Context {
    compose: ComposeFile,
    compose_dir: PathBuf,
    project: String,
    state_dir: PathBuf,
    store: PathBuf,
    youki: String,
    cgroups_path: Option<String>,
    plan: NetworkPlan,
}

impl Context {
    fn container_id(&self, service: &str) -> String {
        format!("{}-{}", self.project, service)
    }
    fn service_dir(&self, service: &str) -> PathBuf {
        self.state_dir.join(service)
    }
    fn youki_root(&self) -> PathBuf {
        self.state_dir.join("youki")
    }
}

fn load_context(options: &Options) -> Result<Context, (String, u8)> {
    let cwd = std::env::current_dir().map_err(|e| (format!("cwd: {e}"), 1))?;
    let file = match &options.file {
        Some(file) => {
            if file.is_absolute() {
                file.clone()
            } else {
                cwd.join(file)
            }
        }
        None => [
            "compose.yaml",
            "compose.yml",
            "docker-compose.yaml",
            "docker-compose.yml",
        ]
        .iter()
        .map(|name| cwd.join(name))
        .find(|path| path.is_file())
        .ok_or_else(|| {
            (
                "oxctl compose: no compose.yaml/compose.yml/docker-compose.yml in this directory"
                    .to_string(),
                1,
            )
        })?,
    };
    let text =
        fs::read_to_string(&file).map_err(|e| (format!("read {}: {e}", file.display()), 1))?;
    let compose = parse_compose(&text).map_err(|e| (e, 1))?;
    let compose_dir = file
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| cwd.clone());
    let project = options
        .project
        .clone()
        .or_else(|| compose.name.clone())
        .unwrap_or_else(|| {
            compose_dir
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "oxidation".into())
        });
    let project = sanitise_project(&project);
    let state_dir = options
        .state_dir
        .clone()
        .or_else(|| std::env::var_os("OXCTL_COMPOSE_STATE").map(PathBuf::from))
        .unwrap_or_else(|| compose_dir.join(".oxidation-compose").join(&project));
    let store = options
        .store
        .clone()
        .or_else(|| std::env::var_os("OXCTL_IMAGE_STORE").map(PathBuf::from))
        .unwrap_or_else(|| {
            let home = std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("/root"));
            // Must match oxidation-contain-pull's default store
            // (crates/oxidation-contain/src/bin/oxidation-contain-pull.rs):
            // pull writes refs/blobs there and compose reads them.
            home.join(".local/share/oxidation/containers")
        });
    let youki = resolve_youki(
        options.youki.clone(),
        std::env::var("OXCTL_YOUKI").ok(),
        crate::root_for_exec(),
        crate::which("youki"),
    )
    .map_err(|e| (e, 1))?;
    let plan = network_plan(&project, &compose).map_err(|e| (e, 1))?;
    Ok(Context {
        compose,
        compose_dir,
        project,
        state_dir,
        store,
        youki,
        cgroups_path: options.cgroups_path.clone(),
        plan,
    })
}

fn sanitise_project(name: &str) -> String {
    let cleaned: String = name
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "oxidation".into()
    } else {
        trimmed
    }
}

fn run_inner(args: &[String]) -> Result<String, (String, u8)> {
    let options = parse_options(args)?;
    // Internal network daemon actions read the plan file from
    // the state dir; they do not need (or trust) a compose file.
    match options.action.as_str() {
        "net-daemon" | "net-holder" | "net-child" => {
            let state_dir = options
                .state_dir
                .clone()
                .ok_or_else(|| ("net daemon needs --state-dir".to_string(), 2))?;
            let project = options.project.clone().unwrap_or_default();
            let result = match options.action.as_str() {
                "net-daemon" => net_daemon(&state_dir, &project),
                "net-holder" => net_holder(&state_dir, &project),
                _ => net_child(&state_dir, options.service.as_deref().unwrap_or_default()),
            };
            return result.map_err(|e| (e, 1));
        }
        _ => {}
    }
    let ctx = load_context(&options)?;
    match options.action.as_str() {
        "config" => Ok(config(&ctx)),
        "up" => up(&ctx).map_err(|e| (e, 1)),
        "down" => down(&ctx, options.down_volumes).map_err(|e| (e, 1)),
        "ps" => Ok(ps(&ctx)),
        _ => Err((USAGE.to_string(), 2)),
    }
}

fn resolve_volume(ctx: &Context, source: &str) -> PathBuf {
    let expanded = if let Some(rest) = source.strip_prefix("~/") {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default()
            .join(rest)
    } else {
        PathBuf::from(source)
    };
    if expanded.is_absolute() {
        expanded
    } else {
        ctx.compose_dir.join(expanded)
    }
}

/// Resolve a volume source to a host path. Named volumes live
/// under `<state>/volumes/<name>`; a symlink there is refused
/// (it would let a previous container redirect the volume
/// outside the state dir).
fn resolve_volume_path(ctx: &Context, volume: &Volume) -> Result<PathBuf, String> {
    match volume.kind {
        VolumeKind::Bind => Ok(resolve_volume(ctx, &volume.source)),
        VolumeKind::Named => {
            let root = ctx.state_dir.join("volumes");
            let path = root.join(&volume.source);
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "named volume {} at {} is a symlink; refusing to follow it",
                        volume.source,
                        path.display()
                    ));
                }
            }
            Ok(path)
        }
    }
}

fn config(ctx: &Context) -> String {
    let mut out = format!(
        "project: {}\nstate: {}\nstore: {}\nstart order: {}\nnetwork: bridge {} gateway {}/{} + {}/{} (dual-stack, no egress; DNS on gateway)\n",
        ctx.project,
        ctx.state_dir.display(),
        ctx.store.display(),
        ctx.compose.start_order().unwrap_or_default().join(", "),
        ctx.plan.bridge,
        ctx.plan.gateway,
        ctx.plan.prefix_len,
        ctx.plan.gateway6,
        ctx.plan.prefix6_len
    );
    out.push_str(&format!(
        "guard: nft table inet {COMPOSE_GUARD_TABLE} (forward+input, priority -10) applied in the holder netns on up; no egress, publish via proxy (no DNAT)\n"
    ));
    for name in &ctx.compose.volumes {
        out.push_str(&format!(
            "named volume: {name} -> {}\n",
            ctx.state_dir.join("volumes").join(name).display()
        ));
    }
    for service in &ctx.compose.services {
        out.push_str(&format!(
            "\n{}:\n  image: {}\n",
            service.name, service.image
        ));
        if let Some(command) = &service.command {
            out.push_str(&format!("  command: {}\n", command.join(" ")));
        }
        for (key, value) in &service.environment {
            out.push_str(&format!("  environment: {key}={value}\n"));
        }
        if let Some(ip) = ctx.plan.service_ip(&service.name) {
            out.push_str(&format!("  ip: {ip} (DNS: {})\n", service.name));
        }
        if let Some(ip6) = ctx.plan.service_ip6(&service.name) {
            out.push_str(&format!("  ip6: {ip6} (DNS AAAA: {})\n", service.name));
        }
        for port in &service.ports {
            match port.host {
                Some(host) => out.push_str(&format!(
                    "  port: {}:{host} -> {}/{} (published)\n",
                    match port.host_ip.as_deref() {
                        Some(ip) if ip.contains(':') => format!("[{ip}]"),
                        Some(ip) => ip.to_string(),
                        None => "0.0.0.0".to_string(),
                    },
                    port.container,
                    port.protocol
                )),
                None => out.push_str(&format!(
                    "  port: {}/{} (project-only, not published)\n",
                    port.container, port.protocol
                )),
            }
        }
        for volume in &service.volumes {
            let resolved = resolve_volume_path(ctx, volume)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|e| e);
            out.push_str(&format!(
                "  volume: {} -> {}{} ({})\n",
                resolved,
                volume.target,
                if volume.read_only { " (ro)" } else { "" },
                match volume.kind {
                    VolumeKind::Named => "named",
                    VolumeKind::Bind => "bind",
                }
            ));
        }
        if let Some(limit) = service.mem_limit_bytes {
            out.push_str(&format!("  mem_limit: {limit} bytes (cgroup memory.max)\n"));
        }
        if let Some(milli) = service.cpus_milli {
            out.push_str(&format!(
                "  cpus: {}.{:03} (cgroup cpu.max quota {} / period 100000)\n",
                milli / 1000,
                milli % 1000,
                u64::from(milli) * 100
            ));
        }
        if let Some(limit) = service.pids_limit {
            out.push_str(&format!("  pids_limit: {limit} (cgroup pids.max)\n"));
        }
        if !service.depends_on.is_empty() {
            out.push_str(&format!(
                "  depends_on: {}\n",
                service.depends_on.join(", ")
            ));
        }
    }
    out.trim_end().to_string()
}

fn current_ids() -> (u32, u32) {
    // std has no getuid; /proc/self/status is the honest source.
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| -> u32 {
        status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    (field("Uid:"), field("Gid:"))
}

/// Default rootless `linux.cgroupsPath`. Pure's PID 1 delegates
/// `/sys/fs/cgroup/oxidation.slice/user-<uid>.slice` to the admin
/// (docs/pure-containers.md); when that slice exists and is owned
/// by this user, containers go under it. Otherwise fall back to
/// the systemd user-session path, which is where a delegated
/// subtree lives on systemd hosts. Ownership is checked, not just
/// existence: a root-owned slice would fail at youki create with
/// a bare permission error instead of this honest fallback.
fn default_cgroups_path(cgroup_root: &Path, uid: u32, project: &str, service: &str) -> String {
    use std::os::unix::fs::MetadataExt;
    let delegated = cgroup_root
        .join("oxidation.slice")
        .join(format!("user-{uid}.slice"));
    if fs::metadata(&delegated).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid) {
        format!("/oxidation.slice/user-{uid}.slice/app.slice/oxcompose-{project}-{service}")
    } else {
        format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/oxcompose-{project}-{service}")
    }
}

/// The youki executable compose will exec. An explicit `--youki`
/// is the operator's own choice and is kept as given. The
/// `OXCTL_YOUKI` env override is honoured only unprivileged
/// (mirroring oxidation-fw's `OX_FW_FIREWALL_CMD` root guard):
/// root must never exec an env-selected binary. With neither, the
/// default is the `which("youki")` resolution — trusted system
/// directories only as root, plain `PATH` otherwise — and root
/// fails closed when no trusted candidate exists instead of
/// falling back to a bare-name `PATH` lookup at spawn time.
fn resolve_youki(
    cli: Option<String>,
    env_override: Option<String>,
    root: bool,
    resolved_default: Option<String>,
) -> Result<String, String> {
    if let Some(cli) = cli {
        return Ok(cli);
    }
    if !root {
        if let Some(env_override) = env_override {
            return Ok(env_override);
        }
    }
    match resolved_default {
        Some(resolved) => Ok(resolved),
        None if root => Err(
            "oxctl compose: youki not found in a trusted system directory; \
             refusing to resolve it from PATH as root (pass --youki PATH to choose explicitly)"
                .into(),
        ),
        // Unprivileged and not on PATH: keep the bare name so the
        // spawn error names what is missing, as before.
        None => Ok("youki".into()),
    }
}

fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

fn sub_id_range(file: &str, uid: u32) -> Option<(u32, u32)> {
    // Match every name this uid answers to, not just $USER: on
    // Pure the SSH login name (USER=admin, the provisioned
    // admin account) differs from the passwd name for uid 1000
    // (oxidation), and /etc/subuid+/etc/subgid are keyed by the
    // passwd name, so preferring $USER found no range in an
    // SSH session and holder mapping fell back to single-ID
    // even with setuid helpers present (measured 2026-12-31).
    // USER is also not guaranteed (SSH exec, service context).
    let mut names: Vec<String> = Vec::new();
    if let Ok(user) = std::env::var("USER") {
        if !user.is_empty() {
            names.push(user);
        }
    }
    if let Ok(passwd) = fs::read_to_string("/etc/passwd") {
        for line in passwd.lines() {
            let mut parts = line.split(':');
            let Some(name) = parts.next() else { continue };
            let _passwd = parts.next();
            let Some(entry_uid) = parts.next().and_then(|u| u.parse::<u32>().ok()) else {
                continue;
            };
            if entry_uid == uid && !names.iter().any(|n| n == name) {
                names.push(name.to_string());
            }
        }
    }
    names.push(uid.to_string());
    let text = fs::read_to_string(file).ok()?;
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() == 3 && names.iter().any(|n| n == parts[0]) {
            if let (Ok(start), Ok(count)) = (parts[1].parse(), parts[2].parse()) {
                return Some((start, count));
            }
        }
    }
    None
}

fn youki(ctx: &Context, args: &[&str]) -> Result<(bool, String), String> {
    // Pin youki's own PATH as root: its helper lookups must not
    // inherit a spoofed search path. The container process env
    // comes from the OCI spec (explicit PATH default), not from
    // youki's environment, so this cannot leak into services.
    let mut command = Command::new(&ctx.youki);
    crate::pin_root_child_path(&mut command);
    let output = command
        .arg("--root")
        .arg(ctx.youki_root())
        .args(args)
        // Never inherit the caller's stdin: over SSH that is
        // the session pipe, and a long-lived container init
        // holding it keeps the SSH session (and its per-IP
        // connection slot) open after `up` returns (measured
        // 2026-12-25: subsequent SFTP/tunnel connects hit the
        // connection cap and penalty ban).
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("run {} {}: {e}", ctx.youki, args.join(" ")))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    Ok((output.status.success(), text.trim().to_string()))
}

fn container_status(ctx: &Context, service: &str) -> Option<String> {
    let id = ctx.container_id(service);
    let (ok, text) = youki(ctx, &["state", &id]).ok()?;
    if !ok {
        return None;
    }
    // State JSON: "status":"running"|"created"|"stopped".
    let marker = "\"status\"";
    let start = text.find(marker)? + marker.len();
    let rest = text[start..].trim_start_matches([':', ' ', '"']);
    let status: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    if status.is_empty() {
        None
    } else {
        Some(status)
    }
}

/// Filesystem type hosting `path`, from /proc/mounts contents:
/// the longest mountpoint that is a prefix of the path wins.
/// Mountpoints escape spaces as \\040 in /proc/mounts.
fn mount_fstype(mounts: &str, path: &Path) -> Option<String> {
    let mut best: Option<(usize, String)> = None;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let (Some(_source), Some(mountpoint), Some(fstype)) =
            (fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let mountpoint = mountpoint.replace("\\040", " ");
        let mount_path = Path::new(&mountpoint);
        if path.starts_with(mount_path) {
            let len = mountpoint.len();
            if best.as_ref().is_none_or(|(best_len, _)| len >= *best_len) {
                best = Some((len, fstype.to_string()));
            }
        }
    }
    best.map(|(_, fstype)| fstype)
}

/// pivot_root(2) fails EINVAL when the container rootfs sits on
/// ramfs/tmpfs (the initramfs root reports fstype `rootfs`) (the Pure initramfs / ephemeral-var boot: measured
/// in-guest 2026-12-25, youki create died at pivot). On those
/// filesystems compose must ask youki for --no-pivot (chroot
/// jail) and say so; on a real disk rootfs pivot stays the
/// default, stronger jail.
fn needs_no_pivot(rootfs: &Path) -> bool {
    let canonical = rootfs
        .canonicalize()
        .unwrap_or_else(|_| rootfs.to_path_buf());
    let mounts = fs::read_to_string("/proc/mounts").unwrap_or_default();
    matches!(
        mount_fstype(&mounts, &canonical).as_deref(),
        Some("tmpfs" | "ramfs" | "rootfs")
    )
}

/// When a service declares resource limits, the container
/// leaf must land in a cgroup subtree this user can write --
/// otherwise youki create fails with a bare permission tail
/// and the limit the file promised is unexplained. Check the
/// parent slice (after the best-effort create in up_service)
/// is present and owned by this uid; root always passes.
/// Returns the plain-English error to surface, or None.
fn limits_delegation_error(
    service: &Service,
    cgroups_path: Option<&str>,
    cgroup_root: &Path,
    uid: u32,
) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    if !service.has_resource_limits() || uid == 0 {
        return None;
    }
    let Some(path) = cgroups_path else {
        // --cgroups-path none: a systemd-manager youki build
        // creates the scope and applies resources itself.
        return None;
    };
    let parent = cgroup_root.join(path.trim_start_matches('/'));
    let parent = parent.parent().map(Path::to_path_buf)?;
    let writable = fs::metadata(&parent).is_ok_and(|meta| meta.is_dir() && meta.uid() == uid);
    if writable {
        return None;
    }
    Some(format!(
        "service {}: resource limits (mem_limit/cpus/pids_limit) need a delegated cgroup subtree, but {} is not writable by uid {uid}; on Oxidation Pure PID 1 delegates /oxidation.slice/user-{uid}.slice -- if that slice is missing, reboot or check the PID 1 delegation marker; on a systemd host use a systemd-manager youki build with --cgroups-path none. Refusing to start without the limits the file declares",
        service.name,
        parent.display()
    ))
}

/// Plain-English recovery hint appended when youki create
/// fails in a way that smells like missing cgroup delegation.
/// Other failures keep their bare tail (no misleading hint).
fn delegation_hint(log_tail: &str, cgroups_path: Option<&str>, uid: u32) -> Option<String> {
    let path = cgroups_path?;
    let lower = log_tail.to_ascii_lowercase();
    if !(lower.contains("cgroup")
        || lower.contains("permission denied")
        || lower.contains("eperm")
        || lower.contains("operation not permitted"))
    {
        return None;
    }
    Some(format!(
        "hint: the container cgroup {path} needs a delegated subtree writable by uid {uid} (Oxidation Pure PID 1 delegates /oxidation.slice/user-{uid}.slice; a systemd host needs a systemd-manager youki build with --cgroups-path none)"
    ))
}

/// Publish bind failure in plain English: name the exact
/// address/port/protocol/service, say what is wrong, and
/// give the recovery. The raw OS error stays at the end.
fn publish_bind_error(entry: &PublishEntry, bind_ip: IpAddr, error: &std::io::Error) -> String {
    let addr = match bind_ip {
        IpAddr::V6(_) => format!("[{bind_ip}]:{}", entry.host_port),
        IpAddr::V4(_) => format!("{bind_ip}:{}", entry.host_port),
    };
    match error.kind() {
        std::io::ErrorKind::AddrInUse => format!(
            "publish {addr}/{} (service {}): that host port is already in use; stop the process using it or change the host port in the compose file, then run `oxctl compose up` again ({error})",
            entry.protocol, entry.service
        ),
        std::io::ErrorKind::PermissionDenied => format!(
            "publish {addr}/{} (service {}): permission denied binding that host port (ports under 1024 need root or CAP_NET_BIND_SERVICE); pick a host port at or above 1024 in the compose file ({error})",
            entry.protocol, entry.service
        ),
        std::io::ErrorKind::AddrNotAvailable => format!(
            "publish {addr}/{} (service {}): that host address is not assigned to this machine; fix the host IP in the compose file or drop it to publish on all IPv4 interfaces ({error})",
            entry.protocol, entry.service
        ),
        _ => format!(
            "publish {addr}/{} (service {}): {error}",
            entry.protocol, entry.service
        ),
    }
}

fn up(ctx: &Context) -> Result<String, String> {
    let order = ctx.compose.start_order()?;
    let (uid, _) = current_ids();
    validate_publish(&ctx.compose, Some(uid))?;
    fs::create_dir_all(&ctx.state_dir)
        .map_err(|e| format!("create {}: {e}", ctx.state_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ctx.state_dir, fs::Permissions::from_mode(0o700));
    }
    // Networking is required when the file promises it (ports
    // or peer services); fail closed instead of the old silent
    // private-netns behaviour. A single service with no ports
    // may fall back, loudly.
    let network_required = ctx.compose.services.len() > 1
        || ctx
            .compose
            .services
            .iter()
            .any(|s| s.ports.iter().any(|p| p.host.is_some()));
    let mut out = Vec::new();
    let net = match ensure_network(ctx) {
        Ok(net) => {
            out.push(format!(
                "network: bridge {} gateway {} + {} DNS {}.internal (dual-stack, no egress; nft guard inet {} applied in holder netns)",
                ctx.plan.bridge,
                ctx.plan.gateway,
                ctx.plan.gateway6,
                ctx.project,
                COMPOSE_GUARD_TABLE
            ));
            Some(net)
        }
        Err(error) if network_required => {
            return Err(format!(
                "compose networking failed and this file declares ports/peer services; refusing to run unnetworked: {error}"
            ));
        }
        Err(error) => {
            out.push(format!(
                "WARNING: project networking unavailable ({error}); single service in private netns, no DNS/publish"
            ));
            None
        }
    };
    for name in &order {
        let service = ctx.compose.service(name).expect("from start_order");
        out.push(up_service(ctx, service, net.as_ref())?);
    }
    Ok(out.join("\n"))
}

fn up_service(ctx: &Context, service: &Service, net: Option<&NetInfo>) -> Result<String, String> {
    let id = ctx.container_id(&service.name);
    if let Some(status) = container_status(ctx, &service.name) {
        if status == "running" {
            return Ok(format!("{}: already running ({id})", service.name));
        }
        // Stale created/stopped container: delete before recreate.
        let _ = youki(ctx, &["delete", "--force", &id]);
    }

    let stored = load_stored_image(&ctx.store, &service.image)?;
    let service_dir = ctx.service_dir(&service.name);
    let bundle = service_dir.join("bundle");
    let rootfs = bundle.join("rootfs");
    if rootfs.exists() {
        fs::remove_dir_all(&rootfs)
            .map_err(|e| format!("remove old rootfs {}: {e}", rootfs.display()))?;
    }
    fs::create_dir_all(&rootfs).map_err(|e| format!("create {}: {e}", rootfs.display()))?;

    // Config blob first (verified), then each layer verified
    // immediately before it is unpacked.
    let config_path = verify_stored_blob(&ctx.store, &stored.manifest.config)?;
    let config_body = fs::read(&config_path)
        .map_err(|e| format!("read image config {}: {e}", config_path.display()))?;
    let image_config = parse_image_config(&config_body)?;

    let policy = UnpackPolicy {
        devices: DevicePolicy::Skip,
        ..UnpackPolicy::default()
    };
    let mut notes = Vec::new();
    for layer in &stored.manifest.layers {
        let blob = verify_stored_blob(&ctx.store, layer)?;
        let file =
            fs::File::open(&blob).map_err(|e| format!("open layer {}: {e}", blob.display()))?;
        let report = if layer.media_type.contains("tar+gzip") || layer.media_type.is_empty() {
            unpack_layer_gzip(file, &rootfs, &policy)
        } else if layer.media_type.contains("tar") {
            unpack_tar(file, &rootfs, &policy)
        } else {
            return Err(format!(
                "service {}: layer media type {:?} unsupported (tar/tar+gzip only in alpha)",
                service.name, layer.media_type
            ));
        }
        .map_err(|e| format!("service {} unpack {}: {e}", service.name, layer.digest))?;
        if report.skipped_devices > 0 {
            notes.push(format!(
                "skipped {} device/FIFO entries",
                report.skipped_devices
            ));
        }
        if report.stripped_setuid > 0 {
            notes.push(format!(
                "stripped setuid/setgid on {} entries",
                report.stripped_setuid
            ));
        }
    }

    let mut resolved_volumes = Vec::new();
    for volume in &service.volumes {
        let source = resolve_volume_path(ctx, volume)?;
        if !source.exists() {
            fs::create_dir_all(&source)
                .map_err(|e| format!("create volume source {}: {e}", source.display()))?;
            #[cfg(unix)]
            if volume.kind == VolumeKind::Named {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&source, fs::Permissions::from_mode(0o700));
            }
            notes.push(format!(
                "created {} volume source {}",
                match volume.kind {
                    VolumeKind::Named => "named",
                    VolumeKind::Bind => "bind",
                },
                source.display()
            ));
        }
        let canonical = source
            .canonicalize()
            .map_err(|e| format!("volume source {}: {e}", source.display()))?;
        if volume.kind == VolumeKind::Named {
            // The canonical path must stay under the state
            // volumes root (symlink escape guard, second layer).
            let root = ctx
                .state_dir
                .join("volumes")
                .canonicalize()
                .map_err(|e| format!("named volume root: {e}"))?;
            if !canonical.starts_with(&root) {
                return Err(format!(
                    "named volume {} resolves outside {}: {}",
                    volume.source,
                    root.display(),
                    canonical.display()
                ));
            }
        }
        resolved_volumes.push(canonical.to_string_lossy().into_owned());
    }

    let (uid, gid) = current_ids();
    let mut subuid = sub_id_range("/etc/subuid", uid);
    let mut subgid = sub_id_range("/etc/subgid", gid);
    if uid != 0
        && (subuid.is_some() || subgid.is_some())
        && !(on_path("newuidmap") && on_path("newgidmap"))
    {
        // Range mapping is written by the setuid
        // newuidmap/newgidmap helpers (Pure ships its own Rust
        // pair, docs/pure-containers.md); this fallback is for
        // hosts/images where they are absent. Single-ID mapping
        // (container root = this user, no other ids) needs no
        // helper and runs busybox-class images; images needing
        // non-root file owners wait for the helpers.
        notes.push("newuidmap/newgidmap not found: single-ID rootless mapping".to_string());
        subuid = None;
        subgid = None;
    }
    // --cgroups-path none: omit linux.cgroupsPath entirely
    // (systemd-manager youki builds create the scope themselves;
    // our no-systemd build needs a delegated subtree path).
    // Default: Pure's delegated subtree when PID 1 created it
    // (/oxidation.slice/user-<uid>.slice, docs/pure-containers.md),
    // else the systemd user slice for dev hosts.
    let cgroups_path = match ctx.cgroups_path.as_deref() {
        Some("none") => None,
        Some(path) => Some(path.to_string()),
        None => (uid != 0).then(|| {
            default_cgroups_path(
                Path::new("/sys/fs/cgroup"),
                uid,
                &ctx.project,
                &service.name,
            )
        }),
    };
    if let Some(path) = &cgroups_path {
        // Pre-create the parent slice and enable controllers in
        // it, so the container leaf gets cpu/memory/pids files
        // even when the runtime only creates the leaf. Best
        // effort: a host where this is not writable still gets
        // the youki attempt and its own error.
        if let Some(parent) = Path::new("/sys/fs/cgroup")
            .join(path.trim_start_matches('/'))
            .parent()
            .map(Path::to_path_buf)
        {
            let _ = fs::create_dir_all(&parent);
            if let Ok(controllers) = fs::read_to_string(parent.join("cgroup.controllers")) {
                for controller in controllers.split_whitespace() {
                    if ["cpu", "memory", "pids", "io"].contains(&controller) {
                        let _ = fs::write(
                            parent.join("cgroup.subtree_control"),
                            format!("+{controller}\n"),
                        );
                    }
                }
            }
        }
    }
    if let Some(error) = limits_delegation_error(
        service,
        cgroups_path.as_deref(),
        Path::new("/sys/fs/cgroup"),
        uid,
    ) {
        return Err(error);
    }
    let cgroups_path_for_hint = cgroups_path.clone();
    let rootfs_abs = rootfs
        .canonicalize()
        .map_err(|e| format!("rootfs {}: {e}", rootfs.display()))?;
    // Generated DNS files + namespace paths when the project
    // network is up. Containers share the holder user namespace
    // (see SpecParams::user_path); range subuid mapping does not
    // apply in that mode.
    let (network_path, user_path, hosts_path, resolv_path, ip, ip6) = match net {
        Some(net) => {
            let zone = ctx.plan.dns_zone();
            let hosts = service_dir.join("hosts");
            let resolv = service_dir.join("resolv.conf");
            fs::write(&hosts, render_hosts(&zone))
                .map_err(|e| format!("write {}: {e}", hosts.display()))?;
            fs::write(&resolv, render_resolv_conf(&zone))
                .map_err(|e| format!("write {}: {e}", resolv.display()))?;
            let child_pid = net
                .child_pids
                .get(&service.name)
                .ok_or_else(|| format!("network daemon has no netns for {}", service.name))?;
            (
                Some(format!("/proc/{child_pid}/ns/net")),
                Some(format!("/proc/{}/ns/user", net.holder_pid)),
                Some(
                    hosts
                        .canonicalize()
                        .map_err(|e| format!("hosts {}: {e}", hosts.display()))?
                        .to_string_lossy()
                        .into_owned(),
                ),
                Some(
                    resolv
                        .canonicalize()
                        .map_err(|e| format!("resolv {}: {e}", resolv.display()))?
                        .to_string_lossy()
                        .into_owned(),
                ),
                ctx.plan.service_ip(&service.name),
                ctx.plan.service_ip6(&service.name),
            )
        }
        None => (None, None, None, None, None, None),
    };
    if user_path.is_some() && (subuid.is_some() || subgid.is_some()) {
        notes.push("shared holder user namespace (holder range-mapped by daemon)".to_string());
    }
    let spec = oci_spec(&SpecParams {
        project: &ctx.project,
        service,
        image: &image_config,
        rootfs: &rootfs_abs.to_string_lossy(),
        resolved_volumes: &resolved_volumes,
        uid,
        gid,
        subuid: if user_path.is_some() { None } else { subuid },
        subgid: if user_path.is_some() { None } else { subgid },
        cgroups_path,
        network_path,
        user_path,
        hosts_path,
        resolv_path,
        ip,
        ip6,
    })?;
    fs::write(bundle.join("config.json"), spec)
        .map_err(|e| format!("write spec {}: {e}", bundle.display()))?;
    fs::write(
        service_dir.join("meta"),
        format!(
            "image={}\nmanifest={}\nverified={}\n",
            stored.image, stored.manifest_digest, stored.verified
        ),
    )
    .map_err(|e| format!("write meta: {e}"))?;

    // Create with stdio captured to the service log, then start.
    let log = fs::File::create(service_dir.join("log")).map_err(|e| format!("create log: {e}"))?;
    let log_err = log.try_clone().map_err(|e| format!("clone log: {e}"))?;
    let no_pivot = needs_no_pivot(&rootfs);
    if no_pivot {
        notes.push(
            "rootfs on tmpfs/ramfs/rootfs: youki --no-pivot (pivot_root is EINVAL there)"
                .to_string(),
        );
    }
    let mut create_cmd = Command::new(&ctx.youki);
    crate::pin_root_child_path(&mut create_cmd);
    create_cmd
        .arg("--root")
        .arg(ctx.youki_root())
        .args(["create", "--bundle"])
        .arg(&bundle);
    if no_pivot {
        create_cmd.arg("--no-pivot");
    }
    let create = create_cmd
        .arg(&id)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .output()
        .map_err(|e| format!("run {} create: {e}", ctx.youki))?;
    if !create.status.success() {
        // youki diagnostics went to the service log (stdio is
        // captured there); surface its tail, not an empty string.
        let log_text = fs::read_to_string(service_dir.join("log")).unwrap_or_default();
        let tail: Vec<&str> = log_text.lines().rev().take(3).collect();
        let tail = tail.into_iter().rev().collect::<Vec<_>>().join(" | ");
        let hint = delegation_hint(&tail, cgroups_path_for_hint.as_deref(), uid)
            .map(|hint| format!("; {hint}"))
            .unwrap_or_default();
        return Err(format!(
            "service {}: youki create failed: {tail}{hint}",
            service.name
        ));
    }
    let (ok, text) = youki(ctx, &["start", &id])?;
    if !ok {
        let _ = youki(ctx, &["delete", "--force", &id]);
        return Err(format!(
            "service {}: youki start failed: {text}",
            service.name
        ));
    }

    let trust = if stored.verified {
        "cosign-verified at pull"
    } else {
        "WARNING: image was pulled unsigned (--allow-unsigned)"
    };
    let mut line = format!(
        "{}: running ({id}, {}, {trust})",
        service.name, stored.manifest_digest
    );
    if let Some(ip) = ip {
        line.push_str(&format!("; ip {ip} dns {}", service.name));
    }
    if let Some(ip6) = ip6 {
        line.push_str(&format!("; ip6 {ip6}"));
    }
    for port in &service.ports {
        if let Some(host) = port.host {
            line.push_str(&format!(
                "; published {}:{host}->{}/{}",
                match port.host_ip.as_deref() {
                    Some(ip) if ip.contains(':') => format!("[{ip}]"),
                    Some(ip) => ip.to_string(),
                    None => "0.0.0.0".to_string(),
                },
                port.container,
                port.protocol
            ));
        }
    }
    if let Some(limit) = service.mem_limit_bytes {
        line.push_str(&format!("; mem_limit {limit} bytes"));
    }
    if let Some(milli) = service.cpus_milli {
        line.push_str(&format!("; cpus {}.{:03}", milli / 1000, milli % 1000));
    }
    if let Some(limit) = service.pids_limit {
        line.push_str(&format!("; pids_limit {limit}"));
    }
    for note in notes {
        line.push_str(&format!("; {note}"));
    }
    Ok(line)
}

fn down(ctx: &Context, remove_volumes: bool) -> Result<String, String> {
    let mut order = ctx.compose.start_order()?;
    order.reverse();
    let mut out = Vec::new();
    for name in &order {
        let id = ctx.container_id(name);
        match container_status(ctx, name) {
            None => out.push(format!("{name}: not running")),
            Some(status) => {
                if status == "running" {
                    let _ = youki(ctx, &["kill", &id, "TERM"]);
                    // Give the init a moment, then force.
                    for _ in 0..50 {
                        if container_status(ctx, name).as_deref() != Some("running") {
                            break;
                        }
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                    if container_status(ctx, name).as_deref() == Some("running") {
                        let _ = youki(ctx, &["kill", &id, "KILL"]);
                    }
                }
                let (ok, text) = youki(ctx, &["delete", "--force", &id])?;
                if ok {
                    out.push(format!("{name}: stopped ({id})"));
                } else {
                    return Err(format!("service {name}: youki delete failed: {text}"));
                }
            }
        }
    }
    // Network daemon after containers: published ports and DNS
    // stop with the project. Named volumes persist unless
    // --volumes was given explicitly.
    match stop_network(ctx) {
        Ok(Some(note)) => out.push(note),
        Ok(None) => {}
        Err(error) => out.push(format!("WARNING: network teardown: {error}")),
    }
    if remove_volumes {
        for name in &ctx.compose.volumes {
            let path = ctx.state_dir.join("volumes").join(name);
            if let Ok(meta) = fs::symlink_metadata(&path) {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "named volume {name} at {} is a symlink; refusing to remove through it",
                        path.display()
                    ));
                }
                fs::remove_dir_all(&path)
                    .map_err(|e| format!("remove named volume {}: {e}", path.display()))?;
                out.push(format!("named volume {name}: removed"));
            } else {
                out.push(format!("named volume {name}: absent"));
            }
        }
    } else if !ctx.compose.volumes.is_empty() {
        out.push(format!(
            "named volumes kept: {} (down --volumes removes)",
            ctx.compose.volumes.join(", ")
        ));
    }
    Ok(out.join("\n"))
}

fn ps(ctx: &Context) -> String {
    let mut out = format!(
        "{:<20} {:<28} {:<10} {}\n",
        "SERVICE", "CONTAINER", "STATUS", "IMAGE / PORTS"
    );
    for service in &ctx.compose.services {
        let status = container_status(ctx, &service.name).unwrap_or_else(|| "absent".into());
        let ports: Vec<String> = service
            .ports
            .iter()
            .map(|p| match p.host {
                Some(host) => format!("{host}->{}/{}", p.container, p.protocol),
                None => format!("{}/{}", p.container, p.protocol),
            })
            .collect();
        out.push_str(&format!(
            "{:<20} {:<28} {:<10} {}{}\n",
            service.name,
            ctx.container_id(&service.name),
            status,
            service.image,
            if ports.is_empty() {
                String::new()
            } else {
                format!(" [{}]", ports.join(", "))
            }
        ));
    }
    out.trim_end().to_string()
}

// --- project network daemon ----------------------------------------------
//
// Process tree per project, spawned detached by `up`, stopped by
// `down`:
//   net-daemon (host netns): binds published host ports, proxies
//     each connection/datagram session over a unix socket to the
//     holder. Nothing else on the host can reach the bridge.
//   net-holder (new user+net ns): owns the bridge + gateway,
//     serves DNS on the gateway, accepts proxy requests and
//     connects to the declared container address/port only.
//   net-child per service (net ns inside holder userns): holds
//     the service netns open; the container joins it (and the
//     holder userns, the only userns a sibling container could
//     not join from -- measured EPERM with a sibling userns).
// The bridge has no external interface: egress and host-LAN
// access are impossible by construction. The holder applies
// the nft guard forward/input chains in its netns before
// reporting ready (oxidation_contain::guard); the DNAT
// rendering for a rootful host bridge lives in
// oxidation_contain::render_nft_guard_publish and is not
// applied, because compose has no host bridge to apply it to.

#[derive(Clone, Debug)]
struct PublishEntry {
    protocol: String,
    /// Host bind address; None = IPv4 wildcard. An IPv6 publish
    /// ([::1]:host:container) binds V6ONLY in the daemon and is
    /// proxied to the container's IPv4 project address -- the
    /// proxy is family-agnostic, unlike DNAT.
    host_ip: Option<IpAddr>,
    host_port: u16,
    service: String,
    container_ip: Ipv4Addr,
    container_port: u16,
}

#[derive(Clone, Debug)]
struct PlanFile {
    project: String,
    gateway: Ipv4Addr,
    prefix_len: u8,
    gateway6: Ipv6Addr,
    prefix6_len: u8,
    bridge: String,
    services: Vec<(String, Ipv4Addr, Ipv6Addr, String)>, // name, ip, ip6, veth
    publish: Vec<PublishEntry>,
}

impl PlanFile {
    fn zone(&self) -> DnsZone {
        DnsZone {
            project: self.project.clone(),
            gateway: self.gateway,
            gateway6: self.gateway6,
            services: self
                .services
                .iter()
                .map(|(name, ip, ip6, _)| (name.clone(), *ip, *ip6))
                .collect(),
        }
    }
    fn render(&self) -> String {
        let mut out = format!(
            "project={}\ngateway={}\nprefix={}\ngateway6={}\nprefix6={}\nbridge={}\n",
            self.project,
            self.gateway,
            self.prefix_len,
            self.gateway6,
            self.prefix6_len,
            self.bridge
        );
        for (name, ip, ip6, veth) in &self.services {
            out.push_str(&format!("service {name} {ip} {ip6} {veth}\n"));
        }
        for entry in &self.publish {
            out.push_str(&format!(
                "publish {} {} {} {} {} {}\n",
                entry.protocol,
                entry
                    .host_ip
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "-".into()),
                entry.host_port,
                entry.service,
                entry.container_ip,
                entry.container_port
            ));
        }
        out
    }
    fn parse(text: &str) -> Result<PlanFile, String> {
        let mut plan = PlanFile {
            project: String::new(),
            gateway: Ipv4Addr::UNSPECIFIED,
            prefix_len: 24,
            gateway6: oxidation_contain::compose::PROJECT_GATEWAY6,
            prefix6_len: oxidation_contain::compose::PROJECT_PREFIX6_LEN,
            bridge: "oxbr0".into(),
            services: Vec::new(),
            publish: Vec::new(),
        };
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["service", name, ip, ip6, veth] => plan.services.push((
                    name.to_string(),
                    ip.parse().map_err(|_| format!("plan: bad ip {ip}"))?,
                    ip6.parse().map_err(|_| format!("plan: bad ip6 {ip6}"))?,
                    veth.to_string(),
                )),
                // Pre-IPv6 plan files (daemon from an older oxctl):
                // derive the ULA from the IPv4 host part so `down`
                // and reuse checks still parse; the rendered plan
                // differs, so reuse is refused until `down`.
                ["service", name, ip, veth] => {
                    let ip: Ipv4Addr = ip.parse().map_err(|_| format!("plan: bad ip {ip}"))?;
                    plan.services.push((
                        name.to_string(),
                        ip,
                        oxidation_contain::compose::project_service_ip6(u16::from(ip.octets()[3])),
                        veth.to_string(),
                    ));
                }
                ["publish", proto, host_ip, host_port, service, container_ip, container_port] => {
                    plan.publish.push(PublishEntry {
                        protocol: proto.to_string(),
                        host_ip: if *host_ip == "-" {
                            None
                        } else {
                            Some(host_ip.parse().map_err(|_| "plan: bad host ip")?)
                        },
                        host_port: host_port.parse().map_err(|_| "plan: bad host port")?,
                        service: service.to_string(),
                        container_ip: container_ip.parse().map_err(|_| "plan: bad container ip")?,
                        container_port: container_port
                            .parse()
                            .map_err(|_| "plan: bad container port")?,
                    });
                }
                _ => {
                    if let Some((key, value)) = line.split_once('=') {
                        match key {
                            "project" => plan.project = value.to_string(),
                            "gateway" => {
                                plan.gateway = value.parse().map_err(|_| "plan: bad gateway")?
                            }
                            "prefix" => {
                                plan.prefix_len = value.parse().map_err(|_| "plan: bad prefix")?
                            }
                            "gateway6" => {
                                plan.gateway6 = value.parse().map_err(|_| "plan: bad gateway6")?
                            }
                            "prefix6" => {
                                plan.prefix6_len = value.parse().map_err(|_| "plan: bad prefix6")?
                            }
                            "bridge" => plan.bridge = value.to_string(),
                            _ => return Err(format!("plan: unknown key {key:?}")),
                        }
                    } else if !line.trim().is_empty() {
                        return Err(format!("plan: unparsable line {line:?}"));
                    }
                }
            }
        }
        if plan.project.is_empty() || plan.services.is_empty() {
            return Err("plan: missing project/services".into());
        }
        Ok(plan)
    }
}

fn plan_file_for(ctx: &Context) -> PlanFile {
    let mut publish = Vec::new();
    for service in &ctx.compose.services {
        for port in &service.ports {
            if let Some(host) = port.host {
                publish.push(PublishEntry {
                    protocol: port.protocol.clone(),
                    host_ip: port.host_ip.as_deref().and_then(|ip| ip.parse().ok()),
                    host_port: host,
                    service: service.name.clone(),
                    container_ip: ctx
                        .plan
                        .service_ip(&service.name)
                        .unwrap_or(Ipv4Addr::UNSPECIFIED),
                    container_port: port.container,
                });
            }
        }
    }
    PlanFile {
        project: ctx.project.clone(),
        gateway: ctx.plan.gateway,
        prefix_len: ctx.plan.prefix_len,
        gateway6: ctx.plan.gateway6,
        prefix6_len: ctx.plan.prefix6_len,
        bridge: ctx.plan.bridge.clone(),
        services: ctx
            .plan
            .services
            .iter()
            .map(|s| (s.service.clone(), s.ip, s.ip6, s.veth.clone()))
            .collect(),
        publish,
    }
}

struct NetInfo {
    holder_pid: u32,
    child_pids: HashMap<String, u32>,
    /// Guard table the holder reported applied before ready.
    /// `None` means a daemon from before guard application (or
    /// a tampered ready file); reuse must refuse it rather than
    /// silently claim enforcement.
    guard_table: Option<String>,
}

fn pid_alive(pid: u32) -> bool {
    pid != 0 && Path::new(&format!("/proc/{pid}")).exists()
}

fn read_pid_file(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn parse_ready(text: &str) -> Option<NetInfo> {
    let mut holder_pid = 0;
    let mut child_pids = HashMap::new();
    let mut guard_table = None;
    for line in text.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        match parts.as_slice() {
            ["holder", pid] => holder_pid = pid.parse().unwrap_or(0),
            ["service", name, pid] => {
                if let Ok(pid) = pid.parse() {
                    child_pids.insert(name.to_string(), pid);
                }
            }
            ["guard", "nft", table] => guard_table = Some(table.to_string()),
            _ => {}
        }
    }
    if holder_pid == 0 {
        return None;
    }
    Some(NetInfo {
        holder_pid,
        child_pids,
        guard_table,
    })
}

fn read_ready(state_dir: &Path) -> Option<NetInfo> {
    let text = fs::read_to_string(state_dir.join("network.ready")).ok()?;
    let info = parse_ready(&text)?;
    if !pid_alive(info.holder_pid) {
        return None;
    }
    Some(info)
}

/// Whether a running daemon may be reused for this plan: same
/// rendered plan, every service netns present, and the holder
/// reported the nft guard applied. A daemon without the guard
/// marker is never reused silently.
fn network_reusable(
    existing_plan: &str,
    rendered_plan: &str,
    info: &NetInfo,
    services: &[String],
) -> bool {
    existing_plan == rendered_plan
        && info.guard_table.as_deref() == Some(COMPOSE_GUARD_TABLE)
        && services
            .iter()
            .all(|name| info.child_pids.contains_key(name))
}

/// Start (or reuse) the project network daemon and wait until
/// the holder reports every service netns ready.
fn ensure_network(ctx: &Context) -> Result<NetInfo, String> {
    let plan = plan_file_for(ctx);
    let plan_path = ctx.state_dir.join("network.plan");
    let rendered = plan.render();
    let service_names: Vec<String> = ctx
        .plan
        .services
        .iter()
        .map(|s| s.service.clone())
        .collect();
    if let Some(info) = read_ready(&ctx.state_dir) {
        let existing = fs::read_to_string(&plan_path).unwrap_or_default();
        if network_reusable(&existing, &rendered, &info, &service_names) {
            return Ok(info);
        }
        return Err(
            "network daemon is running with a different plan or without the nft guard applied; run `oxctl compose down` first"
                .into(),
        );
    }
    // Stale files from a dead daemon.
    for name in [
        "network.ready",
        "network.pid",
        "network.sock",
        "network.guard.nft",
    ] {
        let _ = fs::remove_file(ctx.state_dir.join(name));
    }
    fs::write(&plan_path, &rendered).map_err(|e| format!("write {}: {e}", plan_path.display()))?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let log = fs::File::create(ctx.state_dir.join("network.log"))
        .map_err(|e| format!("create network log: {e}"))?;
    let log_err = log.try_clone().map_err(|e| format!("clone log: {e}"))?;
    let mut child = Command::new(&exe)
        .args(["compose", "net-daemon", "--state-dir"])
        .arg(&ctx.state_dir)
        .args(["--project", &ctx.project])
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|e| format!("spawn network daemon: {e}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut poll_attempt = 0u32;
    loop {
        if let Some(info) = read_ready(&ctx.state_dir) {
            if network_reusable(&rendered, &rendered, &info, &service_names) {
                return Ok(info);
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            let log_text =
                fs::read_to_string(ctx.state_dir.join("network.log")).unwrap_or_default();
            let tail: Vec<&str> = log_text.lines().rev().take(4).collect();
            return Err(format!(
                "network daemon exited ({status}): {}",
                tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
            ));
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            return Err("network daemon did not become ready in 15s (see network.log)".into());
        }
        // Adaptive backoff to the old flat 50ms poll, clamped to
        // the deadline (see poll_delay): the daemon usually
        // reports ready long before the first flat re-check.
        std::thread::sleep(
            crate::poll_delay(poll_attempt, std::time::Duration::from_millis(50))
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
}

fn stop_network(ctx: &Context) -> Result<Option<String>, String> {
    let daemon_pid = read_pid_file(&ctx.state_dir.join("network.pid"));
    let ready = read_ready(&ctx.state_dir);
    if daemon_pid.is_none() && ready.is_none() {
        return Ok(None);
    }
    // Kill holder first (bridge/DNS/proxy backend), then daemon
    // (published listeners). Children exit when their parent
    // (holder) dies; they also poll for it.
    let mut killed = Vec::new();
    if let Some(info) = &ready {
        kill_pid(info.holder_pid);
        killed.push(format!("holder {}", info.holder_pid));
    }
    if let Some(pid) = daemon_pid {
        if pid_alive(pid) {
            kill_pid(pid);
            killed.push(format!("daemon {pid}"));
        }
    }
    // Same 5s budget as the old 50 x 100ms flat poll, but a
    // holder/daemon that dies at once is noticed promptly
    // instead of a full poll later (see poll_delay).
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut poll_attempt = 0u32;
    loop {
        let holder_gone = ready.as_ref().is_none_or(|i| !pid_alive(i.holder_pid));
        let daemon_gone = daemon_pid.is_none_or(|pid| !pid_alive(pid));
        if (holder_gone && daemon_gone) || std::time::Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(
            crate::poll_delay(poll_attempt, std::time::Duration::from_millis(100))
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
    for name in [
        "network.ready",
        "network.pid",
        "network.sock",
        "network.plan",
        "network.guard.nft",
    ] {
        let _ = fs::remove_file(ctx.state_dir.join(name));
    }
    // The guard table lived in the holder netns; killing the
    // holder destroys that netns and the table with it. No
    // host-netns table was ever installed, so nothing remains
    // to remove there.
    let guard_note = match ready.as_ref().and_then(|i| i.guard_table.as_deref()) {
        Some(table) => format!("; nft guard inet {table} removed with holder netns"),
        None => String::new(),
    };
    Ok(Some(format!(
        "network: stopped ({}){guard_note}",
        killed.join(", ")
    )))
}

fn kill_pid(pid: u32) {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGTERM);
}

fn load_plan(state_dir: &Path) -> Result<PlanFile, String> {
    let text = fs::read_to_string(state_dir.join("network.plan"))
        .map_err(|e| format!("read network plan: {e}"))?;
    PlanFile::parse(&text)
}

/// Bind a published TCP port. IPv6 binds are V6ONLY: without
/// it, a [::] publish would silently also claim the IPv4
/// wildcard (bindv6only=0 default) and widen the publish beyond
/// what the compose file declared -- and a [::1] publish must
/// never answer on 127.0.0.1. nix safe wrappers + the safe
/// OwnedFd conversions keep this zero-unsafe.
fn bind_tcp_publish(addr: SocketAddr) -> std::io::Result<TcpListener> {
    match addr {
        SocketAddr::V4(_) => TcpListener::bind(addr),
        SocketAddr::V6(v6) => {
            use nix::sys::socket::{
                bind, listen, setsockopt, socket, sockopt, AddressFamily, Backlog, SockFlag,
                SockType, SockaddrIn6,
            };
            use std::os::fd::AsRawFd;
            let fd = socket(
                AddressFamily::Inet6,
                SockType::Stream,
                SockFlag::SOCK_CLOEXEC,
                None,
            )
            .map_err(std::io::Error::from)?;
            setsockopt(&fd, sockopt::Ipv6V6Only, &true).map_err(std::io::Error::from)?;
            // std TcpListener/UdpSocket set SO_REUSEADDR on Unix;
            // without it a down/up cycle hits EADDRINUSE from
            // TIME_WAIT on the published port (measured).
            setsockopt(&fd, sockopt::ReuseAddr, &true).map_err(std::io::Error::from)?;
            bind(fd.as_raw_fd(), &SockaddrIn6::from(v6)).map_err(std::io::Error::from)?;
            listen(&fd, Backlog::new(128).map_err(std::io::Error::from)?)
                .map_err(std::io::Error::from)?;
            Ok(TcpListener::from(fd))
        }
    }
}

/// UDP twin of `bind_tcp_publish` (same V6ONLY rule).
fn bind_udp_publish(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    match addr {
        SocketAddr::V4(_) => UdpSocket::bind(addr),
        SocketAddr::V6(v6) => {
            use nix::sys::socket::{
                bind, setsockopt, socket, sockopt, AddressFamily, SockFlag, SockType, SockaddrIn6,
            };
            use std::os::fd::AsRawFd;
            let fd = socket(
                AddressFamily::Inet6,
                SockType::Datagram,
                SockFlag::SOCK_CLOEXEC,
                None,
            )
            .map_err(std::io::Error::from)?;
            setsockopt(&fd, sockopt::Ipv6V6Only, &true).map_err(std::io::Error::from)?;
            // std TcpListener/UdpSocket set SO_REUSEADDR on Unix;
            // without it a down/up cycle hits EADDRINUSE from
            // TIME_WAIT on the published port (measured).
            setsockopt(&fd, sockopt::ReuseAddr, &true).map_err(std::io::Error::from)?;
            bind(fd.as_raw_fd(), &SockaddrIn6::from(v6)).map_err(std::io::Error::from)?;
            Ok(UdpSocket::from(fd))
        }
    }
}

/// Host-side daemon: published-port listeners + proxy to holder.
fn net_daemon(state_dir: &Path, _project: &str) -> Result<String, String> {
    let plan = load_plan(state_dir)?;
    // Bind publishes first: a host port conflict must fail the
    // whole up before any container starts.
    let mut tcp_listeners: Vec<(TcpListener, PublishEntry)> = Vec::new();
    let mut udp_sockets: Vec<(UdpSocket, PublishEntry)> = Vec::new();
    for entry in &plan.publish {
        let bind_ip = entry.host_ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let addr = SocketAddr::from((bind_ip, entry.host_port));
        match entry.protocol.as_str() {
            "tcp" => {
                let listener =
                    bind_tcp_publish(addr).map_err(|e| publish_bind_error(entry, bind_ip, &e))?;
                tcp_listeners.push((listener, entry.clone()));
            }
            "udp" => {
                let socket =
                    bind_udp_publish(addr).map_err(|e| publish_bind_error(entry, bind_ip, &e))?;
                udp_sockets.push((socket, entry.clone()));
            }
            other => return Err(format!("plan: publish protocol {other:?} unsupported")),
        }
    }
    fs::write(
        state_dir.join("network.pid"),
        format!("{}\n", std::process::id()),
    )
    .map_err(|e| format!("write network.pid: {e}"))?;

    // Spawn the holder (bridge/DNS/backend) as a child so its
    // death is observable and down can kill the tree by pid.
    // Clear the id-map handshake first so a stale mapped file
    // from a previous up cannot release this holder unmapped.
    for suffix in ["unshared", "mapped"] {
        let _ = fs::remove_file(state_dir.join(format!("net-holder.{suffix}")));
    }
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut holder = Command::new(&exe)
        .args(["compose", "net-holder", "--state-dir"])
        .arg(state_dir)
        .args(["--project", &plan.project])
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("spawn net-holder: {e}"))?;
    // Containers join the holder user namespace, so the map
    // written here is the container uid/gid map. Range-map it
    // through the setuid helpers (this daemon is outside the
    // holder userns, the only place newuidmap's caller checks
    // see the real admin ids) so containers get
    // 0->admin, 1->subordinate range instead of single-ID.
    // No helpers/ranges: tell the holder to self-write the
    // single-ID map, the previous behaviour.
    map_holder_ids(state_dir, holder.id(), &mut holder)?;

    let sock_path = state_dir.join("network.sock");
    for (listener, entry) in tcp_listeners {
        let sock_path = sock_path.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { continue };
                let sock_path = sock_path.clone();
                let entry = entry.clone();
                std::thread::spawn(move || proxy_tcp(stream, &sock_path, &entry));
            }
        });
    }
    for (socket, entry) in udp_sockets {
        let sock_path = sock_path.clone();
        std::thread::spawn(move || proxy_udp(socket, &sock_path, &entry));
    }

    // Park until the holder dies (down kills it) or we are
    // killed. A blocking wait notices the exit at once and
    // never wakes in between; the proxy threads above are
    // independent of this thread.
    match holder.wait() {
        Ok(status) => Err(format!("net-holder exited ({status})")),
        Err(e) => Err(format!("wait net-holder: {e}")),
    }
}

fn proxy_connect(sock_path: &Path, entry: &PublishEntry) -> Option<UnixStream> {
    let mut stream = UnixStream::connect(sock_path).ok()?;
    let header = format!(
        "{} {} {}\n",
        entry.protocol.to_ascii_uppercase(),
        entry.container_ip,
        entry.container_port
    );
    stream.write_all(header.as_bytes()).ok()?;
    Some(stream)
}

fn proxy_tcp(mut client: TcpStream, sock_path: &Path, entry: &PublishEntry) {
    let Some(mut backend) = proxy_connect(sock_path, entry) else {
        return;
    };
    let Ok(mut client_read) = client.try_clone() else {
        return;
    };
    let Ok(mut backend_write) = backend.try_clone() else {
        return;
    };
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client_read, &mut backend_write);
        let _ = backend_write.shutdown(std::net::Shutdown::Write);
    });
    let _ = std::io::copy(&mut backend, &mut client);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
}

/// UDP publish: one unix-stream session per client address,
/// datagrams framed as u16 length + payload in both directions.
/// Session cap is the guard against a client-address flood
/// exhausting the daemon.
fn proxy_udp(socket: UdpSocket, sock_path: &Path, entry: &PublishEntry) {
    let socket = Arc::new(socket);
    let sessions: Arc<Mutex<HashMap<SocketAddr, UnixStream>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let mut buffer = vec![0u8; 65536];
    loop {
        let Ok((len, client)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        let payload = buffer[..len].to_vec();
        let mut guard = sessions.lock().expect("udp sessions lock");
        if !guard.contains_key(&client) {
            if guard.len() >= 256 {
                continue;
            }
            let Some(backend) = proxy_connect(sock_path, entry) else {
                continue;
            };
            let Ok(mut reader) = backend.try_clone() else {
                continue;
            };
            guard.insert(client, backend);
            let socket_reply = Arc::clone(&socket);
            let sessions_reply = Arc::clone(&sessions);
            std::thread::spawn(move || {
                loop {
                    let mut header = [0u8; 2];
                    if reader.read_exact(&mut header).is_err() {
                        break;
                    }
                    let size = u16::from_be_bytes(header) as usize;
                    let mut data = vec![0u8; size];
                    if reader.read_exact(&mut data).is_err() {
                        break;
                    }
                    if socket_reply.send_to(&data, client).is_err() {
                        break;
                    }
                }
                sessions_reply
                    .lock()
                    .expect("udp sessions lock")
                    .remove(&client);
            });
        }
        if let Some(backend) = guard.get_mut(&client) {
            let frame_len = (payload.len() as u16).to_be_bytes();
            if backend.write_all(&frame_len).is_err() || backend.write_all(&payload).is_err() {
                guard.remove(&client);
            }
        }
    }
}

// --- holder + children ----------------------------------------------------

struct Netlink {
    fd: std::os::fd::OwnedFd,
    seq: u32,
}

impl Netlink {
    fn new() -> Result<Netlink, String> {
        use nix::sys::socket::{socket, AddressFamily, SockFlag, SockProtocol, SockType};
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::empty(),
            Some(SockProtocol::NetlinkRoute),
        )
        .map_err(|e| format!("netlink socket: {e}"))?;
        Ok(Netlink { fd, seq: 0 })
    }
    fn apply(&mut self, what: &str, message: Vec<u8>) -> Result<(), String> {
        use nix::sys::socket::{recv, send, MsgFlags};
        use std::os::fd::AsRawFd;
        send(self.fd.as_raw_fd(), &message, MsgFlags::empty())
            .map_err(|e| format!("{what}: netlink send: {e}"))?;
        let mut buffer = [0u8; 4096];
        let len = recv(self.fd.as_raw_fd(), &mut buffer, MsgFlags::empty())
            .map_err(|e| format!("{what}: netlink recv: {e}"))?;
        // Sequence was baked into the message by the caller via
        // next_seq; read it back for ACK matching.
        let seq = u32::from_ne_bytes([message[8], message[9], message[10], message[11]]);
        netlink::parse_ack(&buffer[..len], seq).map_err(|e| format!("{what}: {e}"))
    }
    fn next_seq(&mut self) -> u32 {
        self.seq += 1;
        self.seq
    }
}

impl Netlink {
    /// Interface index in the caller's netns via GETLINK
    /// (/sys/class/net would show the sysfs mount's netns).
    fn ifindex(&mut self, name: &str) -> Result<u32, String> {
        use nix::sys::socket::{recv, send, MsgFlags};
        use std::os::fd::AsRawFd;
        let seq = self.next_seq();
        let message = netlink::get_link(seq, name).map_err(|e| format!("ifindex {name}: {e}"))?;
        send(self.fd.as_raw_fd(), &message, MsgFlags::empty())
            .map_err(|e| format!("ifindex {name}: netlink send: {e}"))?;
        let mut buffer = vec![0u8; 8192];
        let len = recv(self.fd.as_raw_fd(), &mut buffer, MsgFlags::empty())
            .map_err(|e| format!("ifindex {name}: netlink recv: {e}"))?;
        netlink::parse_link_index(&buffer[..len], seq)
            .ok_or_else(|| format!("ifindex {name}: interface not found in this netns"))
    }
}

/// NLMSG_ERROR carries `-errno` in an `i32`. Negating it
/// directly overflows for `i32::MIN` (panic in debug, a
/// negative "errno" in release), so report the magnitude as
/// `u32` and clamp only the `io::Error` rendering, which
/// cannot represent 2147483648.
fn kernel_errno(error: i32) -> u32 {
    error.unsigned_abs()
}

fn kernel_os_error(error: i32) -> std::io::Error {
    std::io::Error::from_raw_os_error(error.checked_neg().unwrap_or(i32::MAX))
}

/// Send one nfnetlink batch and wait for the batch-end ACK.
/// Any NLMSG_ERROR with a nonzero errno fails the apply; the
/// kernel has already rolled the transaction back, so a
/// failure here means no guard table was installed.
fn send_nfnetlink_batch(bytes: &[u8]) -> Result<(), String> {
    use nix::sys::socket::{recv, send, AddressFamily, MsgFlags, SockFlag, SockProtocol, SockType};
    use std::os::fd::AsRawFd;
    let fd = nix::sys::socket::socket(
        AddressFamily::Netlink,
        SockType::Raw,
        SockFlag::SOCK_NONBLOCK | SockFlag::SOCK_CLOEXEC,
        Some(SockProtocol::NetlinkNetFilter),
    )
    .map_err(|e| format!("nfnetlink socket: {e}"))?;
    send(fd.as_raw_fd(), bytes, MsgFlags::empty()).map_err(|e| format!("nfnetlink send: {e}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut poll_attempt = 0u32;
    let mut buffer = [0u8; 8192];
    loop {
        match recv(fd.as_raw_fd(), &mut buffer, MsgFlags::empty()) {
            Ok(len) => {
                let mut offset = 0;
                while offset + 16 <= len {
                    let msg_len =
                        u32::from_ne_bytes(buffer[offset..offset + 4].try_into().unwrap()) as usize;
                    if msg_len < 16 || offset + msg_len > len {
                        break;
                    }
                    let kind = u16::from_ne_bytes([buffer[offset + 4], buffer[offset + 5]]);
                    if kind == 2 && msg_len >= 20 {
                        // NLMSG_ERROR; error 0 is the batch ACK.
                        let error = i32::from_ne_bytes(
                            buffer[offset + 16..offset + 20].try_into().unwrap(),
                        );
                        if error == 0 {
                            return Ok(());
                        }
                        return Err(format!(
                            "kernel rejected guard batch: {} (errno {})",
                            kernel_os_error(error),
                            kernel_errno(error)
                        ));
                    }
                    offset += (msg_len + 3) & !3;
                }
            }
            Err(nix::errno::Errno::EAGAIN) => {
                if std::time::Instant::now() >= deadline {
                    return Err("nfnetlink: timed out waiting for guard batch ACK".into());
                }
                // Adaptive backoff to the old flat 5ms poll,
                // clamped to the deadline (see poll_delay); the
                // guard crate's copy of this loop already does
                // this, this one was missed.
                std::thread::sleep(
                    crate::poll_delay(poll_attempt, std::time::Duration::from_millis(5))
                        .min(deadline.saturating_duration_since(std::time::Instant::now())),
                );
                poll_attempt = poll_attempt.saturating_add(1);
            }
            Err(e) => return Err(format!("nfnetlink recv: {e}")),
        }
    }
}

/// Apply the nft guard inside the holder netns (the caller is
/// the holder, after unshare). Fail-closed: any error aborts
/// holder startup, so `up` never reports a guarded network
/// that is not. The rendered ruleset is kept in the state dir
/// as the audit copy of what was applied. Default policy:
/// peer + gateway DNS/ICMP, no egress.
fn apply_guard(state_dir: &Path, plan: &PlanFile) -> Result<String, String> {
    let guard_plan = GuardApplyPlan::new(
        &plan.bridge,
        plan.gateway,
        plan.gateway6,
        NetworkGuard::default(),
    )
    .map_err(|e| format!("nft guard plan: {e}"))?;
    send_nfnetlink_batch(&guard_plan.encode_apply_batch()?).map_err(|e| {
        format!(
            "apply nft guard inet {} in holder netns: {e}",
            guard_plan.table()
        )
    })?;
    let audit = state_dir.join("network.guard.nft");
    fs::write(&audit, guard_plan.ruleset())
        .map_err(|e| format!("write {}: {e}", audit.display()))?;
    Ok(guard_plan.table().to_string())
}

fn wait_for(path: &Path, what: &str, timeout_secs: u64) -> Result<(), String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(timeout_secs);
    let mut poll_attempt = 0u32;
    while !path.exists() {
        if std::time::Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what} ({})", path.display()));
        }
        // Adaptive backoff to the old flat 20ms poll, clamped to
        // the deadline (see poll_delay): handshake files usually
        // appear long before the first flat re-check.
        std::thread::sleep(
            crate::poll_delay(poll_attempt, std::time::Duration::from_millis(20))
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
    Ok(())
}

fn park_until_parent_dies() {
    let parent = nix::unistd::getppid().as_raw();
    loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if nix::unistd::getppid().as_raw() != parent {
            std::process::exit(0);
        }
    }
}

/// Write the holder's uid/gid maps from the daemon (outside
/// the holder userns) and release it via the mapped file.
/// Range map (0->admin, 1->subordinate range) when the setuid
/// helpers and /etc/subuid+/etc/subgid ranges exist; that is
/// what makes container /proc/self/uid_map carry the
/// subordinate extent, since containers join this userns.
/// Otherwise "single": the holder self-writes 0->admin only.
/// A helper failure after one map landed is fatal (the holder
/// cannot self-write over a written map); a first-helper
/// failure falls back to single-ID.
fn map_holder_ids(
    state_dir: &Path,
    holder_pid: u32,
    holder: &mut std::process::Child,
) -> Result<(), String> {
    let unshared = state_dir.join("net-holder.unshared");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut poll_attempt = 0u32;
    while !unshared.exists() {
        if let Ok(Some(status)) = holder.try_wait() {
            return Err(format!("net-holder exited ({status}) before unshare"));
        }
        if std::time::Instant::now() >= deadline {
            return Err("timed out waiting for net-holder unshare".to_string());
        }
        std::thread::sleep(
            crate::poll_delay(poll_attempt, std::time::Duration::from_millis(20))
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
    let (uid, gid) = current_ids();
    let range = if uid != 0 && on_path("newuidmap") && on_path("newgidmap") {
        match (
            sub_id_range("/etc/subuid", uid),
            sub_id_range("/etc/subgid", gid),
        ) {
            (Some(u), Some(g)) => Some((u, g)),
            _ => None,
        }
    } else {
        None
    };
    let verdict = match range {
        Some(((u_start, u_count), (g_start, g_count))) => {
            let pid = holder_pid.to_string();
            let mut landed = false;
            let mut failed: Option<String> = None;
            for (helper, id, start, count) in [
                ("newuidmap", uid, u_start, u_count),
                ("newgidmap", gid, g_start, g_count),
            ] {
                let args = [
                    pid.as_str(),
                    "0",
                    &id.to_string(),
                    "1",
                    "1",
                    &start.to_string(),
                    &count.to_string(),
                ];
                match Command::new(helper)
                    .args(args)
                    .stdin(Stdio::null())
                    .output()
                {
                    Ok(out) if out.status.success() => landed = true,
                    Ok(out) => {
                        failed = Some(format!(
                            "{helper}: {}",
                            String::from_utf8_lossy(&out.stderr).trim()
                        ));
                        break;
                    }
                    Err(e) => {
                        failed = Some(format!("{helper}: {e}"));
                        break;
                    }
                }
            }
            match failed {
                None => "range",
                Some(e) if landed => {
                    let _ = holder.kill();
                    return Err(format!("holder id mapping half-landed: {e}"));
                }
                Some(e) => {
                    let _ = fs::write(state_dir.join("net-holder.map-error"), format!("{e}\n"));
                    "single"
                }
            }
        }
        None if uid == 0 => {
            // Rootful: identity-map the first 65536 ids directly
            // (root needs no setuid helpers). Single-ID 0->0
            // leaves gid 5 (tty) unmapped in the holder userns,
            // and container create then dies mounting devpts
            // with gid=5 (measured rootful on BITSoc,
            // 2026-12-25). Identity range is the rootful
            // semantic: container uid N is host uid N.
            for (file, what) in [("uid_map", "uid"), ("gid_map", "gid")] {
                fs::write(format!("/proc/{holder_pid}/{file}"), "0 0 65536\n")
                    .map_err(|e| format!("rootful holder {what}_map: {e}"))?;
            }
            "range"
        }
        None => "single",
    };
    fs::write(state_dir.join("net-holder.mapped"), format!("{verdict}\n"))
        .map_err(|e| format!("write net-holder.mapped: {e}"))
}

/// Holder: new user+net namespace, bridge, veths, DNS, proxy
/// backend. Runs as root inside its userns (mapped to the admin
/// user outside); the bridge has no external interface.
fn net_holder(state_dir: &Path, _project: &str) -> Result<String, String> {
    use nix::sched::{unshare, CloneFlags};
    let plan = load_plan(state_dir)?;
    let (uid, gid) = current_ids();
    unshare(CloneFlags::CLONE_NEWUSER | CloneFlags::CLONE_NEWNET).map_err(|e| {
        format!("unshare user+net namespace: {e} (unprivileged user namespaces disabled?)")
    })?;
    // Id mapping is the daemon's job (see map_holder_ids):
    // range mapping needs the setuid newuidmap/newgidmap
    // helpers called from outside this userns. Signal and
    // wait for its verdict before touching the network --
    // bridge/veth setup needs CAP_NET_ADMIN, which only
    // exists once uid 0 is mapped here.
    fs::write(state_dir.join("net-holder.unshared"), "unshared\n")
        .map_err(|e| format!("write net-holder.unshared: {e}"))?;
    let mapped_path = state_dir.join("net-holder.mapped");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let mut poll_attempt = 0u32;
    let verdict = loop {
        if let Ok(text) = fs::read_to_string(&mapped_path) {
            break text.trim().to_string();
        }
        if std::time::Instant::now() >= deadline {
            return Err("timed out waiting for daemon id mapping".to_string());
        }
        std::thread::sleep(
            crate::poll_delay(poll_attempt, std::time::Duration::from_millis(20))
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    };
    if verdict == "single" {
        // Single-ID fallback: holder root = admin user.
        // setgroups must be denied before gid_map is writable.
        fs::write("/proc/self/setgroups", "deny").map_err(|e| format!("setgroups deny: {e}"))?;
        fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"))
            .map_err(|e| format!("uid_map: {e}"))?;
        fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"))
            .map_err(|e| format!("gid_map: {e}"))?;
    } else if verdict != "range" {
        return Err(format!("daemon id mapping verdict {verdict:?}"));
    }
    // "range": daemon already wrote both maps via the helpers;
    // setgroups was never denied, so containers keep it.

    let mut nl = Netlink::new()?;
    let seq = nl.next_seq();
    nl.apply("create bridge", netlink::new_bridge(seq, &plan.bridge)?)?;
    let bridge_index = nl.ifindex(&plan.bridge)?;
    let seq = nl.next_seq();
    nl.apply(
        "gateway address",
        netlink::add_addr(seq, bridge_index, plan.gateway, plan.prefix_len)?,
    )?;
    let seq = nl.next_seq();
    nl.apply(
        "gateway IPv6 address",
        netlink::add_addr6(seq, bridge_index, plan.gateway6, plan.prefix6_len)?,
    )?;
    let lo = nl.ifindex("lo")?;
    let seq = nl.next_seq();
    nl.apply("loopback up", netlink::link_up(seq, lo))?;

    // nft guard in this netns, before any service netns or
    // container can send a packet: forward/input policy on the
    // bridge (peer + gateway DNS/ICMP, no egress, unsolicited
    // inbound dropped, established replies accepted for the
    // proxy backend). The holder owns this netns rootful and
    // rootless alike. Failure aborts startup (fail-closed);
    // there is no silent unguarded fallback.
    let guard_table = apply_guard(state_dir, &plan)?;

    // Spawn a netns holder child per service, then wire veths.
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let mut child_pids: Vec<(String, u32)> = Vec::new();
    for (name, _ip, _ip6, _veth) in &plan.services {
        for suffix in ["unshared", "ready"] {
            let _ = fs::remove_file(state_dir.join(format!("net-{name}.{suffix}")));
        }
        let child = Command::new(&exe)
            .args(["compose", "net-child", "--state-dir"])
            .arg(state_dir)
            .args(["--project", &plan.project, "--service", name])
            .stdin(Stdio::null())
            .spawn()
            .map_err(|e| format!("spawn net-child {name}: {e}"))?;
        child_pids.push((name.clone(), child.id()));
        // The child must have unshared its netns before the veth
        // peer is moved into it, or the peer lands here instead.
        wait_for(
            &state_dir.join(format!("net-{name}.unshared")),
            &format!("net-child {name} unshare"),
            10,
        )?;
    }
    for ((name, _ip, _ip6, veth), (_, child_pid)) in plan.services.iter().zip(&child_pids) {
        let seq = nl.next_seq();
        nl.apply(
            &format!("veth for {name}"),
            netlink::new_veth(seq, veth, "eth0", *child_pid)?,
        )?;
        let veth_index = nl.ifindex(veth)?;
        let seq = nl.next_seq();
        nl.apply(
            &format!("attach {veth} to bridge"),
            netlink::set_master_up(seq, veth_index, bridge_index)?,
        )?;
    }
    for (name, _, _, _) in &plan.services {
        wait_for(
            &state_dir.join(format!("net-{name}.ready")),
            &format!("net-child {name} configure eth0"),
            10,
        )?;
    }

    // DNS on both gateways: authoritative-only project zone,
    // A + AAAA answers, no upstream either family. Bind
    // synchronously and fail the holder if a bind is refused:
    // a silently dead DNS thread was masked by the containers'
    // /etc/hosts fallback under SELinux enforcing (measured
    // 2026-12-25, name_bind AVC on dns_port_t) while the proof
    // still passed on hosts answers.
    let zone = plan.zone();
    for gateway in [
        SocketAddr::from((plan.gateway, 53)),
        SocketAddr::from((plan.gateway6, 53)),
    ] {
        let udp = UdpSocket::bind(gateway).map_err(|e| format!("bind DNS udp {gateway}: {e}"))?;
        let tcp = TcpListener::bind(gateway).map_err(|e| format!("bind DNS tcp {gateway}: {e}"))?;
        let zone_udp = zone.clone();
        std::thread::spawn(move || dns_udp(udp, zone_udp));
        let zone_tcp = zone.clone();
        std::thread::spawn(move || dns_tcp(tcp, zone_tcp));
    }

    // Proxy backend: only declared publish targets are accepted.
    let sock_path = state_dir.join("network.sock");
    let _ = fs::remove_file(&sock_path);
    let listener =
        UnixListener::bind(&sock_path).map_err(|e| format!("bind {}: {e}", sock_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600));
    }
    let publish = plan.publish.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let publish = publish.clone();
            std::thread::spawn(move || proxy_backend(stream, &publish));
        }
    });

    let mut ready = format!("holder {}\nguard nft {guard_table}\n", std::process::id());
    for (name, pid) in &child_pids {
        ready.push_str(&format!("service {name} {pid}\n"));
    }
    fs::write(state_dir.join("network.ready"), ready)
        .map_err(|e| format!("write network.ready: {e}"))?;
    park_until_parent_dies();
    Ok(String::new())
}

/// Per-service netns holder: unshare net (same userns as the
/// holder), configure eth0 once the veth peer appears, hold the
/// namespace open for the container to join.
fn net_child(state_dir: &Path, service: &str) -> Result<String, String> {
    use nix::sched::{unshare, CloneFlags};
    let plan = load_plan(state_dir)?;
    let (_, ip, ip6, _) = plan
        .services
        .iter()
        .find(|(name, _, _, _)| name == service)
        .ok_or_else(|| format!("plan has no service {service:?}"))?
        .clone();
    unshare(CloneFlags::CLONE_NEWNET)
        .map_err(|e| format!("net-child {service} unshare net: {e}"))?;
    fs::write(state_dir.join(format!("net-{service}.unshared")), "1\n")
        .map_err(|e| format!("write unshared marker: {e}"))?;
    // Wait for the holder to move the veth peer in as eth0
    // (netlink query: sysfs would show the mount's netns).
    let mut nl = Netlink::new()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut poll_attempt = 0u32;
    while nl.ifindex("eth0").is_err() {
        if std::time::Instant::now() >= deadline {
            return Err(format!("net-child {service}: eth0 never appeared"));
        }
        std::thread::sleep(
            crate::poll_delay(poll_attempt, std::time::Duration::from_millis(20))
                .min(deadline.saturating_duration_since(std::time::Instant::now())),
        );
        poll_attempt = poll_attempt.saturating_add(1);
    }
    let eth0 = nl.ifindex("eth0")?;
    let seq = nl.next_seq();
    nl.apply(
        "service address",
        netlink::add_addr(seq, eth0, ip, plan.prefix_len)?,
    )?;
    let seq = nl.next_seq();
    nl.apply(
        "service IPv6 address",
        netlink::add_addr6(seq, eth0, ip6, plan.prefix6_len)?,
    )?;
    let seq = nl.next_seq();
    nl.apply("eth0 up", netlink::link_up(seq, eth0))?;
    let lo = nl.ifindex("lo")?;
    let seq = nl.next_seq();
    nl.apply("loopback up", netlink::link_up(seq, lo))?;
    let seq = nl.next_seq();
    nl.apply(
        "default route via gateway",
        netlink::add_default_route(seq, eth0, plan.gateway)?,
    )?;
    let seq = nl.next_seq();
    nl.apply(
        "IPv6 default route via gateway",
        netlink::add_default_route6(seq, eth0, plan.gateway6)?,
    )?;
    fs::write(state_dir.join(format!("net-{service}.ready")), "1\n")
        .map_err(|e| format!("write ready marker: {e}"))?;
    park_until_parent_dies();
    Ok(String::new())
}

fn dns_udp(socket: UdpSocket, zone: DnsZone) {
    let mut buffer = vec![0u8; 2048];
    loop {
        let Ok((len, client)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        if let Some(response) = answer_query(&zone, &buffer[..len]) {
            let _ = socket.send_to(&response, client);
        }
    }
}

fn dns_tcp(listener: TcpListener, zone: DnsZone) {
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let zone = zone.clone();
        std::thread::spawn(move || {
            let mut header = [0u8; 2];
            if stream.read_exact(&mut header).is_err() {
                return;
            }
            let size = u16::from_be_bytes(header) as usize;
            if size > 2048 {
                return;
            }
            let mut packet = vec![0u8; size];
            if stream.read_exact(&mut packet).is_err() {
                return;
            }
            if let Some(response) = answer_query(&zone, &packet) {
                let _ = stream.write_all(&(response.len() as u16).to_be_bytes());
                let _ = stream.write_all(&response);
            }
        });
    }
}

/// Holder side of a publish proxy: validate the requested target
/// against the declared publish list (the unix socket must never
/// become a general bridge SSRF), then splice bytes/datagrams.
fn proxy_backend(mut stream: UnixStream, publish: &[PublishEntry]) {
    // Header line, capped.
    let mut header = Vec::new();
    let mut byte = [0u8; 1];
    while header.len() < 128 {
        match stream.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => header.push(byte[0]),
            _ => return,
        }
    }
    let header = String::from_utf8_lossy(&header).into_owned();
    let parts: Vec<&str> = header.split_whitespace().collect();
    let [protocol, ip, port] = parts.as_slice() else {
        return;
    };
    let Ok(ip) = ip.parse::<Ipv4Addr>() else {
        return;
    };
    let Ok(port) = port.parse::<u16>() else {
        return;
    };
    let declared = publish.iter().any(|entry| {
        entry.protocol.eq_ignore_ascii_case(protocol)
            && entry.container_ip == ip
            && entry.container_port == port
    });
    if !declared {
        return;
    }
    match protocol.to_ascii_uppercase().as_str() {
        "TCP" => {
            let Ok(mut target) = TcpStream::connect_timeout(
                &SocketAddr::from((ip, port)),
                std::time::Duration::from_secs(5),
            ) else {
                return;
            };
            let Ok(mut stream_read) = stream.try_clone() else {
                return;
            };
            let Ok(mut target_write) = target.try_clone() else {
                return;
            };
            let up = std::thread::spawn(move || {
                let _ = std::io::copy(&mut stream_read, &mut target_write);
                let _ = target_write.shutdown(std::net::Shutdown::Write);
            });
            let _ = std::io::copy(&mut target, &mut stream);
            let _ = stream.shutdown(std::net::Shutdown::Write);
            let _ = up.join();
        }
        "UDP" => {
            let Ok(socket) = UdpSocket::bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0))) else {
                return;
            };
            if socket.connect(SocketAddr::from((ip, port))).is_err() {
                return;
            }
            let socket = Arc::new(socket);
            let Ok(mut stream_read) = stream.try_clone() else {
                return;
            };
            let socket_send = Arc::clone(&socket);
            let up = std::thread::spawn(move || loop {
                let mut header = [0u8; 2];
                if stream_read.read_exact(&mut header).is_err() {
                    break;
                }
                let size = u16::from_be_bytes(header) as usize;
                let mut data = vec![0u8; size];
                if stream_read.read_exact(&mut data).is_err() {
                    break;
                }
                if socket_send.send(&data).is_err() {
                    break;
                }
            });
            let _ = socket.set_read_timeout(Some(std::time::Duration::from_secs(30)));
            let mut buffer = vec![0u8; 65536];
            while let Ok(len) = socket.recv(&mut buffer) {
                if stream.write_all(&(len as u16).to_be_bytes()).is_err()
                    || stream.write_all(&buffer[..len]).is_err()
                {
                    break;
                }
            }
            let _ = stream.shutdown(std::net::Shutdown::Both);
            let _ = up.join();
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_for_notices_a_fast_handshake_file() {
        // The old flat 20ms poll held every handshake to ~20ms
        // even when the file appeared at once; the adaptive
        // backoff (shape pinned by poll_delay's test in main.rs)
        // must notice a 1ms file well inside one flat poll.
        // Median of 5 so a loaded CI host cannot flake it.
        let dir = std::env::temp_dir().join(format!("oxctl-wait-for-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut elapsed = Vec::new();
        for round in 0..5 {
            let path = dir.join(format!("ready-{round}"));
            let writer = path.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(1));
                fs::write(&writer, "1\n").unwrap();
            });
            let start = std::time::Instant::now();
            wait_for(&path, "test handshake", 10).unwrap();
            elapsed.push(start.elapsed());
        }
        elapsed.sort();
        assert!(
            elapsed[2] < std::time::Duration::from_millis(15),
            "median wait_for took {:?}",
            elapsed[2]
        );
        // An already-expired deadline still errors, never hangs.
        assert!(wait_for(&dir.join("never"), "test handshake", 0).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn youki_resolution_root_guards_env_and_default() {
        // Explicit --youki is the operator's choice, kept even as root.
        assert_eq!(
            resolve_youki(Some("/opt/youki".into()), None, true, None).unwrap(),
            "/opt/youki"
        );
        // OXCTL_YOUKI honoured unprivileged, ignored as root.
        assert_eq!(
            resolve_youki(None, Some("/tmp/evil/youki".into()), false, None).unwrap(),
            "/tmp/evil/youki"
        );
        assert_eq!(
            resolve_youki(
                None,
                Some("/tmp/evil/youki".into()),
                true,
                Some("/usr/bin/youki".into())
            )
            .unwrap(),
            "/usr/bin/youki"
        );
        // Root with no trusted candidate fails closed.
        assert!(resolve_youki(None, Some("/tmp/evil/youki".into()), true, None).is_err());
        // Unprivileged missing default keeps the bare name for the
        // spawn error, as before.
        assert_eq!(resolve_youki(None, None, false, None).unwrap(), "youki");
    }

    #[test]
    fn option_parsing_and_usage() {
        let args: Vec<String> = ["-f", "x.yaml", "up"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let options = parse_options(&args).unwrap();
        assert_eq!(options.action, "up");
        assert!(parse_options(&[]).is_err());
        assert!(parse_options(&["frobnicate".into()]).is_err());
        assert!(parse_options(&["up".into(), "down".into()]).is_err());
    }

    #[test]
    fn mount_fstype_picks_longest_prefix() {
        let mounts = "rootfs / ramfs rw 0 0\ntmpfs /run tmpfs rw 0 0\n/dev/sda1 /var ext4 rw 0 0\ntmpfs /var/home tmpfs rw 0 0\n";
        assert_eq!(
            mount_fstype(mounts, Path::new("/var/home/oxidation/proof")).as_deref(),
            Some("tmpfs")
        );
        assert_eq!(
            mount_fstype(mounts, Path::new("/var/lib/oxidation")).as_deref(),
            Some("ext4")
        );
        assert_eq!(
            mount_fstype(mounts, Path::new("/etc")).as_deref(),
            Some("ramfs")
        );
        assert_eq!(mount_fstype("", Path::new("/etc")), None);
    }

    #[test]
    fn default_cgroups_path_prefers_delegated_slice() {
        // Our own uid from /proc, like current_ids.
        let (uid, _) = current_ids();
        let root = std::env::temp_dir().join(format!("oxctl-cgroup-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        // No delegated slice: systemd user-session fallback.
        assert_eq!(
            default_cgroups_path(&root, uid, "proj", "web"),
            format!("/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/oxcompose-proj-web")
        );
        // Slice owned by someone else (uid+1 never matches us):
        // still the fallback, not a path that fails at create.
        let slice = root
            .join("oxidation.slice")
            .join(format!("user-{}.slice", uid + 1));
        fs::create_dir_all(&slice).unwrap();
        assert!(default_cgroups_path(&root, uid + 1, "proj", "web").starts_with("/user.slice/"));
        // Our delegated slice: containers go under it.
        fs::create_dir_all(
            root.join("oxidation.slice")
                .join(format!("user-{uid}.slice")),
        )
        .unwrap();
        assert_eq!(
            default_cgroups_path(&root, uid, "proj", "web"),
            format!("/oxidation.slice/user-{uid}.slice/app.slice/oxcompose-proj-web")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn down_volumes_flag_and_plan_roundtrip() {
        let args: Vec<String> = ["down", "--volumes"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let options = parse_options(&args).unwrap();
        assert_eq!(options.action, "down");
        assert!(options.down_volumes);
        let plan = PlanFile {
            project: "demo".into(),
            gateway: Ipv4Addr::new(10, 99, 77, 1),
            prefix_len: 24,
            gateway6: "fd10:9977::1".parse().unwrap(),
            prefix6_len: 64,
            bridge: "oxbr0".into(),
            services: vec![(
                "web".into(),
                Ipv4Addr::new(10, 99, 77, 2),
                "fd10:9977::2".parse().unwrap(),
                "veth0".into(),
            )],
            publish: vec![
                PublishEntry {
                    protocol: "tcp".into(),
                    host_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                    host_port: 18080,
                    service: "web".into(),
                    container_ip: Ipv4Addr::new(10, 99, 77, 2),
                    container_port: 8080,
                },
                PublishEntry {
                    protocol: "tcp".into(),
                    host_ip: Some("::1".parse().unwrap()),
                    host_port: 18081,
                    service: "web".into(),
                    container_ip: Ipv4Addr::new(10, 99, 77, 2),
                    container_port: 8080,
                },
            ],
        };
        let parsed = PlanFile::parse(&plan.render()).unwrap();
        assert_eq!(parsed.project, "demo");
        assert_eq!(parsed.gateway6, plan.gateway6);
        assert_eq!(parsed.services[0].2, plan.services[0].2);
        assert_eq!(parsed.publish[0].host_port, 18080);
        assert_eq!(parsed.publish[1].host_ip, Some("::1".parse().unwrap()));
        assert_eq!(parsed.zone().services.len(), 1);
        // Pre-IPv6 plan files still parse (derived ULA).
        let legacy = "project=demo\ngateway=10.99.77.1\nprefix=24\nbridge=oxbr0\nservice web 10.99.77.2 veth0\n";
        let parsed = PlanFile::parse(legacy).unwrap();
        assert_eq!(
            parsed.services[0].2,
            "fd10:9977::2".parse::<Ipv6Addr>().unwrap()
        );
    }

    #[test]
    fn ready_marker_gates_daemon_reuse_on_guard() {
        let services = vec!["web".to_string()];
        let guarded =
            parse_ready("holder 4242\nguard nft oxidation_compose_guard\nservice web 4243\n")
                .unwrap();
        assert_eq!(guarded.guard_table.as_deref(), Some(COMPOSE_GUARD_TABLE));
        assert!(network_reusable("plan", "plan", &guarded, &services));
        // A pre-guard daemon with the same plan is not reused:
        // claiming its network is guarded would be false.
        let unguarded = parse_ready("holder 4242\nservice web 4243\n").unwrap();
        assert!(!network_reusable("plan", "plan", &unguarded, &services));
        // Different plan or missing service netns also refuse.
        assert!(!network_reusable("old", "plan", &guarded, &services));
        assert!(!network_reusable(
            "plan",
            "plan",
            &guarded,
            &["cache".to_string()]
        ));
        assert!(parse_ready("service web 4243\n").is_none());
    }

    #[test]
    fn publish_bind_error_is_plain_english_with_recovery() {
        // Real conflict: bind once, bind again, format the error.
        let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        let entry = PublishEntry {
            protocol: "tcp".into(),
            host_ip: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            host_port: port,
            service: "web".into(),
            container_ip: Ipv4Addr::new(10, 99, 77, 2),
            container_port: 8080,
        };
        let error = bind_tcp_publish(SocketAddr::from((Ipv4Addr::LOCALHOST, port))).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
        let text = publish_bind_error(&entry, IpAddr::V4(Ipv4Addr::LOCALHOST), &error);
        assert!(text.contains(&format!("127.0.0.1:{port}/tcp")), "{text}");
        assert!(text.contains("service web"), "{text}");
        assert!(text.contains("already in use"), "{text}");
        assert!(text.contains("change the host port"), "{text}");
        // UDP + IPv6 wording carries the bind address too.
        let udp_entry = PublishEntry {
            protocol: "udp".into(),
            host_port: 5353,
            ..entry.clone()
        };
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let text = publish_bind_error(&udp_entry, "::1".parse().unwrap(), &denied);
        assert!(text.contains("[::1]:5353/udp"), "{text}");
        assert!(text.contains("1024"), "{text}");
    }

    #[test]
    fn limits_need_delegated_subtree_or_plain_error() {
        let (uid, _) = current_ids();
        let root = std::env::temp_dir().join(format!("oxctl-limits-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut service =
            parse_compose("services:\n  web:\n    image: busybox\n    mem_limit: 256m\n")
                .unwrap()
                .services
                .remove(0);
        let path = format!("/oxidation.slice/user-{uid}.slice/app.slice/oxcompose-p-web");
        // No delegated parent on disk: plain error naming the fix.
        if uid != 0 {
            let error = limits_delegation_error(&service, Some(&path), &root, uid).unwrap();
            assert!(error.contains("delegated cgroup subtree"), "{error}");
            assert!(
                error.contains("Refusing to start without the limits"),
                "{error}"
            );
            // Delegated parent present and ours: no error.
            fs::create_dir_all(
                root.join("oxidation.slice")
                    .join(format!("user-{uid}.slice"))
                    .join("app.slice"),
            )
            .unwrap();
            assert!(limits_delegation_error(&service, Some(&path), &root, uid).is_none());
        }
        // No limits declared: never blocks (previous behaviour).
        service.mem_limit_bytes = None;
        assert!(limits_delegation_error(&service, Some(&path), &root, uid).is_none());
        // --cgroups-path none (systemd-manager build): not ours to check.
        service.mem_limit_bytes = Some(256 * 1024 * 1024);
        assert!(limits_delegation_error(&service, None, &root, uid).is_none());
        let _ = fs::remove_dir_all(&root);
        // Hint only for delegation-shaped create failures.
        assert!(delegation_hint("cgroup.procs: Permission denied", Some(&path), uid).is_some());
        assert!(delegation_hint("exec format error", Some(&path), uid).is_none());
        assert!(delegation_hint("cgroup error", None, uid).is_none());
    }

    #[test]
    fn project_names_sanitised() {
        assert_eq!(sanitise_project("My Project!"), "my-project");
        assert_eq!(sanitise_project("..."), "oxidation");
    }

    #[test]
    fn kernel_errno_min_does_not_overflow() {
        assert_eq!(kernel_errno(-95), 95);
        assert_eq!(kernel_errno(i32::MIN), 2147483648);
        // Rendering must not panic/wrap either.
        let _ = kernel_os_error(i32::MIN);
        assert_eq!(kernel_os_error(-95).raw_os_error(), Some(95));
    }
}
