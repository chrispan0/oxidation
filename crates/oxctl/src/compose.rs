//! `oxctl compose` alpha subset: up/down/ps/config over
//! oxidation-contain (parse/plan/spec/unpack) + youki.
//!
//! Honest alpha limits, printed rather than hidden: port
//! publishing is parsed, validated and recorded but not yet
//! wired (rootless forward / rootful nft publish are follow-ups);
//! service-name DNS and the bridge network are not created yet,
//! containers get a private network namespace with no egress,
//! which matches the alpha no-egress default. Images must
//! already be in the store (`oxidation-contain-pull`); compose
//! never pulls silently and never runs an unsigned image it
//! cannot account for — the ref index records whether pull
//! verified it, and up prints that state.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use oxidation_contain::compose::{
    oci_spec, parse_compose, parse_image_config, ComposeFile, Service, SpecParams,
};
use oxidation_contain::pull::{load_stored_image, verify_stored_blob};
use oxidation_contain::unpack::{unpack_layer_gzip, unpack_tar, DevicePolicy, UnpackPolicy};

const USAGE: &str = "usage: oxctl compose [--file FILE] [--project NAME] [--state-dir DIR] \
[--store DIR] [--youki PATH] <up|down|ps|config>";

struct Options {
    file: Option<PathBuf>,
    project: Option<String>,
    state_dir: Option<PathBuf>,
    store: Option<PathBuf>,
    youki: Option<String>,
    cgroups_path: Option<String>,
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
            "up" | "down" | "ps" | "config" if options.action.is_empty() => {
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
    let youki = options
        .youki
        .clone()
        .or_else(|| std::env::var("OXCTL_YOUKI").ok())
        .unwrap_or_else(|| "youki".into());
    Ok(Context {
        compose,
        compose_dir,
        project,
        state_dir,
        store,
        youki,
        cgroups_path: options.cgroups_path.clone(),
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
    let ctx = load_context(&options)?;
    match options.action.as_str() {
        "config" => Ok(config(&ctx)),
        "up" => up(&ctx).map_err(|e| (e, 1)),
        "down" => down(&ctx).map_err(|e| (e, 1)),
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

fn config(ctx: &Context) -> String {
    let mut out = format!(
        "project: {}\nstate: {}\nstore: {}\nstart order: {}\n",
        ctx.project,
        ctx.state_dir.display(),
        ctx.store.display(),
        ctx.compose.start_order().unwrap_or_default().join(", ")
    );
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
        for port in &service.ports {
            out.push_str(&format!(
                "  port: {}:{}/{} (publish not wired in alpha)\n",
                port.host
                    .map(|h| h.to_string())
                    .unwrap_or_else(|| "-".into()),
                port.container,
                port.protocol
            ));
        }
        for volume in &service.volumes {
            out.push_str(&format!(
                "  volume: {} -> {}{}\n",
                resolve_volume(ctx, &volume.source).display(),
                volume.target,
                if volume.read_only { " (ro)" } else { "" }
            ));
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

fn on_path(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

fn sub_id_range(file: &str, uid: u32) -> Option<(u32, u32)> {
    // USER is not guaranteed (SSH exec, service context); fall
    // back to the passwd name for this uid.
    let user = std::env::var("USER")
        .ok()
        .filter(|u| !u.is_empty())
        .or_else(|| {
            fs::read_to_string("/etc/passwd").ok().and_then(|passwd| {
                passwd.lines().find_map(|line| {
                    let mut parts = line.split(':');
                    let name = parts.next()?;
                    let _passwd = parts.next()?;
                    let entry_uid: u32 = parts.next()?.parse().ok()?;
                    (entry_uid == uid).then(|| name.to_string())
                })
            })
        })
        .unwrap_or_default();
    let text = fs::read_to_string(file).ok()?;
    for line in text.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() == 3 && (parts[0] == user || parts[0] == uid.to_string()) {
            if let (Ok(start), Ok(count)) = (parts[1].parse(), parts[2].parse()) {
                return Some((start, count));
            }
        }
    }
    None
}

fn youki(ctx: &Context, args: &[&str]) -> Result<(bool, String), String> {
    let output = Command::new(&ctx.youki)
        .arg("--root")
        .arg(ctx.youki_root())
        .args(args)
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

fn up(ctx: &Context) -> Result<String, String> {
    let order = ctx.compose.start_order()?;
    fs::create_dir_all(&ctx.state_dir)
        .map_err(|e| format!("create {}: {e}", ctx.state_dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&ctx.state_dir, fs::Permissions::from_mode(0o700));
    }
    let mut out = Vec::new();
    for name in &order {
        let service = ctx.compose.service(name).expect("from start_order");
        out.push(up_service(ctx, service)?);
    }
    Ok(out.join("\n"))
}

fn up_service(ctx: &Context, service: &Service) -> Result<String, String> {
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
        let source = resolve_volume(ctx, &volume.source);
        if !source.exists() {
            fs::create_dir_all(&source)
                .map_err(|e| format!("create volume source {}: {e}", source.display()))?;
            notes.push(format!("created volume source {}", source.display()));
        }
        let canonical = source
            .canonicalize()
            .map_err(|e| format!("volume source {}: {e}", source.display()))?;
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
        // newuidmap/newgidmap helpers Pure ships
        // (docs/pure-containers.md); on a host without them,
        // single-ID mapping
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
    let delegated = format!("/sys/fs/cgroup/oxidation.slice/user-{uid}.slice");
    let cgroups_path = match ctx.cgroups_path.as_deref() {
        Some("none") => None,
        Some(path) => Some(path.to_string()),
        None if uid != 0 && Path::new(&delegated).is_dir() => Some(format!(
            "/oxidation.slice/user-{uid}.slice/app.slice/oxcompose-{}-{}",
            ctx.project, service.name
        )),
        None => (uid != 0).then(|| {
            format!(
                "/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/oxcompose-{}-{}",
                ctx.project, service.name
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
    let rootfs_abs = rootfs
        .canonicalize()
        .map_err(|e| format!("rootfs {}: {e}", rootfs.display()))?;
    let spec = oci_spec(&SpecParams {
        project: &ctx.project,
        service,
        image: &image_config,
        rootfs: &rootfs_abs.to_string_lossy(),
        resolved_volumes: &resolved_volumes,
        uid,
        gid,
        subuid,
        subgid,
        cgroups_path,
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
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .output()
        .map_err(|e| format!("run {} create: {e}", ctx.youki))?;
    if !create.status.success() {
        // youki diagnostics went to the service log (stdio is
        // captured there); surface its tail, not an empty string.
        let log_text = fs::read_to_string(service_dir.join("log")).unwrap_or_default();
        let tail: Vec<&str> = log_text.lines().rev().take(3).collect();
        return Err(format!(
            "service {}: youki create failed: {}",
            service.name,
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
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
    if !service.ports.is_empty() {
        line.push_str("; ports declared but publish not wired in alpha");
    }
    for note in notes {
        line.push_str(&format!("; {note}"));
    }
    Ok(line)
}

fn down(ctx: &Context) -> Result<String, String> {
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn project_names_sanitised() {
        assert_eq!(sanitise_project("My Project!"), "my-project");
        assert_eq!(sanitise_project("..."), "oxidation");
    }
}
