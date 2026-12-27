//! Oxidation Pure installer (TUI + scriptable).
//!
//! Replaces Anaconda on the Pure path. Partitions (pure-Rust GPT),
//! formats the ESP (pure-Rust FAT32 via fatfs) and ext4 root/var
//! partitions, installs the Rust UEFI bootloader + slot A kernel/
//! initramfs/rootfs, injects the admin public key + hostname into
//! the persistent var partition, and writes the initial A/B slot
//! state. No SSH host key is created here or baked into the rootfs:
//! first boot generates it on var (see `firstboot`). A rootfs that
//! contains a build-time host key is refused.
//!
//! Documented C exception (the only one on the install path):
//! ext4 formatting/population rootlessly uses `mke2fs -d`
//! (e2fsprogs). Boundaries, enforced by
//! tests/pure-c-exceptions.sh: it runs only in this installer /
//! image-builder on the build host, never in the installed
//! rootfs; it is invoked by fixed argv with no shell; its inputs
//! are a local directory and a validated label; and the installed
//! system neither ships nor needs e2fsprogs at runtime. There is
//! no mature pure-Rust ext4 formatter; options and revisit
//! triggers are in docs/pure-boot-update.md (own formatter,
//! erofs/squashfs root, fatfs-style crate). Everything else in
//! this binary is Rust, zero unsafe.
//!
//! VM-first: the target is a disk image file. Writing to a real block
//! device uses the same layout code but needs the installer's
//! privilege/destructive-action story (alpha gate, see docs); this
//! binary refuses non-regular-file targets.

use oxidation_pure::esp::{format_esp, open_esp_region, write_esp_file};
use oxidation_pure::firstboot::stage_var_identity;
use oxidation_pure::gpt::{GptLayout, SECTOR};
use oxidation_pure::slot::SlotState;
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Default)]
struct Args {
    interactive: bool,
    out: Option<PathBuf>,
    bootloader: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd_a: Option<PathBuf>,
    rootfs_a: Option<PathBuf>,
    size_mib: u64,
    esp_mib: u64,
    root_mib: u64,
    hostname: String,
    admin_user: String,
    ssh_key_file: Option<PathBuf>,
    console_password_file: Option<PathBuf>,
    update_pubkey: Option<String>,
    deterministic_guids: bool,
    shim: Option<PathBuf>,
    mokmanager: Option<PathBuf>,
    sb_cert: Option<PathBuf>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        size_mib: 4096,
        esp_mib: 512,
        root_mib: 1024,
        hostname: "oxidation".to_string(),
        admin_user: "oxidation".to_string(),
        ..Args::default()
    };
    let mut iter = std::env::args().skip(1);
    while let Some(arg) = iter.next() {
        let mut value = |name: &str| iter.next().ok_or_else(|| format!("{name} needs a value"));
        match arg.as_str() {
            "--interactive" => args.interactive = true,
            "--out" => args.out = Some(PathBuf::from(value("--out")?)),
            "--bootloader" => args.bootloader = Some(PathBuf::from(value("--bootloader")?)),
            "--kernel" => args.kernel = Some(PathBuf::from(value("--kernel")?)),
            "--initrd-a" => args.initrd_a = Some(PathBuf::from(value("--initrd-a")?)),
            "--rootfs-a" => args.rootfs_a = Some(PathBuf::from(value("--rootfs-a")?)),
            "--size-mib" => {
                let raw = value("--size-mib")?;
                args.size_mib = raw.parse().map_err(|_| {
                    format!("bad --size-mib value {raw:?}: expected a whole number of MiB")
                })?;
            }
            "--esp-mib" => {
                let raw = value("--esp-mib")?;
                args.esp_mib = raw.parse().map_err(|_| {
                    format!("bad --esp-mib value {raw:?}: expected a whole number of MiB")
                })?;
            }
            "--root-mib" => {
                let raw = value("--root-mib")?;
                args.root_mib = raw.parse().map_err(|_| {
                    format!("bad --root-mib value {raw:?}: expected a whole number of MiB")
                })?;
            }
            "--hostname" => args.hostname = value("--hostname")?,
            "--admin-user" => args.admin_user = value("--admin-user")?,
            "--deterministic-guids" => args.deterministic_guids = true,
            "--ssh-key-file" => args.ssh_key_file = Some(PathBuf::from(value("--ssh-key-file")?)),
            "--console-password-file" => {
                args.console_password_file = Some(PathBuf::from(value("--console-password-file")?))
            }
            "--update-pubkey" => args.update_pubkey = Some(value("--update-pubkey")?),
            "--shim" => args.shim = Some(PathBuf::from(value("--shim")?)),
            "--mokmanager" => args.mokmanager = Some(PathBuf::from(value("--mokmanager")?)),
            "--sb-cert" => args.sb_cert = Some(PathBuf::from(value("--sb-cert")?)),
            "--help" | "-h" => {
                println!(
                    "usage: oxidation-pure-install --out DISK.img --bootloader BOOTX64.EFI \
                     --kernel vmlinuz --initrd-a initrd.img --rootfs-a DIR \
                     [--size-mib N] [--esp-mib N] [--root-mib N] [--hostname NAME] \
                     [--admin-user NAME] [--ssh-key-file KEY.pub] \
                     [--console-password-file FILE] \
                     [--update-pubkey HEX] [--deterministic-guids] [--interactive] \
                     [--shim shimx64.efi --mokmanager mmx64.efi \
                      --sb-cert oxidation-sb.der]"
                );
                std::process::exit(0);
            }
            other => {
                return Err(format!(
                    "unknown argument {other}; run with --help for usage"
                ))
            }
        }
    }
    Ok(args)
}

/// One TUI answer. An empty line takes the default, but EOF is
/// not an empty line: closed stdin must not silently accept every
/// default and then report a misleading operator abort at the
/// INSTALL confirmation. Fail closed, naming the prompt.
fn prompt_from(
    input: &mut impl std::io::BufRead,
    label: &str,
    default: &str,
) -> Result<String, String> {
    print!("{label} [{default}]: ");
    std::io::stdout().flush().ok();
    let mut line = String::new();
    match input.read_line(&mut line) {
        Ok(0) => Err(format!(
            "input ended (EOF) at the '{label}' prompt; installation not started. \
             Re-run --interactive in a terminal, or pass the settings as flags \
             (see --help)"
        )),
        Ok(_) if line.trim().is_empty() => Ok(default.to_string()),
        Ok(_) => Ok(line.trim().to_string()),
        Err(e) => Err(format!("read answer at the '{label}' prompt: {e}")),
    }
}

fn prompt(label: &str, default: &str) -> Result<String, String> {
    prompt_from(&mut std::io::stdin().lock(), label, default)
}

fn tui(args: &mut Args) -> Result<(), String> {
    println!("Oxidation Pure installer");
    println!("Layout: ESP + root-a + root-b + var (A/B atomic updates, no bootc)");
    let out = prompt("Target disk image", "oxidation-pure.img")?;
    args.out = Some(PathBuf::from(out));
    let size = prompt("Disk size MiB", "4096")?;
    args.size_mib = size
        .parse()
        .map_err(|_| format!("bad disk size {size:?}: expected a whole number of MiB"))?;
    args.hostname = prompt("Hostname", "oxidation")?;
    let console_pw = prompt(
        "Console password file for admin (blank = console locked, SSH only)",
        "",
    )?;
    if !console_pw.is_empty() {
        args.console_password_file = Some(PathBuf::from(console_pw));
    }
    let key = prompt("SSH public key file (blank for none)", "")?;
    if !key.is_empty() {
        args.ssh_key_file = Some(PathBuf::from(key));
    }
    println!(
        "Will partition {} ({} MiB): ESP {} MiB, root-a/root-b {} MiB each, var = rest.",
        args.out.as_ref().unwrap().display(),
        args.size_mib,
        args.esp_mib,
        args.root_mib
    );
    let confirm = prompt("Type INSTALL to erase and install", "")?;
    if confirm != "INSTALL" {
        return Err("installation aborted: confirmation was not INSTALL in capitals".to_string());
    }
    Ok(())
}

fn copy_dir(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("create staging dir {}: {e}", dst.display()))?;
    for entry in
        std::fs::read_dir(src).map_err(|e| format!("read rootfs dir {}: {e}", src.display()))?
    {
        let entry =
            entry.map_err(|e| format!("read entry in rootfs dir {}: {e}", src.display()))?;
        let target = dst.join(entry.file_name());
        let file_type = entry
            .file_type()
            .map_err(|e| format!("stat rootfs entry {}: {e}", entry.path().display()))?;
        if file_type.is_symlink() {
            let link = std::fs::read_link(entry.path())
                .map_err(|e| format!("read symlink {}: {e}", entry.path().display()))?;
            std::os::unix::fs::symlink(&link, &target).map_err(|e| {
                format!(
                    "create symlink {} -> {}: {e}",
                    target.display(),
                    link.display()
                )
            })?;
        } else if file_type.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), &target).map_err(|e| {
                format!(
                    "copy rootfs file {} to {}: {e}",
                    entry.path().display(),
                    target.display()
                )
            })?;
        }
    }
    if let Ok(meta) = std::fs::metadata(src) {
        let _ = std::fs::set_permissions(dst, meta.permissions());
    }
    Ok(())
}

/// Refuse a rootfs carrying a build-time SSH host key or private key
/// material. Host identity is a first-boot product on var; a baked
/// key would make every install of the image share one identity.
fn refuse_baked_secrets(root: &Path) -> Result<(), String> {
    fn walk(dir: &Path) -> Result<(), String> {
        for entry in std::fs::read_dir(dir).map_err(|e| {
            format!(
                "scan staged rootfs dir {} for baked keys: {e}",
                dir.display()
            )
        })? {
            let entry = entry
                .map_err(|e| format!("scan entry in staged rootfs dir {}: {e}", dir.display()))?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry
                .file_type()
                .map_err(|e| format!("stat staged rootfs entry {}: {e}", path.display()))?
                .is_dir()
            {
                walk(&path)?;
            } else if matches!(
                name.as_str(),
                "host_key" | "ssh_host_ed25519_key" | "ssh_host_rsa_key" | "id_ed25519" | "id_rsa"
            ) {
                return Err(format!(
                    "rootfs contains build-time key material at {}; \
                     host keys are generated on first boot, refusing install",
                    path.display()
                ));
            }
        }
        Ok(())
    }
    walk(root)
}

fn valid_hostname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && !name.starts_with('-')
        && !name.ends_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

fn guid_seed(deterministic: bool) -> Result<[u8; 16], String> {
    if deterministic {
        // Reproducible proof images only; real installs get fresh
        // GUIDs so two disks never share partition identities.
        return Ok([0x4F; 16]);
    }
    let mut seed = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut seed))
        .map_err(|e| format!("read /dev/urandom for disk GUIDs: {e}"))?;
    Ok(seed)
}

/// Sparse-aware copy of a partition image into the disk image at offset.
fn write_region(disk: &Path, offset: u64, image: &Path) -> Result<(), String> {
    let mut src = std::fs::File::open(image)
        .map_err(|e| format!("open partition image {}: {e}", image.display()))?;
    let mut dst = std::fs::OpenOptions::new()
        .write(true)
        .open(disk)
        .map_err(|e| format!("open disk image {} for writing: {e}", disk.display()))?;
    dst.seek(SeekFrom::Start(offset)).map_err(|e| {
        format!(
            "seek to offset {offset} in disk image {}: {e}",
            disk.display()
        )
    })?;
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let read = src
            .read(&mut buf)
            .map_err(|e| format!("read partition image {}: {e}", image.display()))?;
        if read == 0 {
            break;
        }
        if buf[..read].iter().all(|b| *b == 0) {
            dst.seek(SeekFrom::Current(read as i64)).map_err(|e| {
                format!(
                    "seek in disk image {} while writing {}: {e}",
                    disk.display(),
                    image.display()
                )
            })?;
        } else {
            dst.write_all(&buf[..read]).map_err(|e| {
                format!(
                    "write partition image {} into disk image {}: {e}",
                    image.display(),
                    disk.display()
                )
            })?;
        }
    }
    dst.sync_all()
        .map_err(|e| format!("sync disk image {}: {e}", disk.display()))
}

/// Directories a root run may take `mke2fs` from, in order — the
/// same fixed list oxidation-fw uses (`/usr/sbin/mke2fs` is the
/// usual e2fsprogs location).
const TRUSTED_DIRS: [&str; 4] = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
const TRUSTED_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Pin the child's `PATH` to [`TRUSTED_PATH`] for a root run so
/// mke2fs's own helper lookups cannot resolve through an
/// inherited, possibly spoofed, search path. Unprivileged
/// build-host runs inherit `PATH` unchanged.
fn pin_child_path(command: &mut Command, root: bool) {
    if root {
        command.env("PATH", TRUSTED_PATH);
    }
}

/// Effective uid is root, from `/proc/self/status`; unreadable or
/// unparsable counts as root (fail closed).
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

/// The `mke2fs` executable to run. Root never resolves it through
/// the inherited `PATH` — a spoofed `PATH` could redirect a root
/// install/build run to an attacker binary — and takes the first
/// existing candidate in [`TRUSTED_DIRS`], failing closed when
/// none exists. Unprivileged build-host runs keep the plain
/// `PATH` lookup. `exists` is the filesystem seam for tests.
fn mke2fs_program(root: bool, exists: impl Fn(&Path) -> bool) -> Result<PathBuf, String> {
    if !root {
        return Ok(PathBuf::from("mke2fs"));
    }
    TRUSTED_DIRS
        .iter()
        .map(|dir| Path::new(dir).join("mke2fs"))
        .find(|candidate| exists(candidate))
        .ok_or_else(|| {
            format!(
                "mke2fs not found in trusted system directories ({}); \
                 refusing to resolve it from PATH as root",
                TRUSTED_DIRS.join(", ")
            )
        })
}

/// Format an ext4 partition image, optionally populated from a directory.
///
/// C EXCEPTION: mke2fs (e2fsprogs), build-host/installer only.
/// See module docs for the boundaries and
/// docs/pure-boot-update.md for the evaluated replacements.
/// Fixed argv, no shell, validated label: nothing operator- or
/// network-controlled reaches this command line.
fn make_ext4(
    path: &Path,
    size_bytes: u64,
    label: &str,
    populate: Option<&Path>,
) -> Result<(), String> {
    if label.is_empty()
        || label.len() > 16
        || !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return Err(format!("invalid ext4 label {label:?}"));
    }
    if let Some(dir) = populate {
        if !dir.is_dir() {
            return Err(format!("populate dir {} is not a directory", dir.display()));
        }
    }
    let file = std::fs::File::create(path)
        .map_err(|e| format!("create {label} partition image {}: {e}", path.display()))?;
    file.set_len(size_bytes).map_err(|e| {
        format!(
            "size {label} partition image {} to {size_bytes} bytes: {e}",
            path.display()
        )
    })?;
    drop(file);
    let root = euid_is_root();
    let mut cmd = Command::new(mke2fs_program(root, |candidate| candidate.is_file())?);
    pin_child_path(&mut cmd, root);
    cmd.args(["-q", "-t", "ext4", "-F", "-L", label]);
    if populate.is_some() {
        // Never copy host xattrs into the image: a build host with
        // SELinux labels staging files (e.g. virt_image_t), which
        // are unlabeled_t under the Pure policy and make the
        // installed root/var unusable under enforcing
        // (2026-12-25 alpha installed-disk proof). Pure labels
        // come from fs defaults + filename transitions + the
        // PID 1 relabel map, not from the build host.
        cmd.args(["-E", "no_copy_xattrs"]);
    }
    if let Some(dir) = populate {
        cmd.arg("-d").arg(dir);
    }
    cmd.arg(path);
    let status = cmd.status().map_err(|e| {
        format!(
            "run mke2fs (documented C exception, installer/build-host only;              install e2fsprogs on the build host): {e}"
        )
    })?;
    if !status.success() {
        return Err(format!(
            "mke2fs failed for {label} ({}); check free space on the staging \
             filesystem and that the rootfs fits the partition size",
            path.display()
        ));
    }
    Ok(())
}

/// EFI executables are PE images; refuse anything without the MZ
/// magic before it lands on the ESP. The installer previously
/// copied --bootloader bytes unchecked, so a wrong file (kernel,
/// text, truncated download) produced an unbootable disk with a
/// success message. This checks shape only, never signatures:
/// Secure Boot trust is shim/MokManager's job at boot time.
fn read_efi_image(label: &str, path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if bytes.len() < 64 || &bytes[..2] != b"MZ" {
        return Err(format!(
            "{label} {} is not an EFI PE image (no MZ magic, {} bytes); refusing install",
            path.display(),
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// Remove the staging tree without ever following a symlink into
/// deletion: if the staging path itself was swapped for a symlink
/// or a plain file, only that link/file is removed, never its
/// target. Symlinks inside the tree are unlinked by
/// `remove_dir_all`, not followed. A path that is already gone
/// counts as removed.
fn remove_staging_dir(path: &Path) -> std::io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        std::fs::remove_file(path)
    } else {
        std::fs::remove_dir_all(path)
    }
}

fn staging_cleanup_error(path: &Path, error: &std::io::Error) -> String {
    format!(
        "could not remove staging dir {}: {error}; it may hold a rootfs copy, \
         partition images and the staged console-password hash -- remove it \
         manually: rm -rf -- {:?}",
        path.display(),
        path
    )
}

/// Temporary staging directory, removed on every exit path.
///
/// The tree holds a full rootfs copy, the staged var identity
/// (admin keys, console-password hash) and the root-a/root-b/var
/// partition images, so leaving it behind on failure leaks
/// gigabytes into the shared temp dir. Creation is exclusive
/// (`create_dir`, never `create_dir_all`) under an unpredictable
/// name with mode 0700: a pre-created `oxpure-install-<pid>`
/// symlink or leftover from a crashed run with a reused pid can
/// neither redirect the staging writes nor merge stale files into
/// the image. Dropping the guard removes the tree; a removal
/// failure only warns (naming the path and the manual `rm`), so
/// it never masks the install error that triggered the cleanup.
/// A hard kill or power loss can still strand the directory --
/// the 0700 mode and unpredictable name bound that case.
struct StagingDir {
    path: PathBuf,
    armed: bool,
}

impl StagingDir {
    fn create() -> Result<Self, String> {
        Self::create_in(&std::env::temp_dir())
    }

    fn create_in(parent: &Path) -> Result<Self, String> {
        for _ in 0..16 {
            let mut suffix = [0u8; 8];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut suffix))
                .map_err(|e| format!("read /dev/urandom for staging dir name: {e}"))?;
            let path = parent.join(format!(
                "oxpure-install-{}-{:016x}",
                std::process::id(),
                u64::from_le_bytes(suffix)
            ));
            match std::fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {
                    // Pin the mode exactly; the create mode is
                    // still subject to the process umask.
                    let permissions = std::os::unix::fs::PermissionsExt::from_mode(0o700);
                    if let Err(e) = std::fs::set_permissions(&path, permissions) {
                        let _ = remove_staging_dir(&path);
                        return Err(format!(
                            "set permissions on staging dir {}: {e}",
                            path.display()
                        ));
                    }
                    return Ok(Self { path, armed: true });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(format!("create staging dir {}: {e}", path.display()));
                }
            }
        }
        Err(format!(
            "create staging dir in {}: could not find an unused name after 16 tries",
            parent.display()
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }

    /// Remove the tree now (success path) and report a failure
    /// instead of silently leaving gigabytes behind.
    fn cleanup(mut self) -> Result<(), String> {
        self.armed = false;
        remove_staging_dir(&self.path).map_err(|e| staging_cleanup_error(&self.path, &e))
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        if self.armed {
            if let Err(e) = remove_staging_dir(&self.path) {
                eprintln!(
                    "oxidation-pure-install: warning: {}",
                    staging_cleanup_error(&self.path, &e)
                );
            }
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let out = args.out.clone().ok_or("--out is required")?;
    let bootloader = args.bootloader.clone().ok_or("--bootloader is required")?;
    let kernel = args.kernel.clone().ok_or("--kernel is required")?;
    let initrd_a = args.initrd_a.clone().ok_or("--initrd-a is required")?;
    let rootfs_a = args.rootfs_a.clone().ok_or("--rootfs-a is required")?;

    // Validate everything before touching the output image, so a bad
    // key or missing payload cannot leave a half-installed disk.
    if !valid_hostname(&args.hostname) {
        return Err(format!("invalid hostname {:?}", args.hostname));
    }
    for (label, path) in [
        ("bootloader", &bootloader),
        ("kernel", &kernel),
        ("initrd-a", &initrd_a),
    ] {
        if !path.is_file() {
            return Err(format!("{label} {} is not a file", path.display()));
        }
    }
    // Secure Boot ESP layout (docs/pure-shim-exception.md): shim is
    // the fallback bootloader, MokManager sits beside it (shim only
    // looks in its own directory), and the signed oxidation-boot
    // takes the grubx64.efi name shim chainloads. All three or
    // none: shim without MokManager strands MOK enrollment, and a
    // cert without shim enrolls nothing.
    let secure_boot = match (&args.shim, &args.mokmanager, &args.sb_cert) {
        (None, None, None) => false,
        (Some(_), Some(_), Some(_)) => true,
        _ => {
            return Err(
                "--shim, --mokmanager and --sb-cert must be given together                  (Secure Boot ESP layout) or not at all"
                    .to_string(),
            )
        }
    };
    for (label, path) in [
        ("shim", &args.shim),
        ("mokmanager", &args.mokmanager),
        ("sb-cert", &args.sb_cert),
    ] {
        if let Some(path) = path {
            if !path.is_file() {
                return Err(format!("{label} {} is not a file", path.display()));
            }
        }
    }
    // Validate EFI payloads now, before the output image exists:
    // a bad bootloader must not leave a half-written disk behind.
    let bootloader_bytes = read_efi_image("bootloader", &bootloader)?;
    let shim_bytes = match &args.shim {
        Some(path) => Some(read_efi_image("shim", path)?),
        None => None,
    };
    let mokmanager_bytes = match &args.mokmanager {
        Some(path) => Some(read_efi_image("mokmanager", path)?),
        None => None,
    };
    let sb_cert_bytes = match &args.sb_cert {
        Some(path) => {
            let bytes =
                std::fs::read(path).map_err(|e| format!("read sb-cert {}: {e}", path.display()))?;
            if bytes.is_empty() || bytes[0] != 0x30 {
                return Err(format!(
                    "sb-cert {} is not a DER certificate (no ASN.1 SEQUENCE); refusing install",
                    path.display()
                ));
            }
            Some(bytes)
        }
        None => None,
    };
    if !rootfs_a.is_dir() {
        return Err(format!(
            "rootfs-a {} is not a directory",
            rootfs_a.display()
        ));
    }
    if out.exists() && !out.is_file() {
        return Err(format!(
            "refusing to overwrite {}: not a regular file \
             (block-device install is an alpha gate)",
            out.display()
        ));
    }
    let admin_keys_text = match &args.ssh_key_file {
        Some(key_file) => Some(
            std::fs::read_to_string(key_file)
                .map_err(|e| format!("read ssh key file {}: {e}", key_file.display()))?,
        ),
        None => None,
    };
    if let (Some(text), Some(key_file)) = (&admin_keys_text, &args.ssh_key_file) {
        oxidation_pure::firstboot::validate_authorized_keys(text)
            .map_err(|e| format!("ssh key file {}: {e}", key_file.display()))?;
    }
    // Console password: hashed here, only the Argon2id hash is
    // staged into var. Plaintext never touches the disk image.
    let console_shadow_text = match &args.console_password_file {
        Some(password_file) => {
            let password = std::fs::read_to_string(password_file).map_err(|e| {
                format!(
                    "read console password file {}: {e}",
                    password_file.display()
                )
            })?;
            let hash = oxidation_pure::firstboot::hash_console_password(
                password.trim_end_matches(['\r', '\n']),
            )
            .map_err(|e| format!("console password file {}: {e}", password_file.display()))?;
            Some(format!("{}:{hash}\nroot:!\n", args.admin_user))
        }
        None => None,
    };

    let total_bytes = args
        .size_mib
        .checked_mul(1024 * 1024)
        .ok_or("--size-mib too large")?;
    let seed = guid_seed(args.deterministic_guids)?;
    let layout = GptLayout::pure_layout(total_bytes, args.esp_mib, args.root_mib, &seed)
        .map_err(|e| format!("disk layout (--size-mib/--esp-mib/--root-mib): {e}"))?;
    for part in &layout.partitions {
        println!(
            "partition {}: {} MiB at LBA {}",
            part.name,
            part.size_bytes(SECTOR) / (1024 * 1024),
            part.first_lba
        );
    }

    // Stage rootfs with installer-injected identity. The guard
    // removes the staging tree on success and on every failure
    // return below; see StagingDir.
    let staging_guard = StagingDir::create()?;
    let staging = staging_guard.path();
    let staged_root = staging.join("root-a");
    copy_dir(&rootfs_a, &staged_root)?;
    refuse_baked_secrets(&staged_root)?;
    // Proof-bundle seeds must not become installed credentials:
    // identity on an installed disk comes from var only.
    for seed in [
        "etc/oxidation/admin-authorized-keys",
        "etc/oxidation/console-shadow.seed",
    ] {
        let seed_path = staged_root.join(seed);
        if seed_path.exists() {
            std::fs::remove_file(&seed_path)
                .map_err(|e| format!("remove proof seed {}: {e}", seed_path.display()))?;
            println!("stripped proof seed {seed} from installed root");
        }
    }
    let staged_etc = staged_root.join("etc/oxidation");
    std::fs::create_dir_all(&staged_etc)
        .map_err(|e| format!("create staged dir {}: {e}", staged_etc.display()))?;
    let staged_hostname = staged_root.join("etc/hostname");
    std::fs::write(&staged_hostname, format!("{}\n", args.hostname))
        .map_err(|e| format!("write staged hostname {}: {e}", staged_hostname.display()))?;
    let staged_install_conf = staged_etc.join("install.conf");
    std::fs::write(
        &staged_install_conf,
        format!(
            "admin_user={}\nhostname={}\nlayout=esp+root-a+root-b+var\n",
            args.admin_user, args.hostname
        ),
    )
    .map_err(|e| {
        format!(
            "write staged install.conf {}: {e}",
            staged_install_conf.display()
        )
    })?;
    if let Some(pubkey) = &args.update_pubkey {
        let staged_pub = staged_etc.join("update.pub");
        std::fs::write(&staged_pub, format!("{}\n", pubkey.trim()))
            .map_err(|e| format!("write staged update.pub {}: {e}", staged_pub.display()))?;
    }
    // Persistent identity: admin public key + hostname into var.
    // No host key here; first boot generates it on this partition.
    let staged_var = staging.join("var");
    let admin_key_count = stage_var_identity(
        &staged_var,
        &args.admin_user,
        &args.hostname,
        admin_keys_text.as_deref(),
        console_shadow_text.as_deref(),
    )
    .map_err(|e| format!("stage admin identity for var partition: {e}"))?;

    // Create disk image + GPT.
    {
        let file = std::fs::File::create(&out)
            .map_err(|e| format!("create disk image {}: {e}", out.display()))?;
        file.set_len(total_bytes).map_err(|e| {
            format!(
                "size disk image {} to {total_bytes} bytes (check free space): {e}",
                out.display()
            )
        })?;
    }
    {
        let mut disk = std::fs::OpenOptions::new()
            .write(true)
            .open(&out)
            .map_err(|e| format!("open disk image {} for writing: {e}", out.display()))?;
        disk.write_all(&layout.head_bytes(seed))
            .map_err(|e| format!("write GPT head to disk image {}: {e}", out.display()))?;
        let (tail_offset, tail) = layout.tail_bytes(seed);
        disk.seek(SeekFrom::Start(tail_offset))
            .map_err(|e| format!("seek to backup GPT in disk image {}: {e}", out.display()))?;
        disk.write_all(&tail)
            .map_err(|e| format!("write backup GPT to disk image {}: {e}", out.display()))?;
        disk.sync_all()
            .map_err(|e| format!("sync disk image {}: {e}", out.display()))?;
    }
    println!("GPT written (pure Rust)");

    // ESP: format + populate, pure Rust.
    let esp = &layout.partitions[0];
    format_esp(
        open_esp_region(&out, esp.offset_bytes(SECTOR), esp.size_bytes(SECTOR))
            .map_err(|e| format!("open ESP region in disk image {}: {e}", out.display()))?,
    )
    .map_err(|e| format!("format ESP (FAT32) in disk image {}: {e}", out.display()))?;
    let esp_write = |path: &str, bytes: &[u8]| -> Result<(), String> {
        write_esp_file(
            open_esp_region(&out, esp.offset_bytes(SECTOR), esp.size_bytes(SECTOR))
                .map_err(|e| format!("open ESP region in disk image {}: {e}", out.display()))?,
            path,
            bytes,
        )
        .map_err(|e| format!("write {path} to ESP in disk image {}: {e}", out.display()))
    };
    if secure_boot {
        esp_write(
            "EFI/BOOT/BOOTX64.EFI",
            shim_bytes.as_ref().expect("checked above"),
        )?;
        esp_write(
            "EFI/BOOT/mmx64.efi",
            mokmanager_bytes.as_ref().expect("checked above"),
        )?;
        // shim chainloads grubx64.efi from its own directory and
        // verifies it against db/MOK; this must be the signed
        // oxidation-boot. The installer cannot verify the
        // signature, so it says so instead of implying trust.
        esp_write("EFI/BOOT/grubx64.efi", &bootloader_bytes)?;
        // Public cert on the ESP so mokutil --import can reach it
        // from a rescue/installer OS before first Pure boot.
        esp_write(
            "EFI/oxidation/oxidation-sb.der",
            sb_cert_bytes.as_ref().expect("checked above"),
        )?;
        println!(
            "ESP Secure Boot layout: shim BOOTX64.EFI + mmx64.efi +              grubx64.efi (bootloader, signature not verified by installer) +              EFI/oxidation/oxidation-sb.der"
        );
    } else {
        esp_write("EFI/BOOT/BOOTX64.EFI", &bootloader_bytes)?;
    }
    esp_write(
        "EFI/oxidation/slot-a/vmlinuz",
        &std::fs::read(&kernel).map_err(|e| format!("read kernel {}: {e}", kernel.display()))?,
    )?;
    esp_write(
        "EFI/oxidation/slot-a/initrd.img",
        &std::fs::read(&initrd_a)
            .map_err(|e| format!("read initrd-a {}: {e}", initrd_a.display()))?,
    )?;
    esp_write(
        "EFI/oxidation/slot.conf",
        SlotState::default().render().as_bytes(),
    )?;
    println!("ESP formatted FAT32 and populated (pure Rust fatfs)");

    // Root A (populated), root B (empty ext4 awaiting first update),
    // var (ext4, admin identity; host key appears at first boot).
    // C exception: mke2fs (installer/build-host only).
    let root_a_img = staging.join("root-a.img");
    make_ext4(
        &root_a_img,
        layout.partitions[1].size_bytes(SECTOR),
        "root-a",
        Some(&staged_root),
    )?;
    write_region(&out, layout.partitions[1].offset_bytes(SECTOR), &root_a_img)?;
    let root_b_img = staging.join("root-b.img");
    make_ext4(
        &root_b_img,
        layout.partitions[2].size_bytes(SECTOR),
        "root-b",
        None,
    )?;
    write_region(&out, layout.partitions[2].offset_bytes(SECTOR), &root_b_img)?;
    let var_img = staging.join("var.img");
    make_ext4(
        &var_img,
        layout.partitions[3].size_bytes(SECTOR),
        "oxidation-var",
        Some(&staged_var),
    )?;
    write_region(&out, layout.partitions[3].offset_bytes(SECTOR), &var_img)?;
    println!("ext4 root-a/root-b/var written (C exception: mke2fs -d, installer only, see docs/pure-boot-update.md)");

    if let Err(e) = staging_guard.cleanup() {
        println!("WARNING: install succeeded but {e}");
    }
    println!(
        "OXIDATION_PURE_INSTALL_OK disk={} hostname={} slot=a admin_user={} \
         admin_keys={} host_key=firstboot console={} var=ext4 secure_boot={}",
        out.display(),
        args.hostname,
        args.admin_user,
        admin_key_count,
        if console_shadow_text.is_some() {
            "password"
        } else {
            "locked"
        },
        if secure_boot { "shim" } else { "none" }
    );
    if admin_key_count == 0 && console_shadow_text.is_none() {
        println!(
            "WARNING: no SSH key and no console password staged; first boot \
             needs an OXSEED/cidata seed volume or the console wizard, \
             otherwise it stays fail-closed with no network login"
        );
    } else if console_shadow_text.is_none() {
        println!(
            "WARNING: no --console-password-file; console login is locked \
             (SSH key only) until a shadow is staged on var"
        );
    }
    Ok(())
}

/// Every failure prints what went wrong plus one plain next step,
/// worded for the phase it failed in: argument/TUI failures wrote
/// nothing, while a failed install may have left an incomplete
/// `--out` image that must not be booted. State claims stay
/// measured -- a validation failure before the image is created
/// leaves any pre-existing `--out` untouched, hence "if created".
fn format_failure(error: &str, next_step: &str) -> String {
    format!("oxidation-pure-install: {error}\n  next step: {next_step}")
}

const PARSE_NEXT_STEP: &str =
    "nothing was written; fix the argument and re-run, or run with --help for usage";
const TUI_NEXT_STEP: &str = "nothing was written; re-run --interactive in a terminal when ready, \
                             or pass the settings as flags (see --help)";
const RUN_NEXT_STEP: &str = "the install did not finish; if the --out image was created it may \
                             be incomplete, so do not boot it -- fix the cause above and \
                             re-run (re-running with a regular-file --out overwrites it); \
                             the temporary staging dir is removed automatically, so paths \
                             inside it above no longer exist (a warning names it if \
                             removal failed)";

fn main() {
    let mut args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("{}", format_failure(&e, PARSE_NEXT_STEP));
            std::process::exit(2);
        }
    };
    if args.interactive {
        if let Err(e) = tui(&mut args) {
            eprintln!("{}", format_failure(&e, TUI_NEXT_STEP));
            std::process::exit(2);
        }
    }
    if let Err(e) = run(args) {
        eprintln!("{}", format_failure(&e, RUN_NEXT_STEP));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_resolves_mke2fs_from_trusted_dirs_only() {
        assert_eq!(
            mke2fs_program(true, |candidate| {
                candidate == Path::new("/usr/sbin/mke2fs")
            })
            .unwrap(),
            PathBuf::from("/usr/sbin/mke2fs")
        );
        // No trusted candidate as root: fail closed, never PATH.
        assert!(mke2fs_program(true, |_| false).is_err());
        // Unprivileged build host: plain PATH lookup, unchanged.
        assert_eq!(
            mke2fs_program(false, |_| false).unwrap(),
            PathBuf::from("mke2fs")
        );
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
    fn tui_prompt_eof_is_not_an_empty_line() {
        // Empty line takes the default; a value is trimmed.
        assert_eq!(
            prompt_from(&mut "\n".as_bytes(), "Hostname", "oxidation").unwrap(),
            "oxidation"
        );
        assert_eq!(
            prompt_from(&mut " node-01 \n".as_bytes(), "Hostname", "oxidation").unwrap(),
            "node-01"
        );
        // EOF fails closed and names the prompt, instead of
        // silently defaulting through to the INSTALL gate.
        let error =
            prompt_from(&mut "".as_bytes(), "Type INSTALL to erase and install", "").unwrap_err();
        assert!(error.contains("EOF"), "{error}");
        assert!(error.contains("INSTALL"), "{error}");
        assert!(error.contains("not started"), "{error}");
    }

    #[test]
    fn failure_wording_gives_a_phase_aware_next_step() {
        let parse = format_failure("unknown argument --bogus", PARSE_NEXT_STEP);
        assert!(parse.contains("nothing was written"), "{parse}");
        assert!(parse.contains("--help"), "{parse}");
        let tui = format_failure("installation aborted", TUI_NEXT_STEP);
        assert!(tui.contains("nothing was written"), "{tui}");
        let run = format_failure("create disk image /x.img: denied", RUN_NEXT_STEP);
        assert!(run.contains("did not finish"), "{run}");
        assert!(run.contains("do not boot"), "{run}");
        assert!(run.contains("re-run"), "{run}");
        assert!(run.contains("staging dir is removed"), "{run}");
        // No persistence/completion promise for the failed image.
        assert!(!run.contains("safe to boot"), "{run}");
    }

    #[test]
    fn staging_dir_is_private_unique_and_removed_on_drop() {
        use std::os::unix::fs::PermissionsExt as _;
        let parent = std::env::temp_dir();
        let first = StagingDir::create_in(&parent).unwrap();
        let second = StagingDir::create_in(&parent).unwrap();
        assert_ne!(first.path(), second.path(), "names must not collide");
        let name = first.path().file_name().unwrap().to_string_lossy();
        assert!(name.starts_with("oxpure-install-"), "{name}");
        // Unpredictable suffix beyond the pid, and owner-only: the
        // tree holds the staged console-password hash.
        assert!(name.len() > "oxpure-install-".len() + 16, "{name}");
        let mode = std::fs::metadata(first.path())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o700, "staging dir must be 0700");
        std::fs::write(first.path().join("root-a.img"), b"image").unwrap();
        let first_path = first.path().to_path_buf();
        drop(first);
        assert!(!first_path.exists(), "drop must remove the staging tree");
        assert!(second.path().exists(), "sibling staging dir untouched");
        let second_path = second.path().to_path_buf();
        second.cleanup().unwrap();
        assert!(
            !second_path.exists(),
            "cleanup must remove the staging tree"
        );
    }

    #[test]
    fn staging_cleanup_never_follows_symlinks() {
        let sandbox = StagingDir::create_in(&std::env::temp_dir()).unwrap();
        let victim = sandbox.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("keep.txt"), b"keep").unwrap();
        // Staging path swapped for a symlink: only the link goes.
        let link = sandbox.path().join("swapped");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        remove_staging_dir(&link).unwrap();
        assert!(!link.exists(), "the symlink itself is removed");
        assert_eq!(
            std::fs::read(victim.join("keep.txt")).unwrap(),
            b"keep",
            "symlink target must survive staging cleanup"
        );
        // Symlink inside a real staging tree: unlinked, not followed.
        let tree = sandbox.path().join("tree");
        std::fs::create_dir(&tree).unwrap();
        std::os::unix::fs::symlink(&victim, tree.join("escape")).unwrap();
        remove_staging_dir(&tree).unwrap();
        assert!(!tree.exists());
        assert!(victim.join("keep.txt").exists(), "nested target survives");
        // Already gone counts as removed.
        remove_staging_dir(&tree).unwrap();
    }

    #[test]
    fn staging_cleanup_failure_names_path_and_manual_removal() {
        let sandbox = StagingDir::create_in(&std::env::temp_dir()).unwrap();
        let blocker = sandbox.path().join("blocker");
        std::fs::write(&blocker, b"file").unwrap();
        // Parent is a plain file, so removal fails; the error must
        // name the exact path and how to remove it by hand rather
        // than masking whatever failure triggered the cleanup.
        let guard = StagingDir {
            path: blocker.join("staging"),
            armed: true,
        };
        let error = guard.cleanup().unwrap_err();
        assert!(error.contains("could not remove staging dir"), "{error}");
        assert!(error.contains("rm -rf"), "{error}");
        assert!(error.contains("staging"), "{error}");
    }
}
