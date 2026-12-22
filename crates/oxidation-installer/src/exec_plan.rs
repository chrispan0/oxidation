//! Dry-run execution plans. Command arguments and gates are inert data.

use std::fmt::Write as _;
use std::path::Path;

use crate::rules::sha256_hex;
use crate::safety::{self, DiskIdentity};
use crate::{partition_device, Answers};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Preflight,
    BackupVerify,
    Partition,
    Filesystem,
    Mount,
    Install,
    Bootloader,
    Verify,
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepCondition {
    Always,
    OnFailureBeforePointOfNoReturn,
    OnFailureAtOrAfterPointOfNoReturn,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStep {
    pub phase: Phase,
    pub description: String,
    pub argv: Vec<String>,
    pub destructive: bool,
    pub point_of_no_return: bool,
    pub condition: StepCondition,
    pub gate: Option<String>,
}

#[derive(Debug, Default)]
pub struct BackupEvidence {
    pub sha256: Option<String>,
    pub size_bytes: Option<u64>,
    pub verified_at_unix: Option<u64>,
    pub restore_tested: bool,
}

pub struct PreflightInput {
    pub uefi: bool,
    pub secure_boot_enabled: Option<bool>,
    pub tools_present: Vec<String>,
    pub image_ref: String,
}

#[derive(Debug)]
pub struct ExecutionPlan {
    pub steps: Vec<PlanStep>,
    pub device: String,
    pub serial: String,
    pub fingerprint: String,
    identity: DiskIdentity,
}

pub const REQUIRED_TOOLS: &[&str] = &[
    "sgdisk",
    "partprobe",
    "udevadm",
    "mkfs.vfat",
    "mkfs.ext4",
    "mkfs.xfs",
    "bootc",
    "efibootmgr",
    "blkid",
    "sha256sum",
    "mount",
    "umount",
    "sync",
];
const OTHER_ALLOWED_TOOLS: &[&str] = &["mount", "umount", "sync"];
const REPROBE: &str = "Re-probe serial/size/mounted/swap and abort on any unexpected change. Check device, partition count, running root and live media against the expected state for this step.";
const BACKUP_VERIFY: &str = "Verify backup image";
const TARGET: &str = "/mnt/oxidation-target";

pub fn verify_backup_evidence(ev: &BackupEvidence, now_unix: u64) -> Vec<String> {
    let mut blockers = Vec::new();
    if !ev
        .sha256
        .as_deref()
        .is_some_and(|hash| sha256_hex(hash) && hash.bytes().any(|b| b != b'0'))
    {
        blockers.push(
            "safety.backup_sha256: expected 64 hexadecimal digits and a nonzero digest".into(),
        );
    }
    if ev.size_bytes.unwrap_or(0) == 0 {
        blockers.push("safety.backup_size_bytes: expected a positive byte count".into());
    }
    match ev.verified_at_unix {
        None => blockers.push("safety.backup_verified_at: required (Unix seconds)".into()),
        Some(at) if at.saturating_sub(now_unix) > 300 => {
            blockers.push("safety.backup_verified_at: more than 300 seconds in the future".into())
        }
        Some(at) if now_unix.saturating_sub(at) > 30 * 24 * 60 * 60 => {
            blockers.push("safety.backup_verified_at: stale (older than 30 days)".into())
        }
        _ => {}
    }
    if !ev.restore_tested {
        blockers.push("safety.backup_restore_tested must be true".into());
    }
    blockers
}

pub fn evaluate_preflight(a: &Answers, input: &PreflightInput) -> Vec<String> {
    let mut blockers = Vec::new();
    if !input.uefi {
        blockers.push("preflight: UEFI boot is required".into());
    }
    if a.secure_boot && input.secure_boot_enabled != Some(true) {
        blockers.push("preflight: Secure Boot must be confirmed enabled".into());
    }
    for tool in REQUIRED_TOOLS {
        if !input.tools_present.iter().any(|present| present == tool) {
            blockers.push(format!(
                "preflight: required tool {tool} is missing from PATH"
            ));
        }
    }
    if input.image_ref != a.image {
        blockers.push("preflight: image ref does not match the answer file image.ref".into());
    }
    if !input
        .image_ref
        .split_once("@sha256:")
        .is_some_and(|(name, digest)| {
            !name.is_empty()
                && !name.contains('@')
                && !name.contains(char::is_whitespace)
                && sha256_hex(digest)
        })
    {
        blockers.push(
            "preflight: image.ref must be digest-pinned with @sha256: and 64 hexadecimal digits"
                .into(),
        );
    }
    blockers
}

impl PlanStep {
    fn check(phase: Phase, description: &str, gate: impl Into<String>) -> Self {
        let mut step = Self::command(phase, description, []);
        step.gate = Some(gate.into());
        step
    }

    fn command<const N: usize>(phase: Phase, description: &str, argv: [&str; N]) -> Self {
        Self {
            phase,
            description: description.into(),
            argv: argv.map(String::from).into(),
            destructive: false,
            point_of_no_return: false,
            condition: StepCondition::Always,
            gate: None,
        }
    }
}

fn add_destructive(steps: &mut Vec<PlanStep>, mut step: PlanStep) {
    let description = if step.phase == Phase::Rollback {
        "Only on failure before the point of no return: re-probe target"
    } else {
        "Re-probe target"
    };
    let mut gate = PlanStep::check(step.phase, description, REPROBE);
    gate.condition = step.condition;
    steps.push(gate);
    step.destructive = true;
    steps.push(step);
}

/// GPT capture filename bound to the target identity, so captures for
/// different disks never collide and a retry targets the same name the
/// create-exclusive gate protects.
pub fn gpt_backup_filename(serial: &str, size_bytes: u64) -> String {
    format!("oxidation-gpt-backup-{serial}-{size_bytes}.bin")
}

pub fn build_execution_plan(
    a: &Answers,
    id: &DiskIdentity,
    ev: &BackupEvidence,
    pre: &PreflightInput,
    now_unix: u64,
) -> Result<ExecutionPlan, Vec<String>> {
    use Phase::*;

    let report = safety::evaluate(a, id);
    let mut blockers = report.blockers;
    blockers.extend(verify_backup_evidence(ev, now_unix));
    blockers.extend(evaluate_preflight(a, pre));
    if !blockers.is_empty() {
        return Err(blockers);
    }

    let device = id.device.as_str();
    let [efi, boot, root] = [1, 2, 3].map(|n| partition_device(device, n));
    let backup = a
        .backup_location
        .as_deref()
        .expect("safety requires a backup location")
        .trim();
    // file:// URIs name a local path; treat them as local so device
    // confinement and checksum argv apply instead of an out-of-band gate.
    let backup_path = safety::local_backup_path(backup);
    let local = Path::new(backup_path).is_absolute();
    let mut steps = vec![
        PlanStep::check(
            Preflight,
            "Check firmware and tools",
            "Require UEFI, requested Secure Boot state, and the required PATH executables.",
        ),
        PlanStep::check(
            Preflight,
            "Check image pin",
            format!("Require digest-pinned image {}.", pre.image_ref),
        ),
    ];

    let expected = format!(
        "Match SHA-256 {} and size {} bytes to the recorded evidence. Require a recent verification and a tested restore.",
        ev.sha256.as_deref().expect("validated SHA-256"),
        ev.size_bytes.expect("validated backup size"),
    );
    let mut verify_backup = if local {
        PlanStep::command(
            BackupVerify,
            BACKUP_VERIFY,
            ["sha256sum", "--", backup_path],
        )
    } else {
        PlanStep::check(BackupVerify, BACKUP_VERIFY, "")
    };
    verify_backup.gate = Some(if local {
        expected
    } else {
        format!("Verify the backup URI {backup:?} out of band. {expected}")
    });
    steps.push(verify_backup);

    let gpt_backup = if local {
        let parent = Path::new(backup_path).parent().ok_or_else(|| {
            vec!["safety.backup_location: expected an absolute backup file path with a parent directory".into()]
        })?;
        let path = parent.join(gpt_backup_filename(
            id.serial.as_deref().unwrap_or_default(),
            id.size_bytes,
        ));
        if path == Path::new(backup_path) {
            return Err(vec![
                "safety.backup_location conflicts with the GPT backup filename".into(),
            ]);
        }
        let path = path.display().to_string();
        let mut capture = PlanStep::command(
            BackupVerify,
            "Capture GPT backup off the target disk",
            ["sgdisk", &format!("--backup={path}"), device],
        );
        capture.gate = Some("Create-exclusive: refuse if this GPT backup file already exists (a retry must not overwrite the original captured GPT), and confirm the destination is off-target.".into());
        steps.push(capture);
        Some(path)
    } else {
        steps.push(PlanStep::check(
            BackupVerify,
            "Capture GPT backup",
            "Arrange and verify an off-target GPT backup separately for the backup URI.",
        ));
        None
    };

    add_destructive(
        &mut steps,
        PlanStep::command(
            Partition,
            "Erase current partition tables",
            ["sgdisk", "--zap-all", device],
        ),
    );
    let mut create = PlanStep::command(
        Partition,
        "Create the EFI, boot and root partitions at the planned MiB offsets",
        ["sgdisk", "--set-alignment=1"],
    );
    for (index, (entry, (name, kind))) in report
        .partition_plan
        .iter()
        .zip([("EFI", "ef00"), ("boot", "8300"), ("root", "8300")])
        .enumerate()
    {
        let n = index + 1;
        create.argv.extend([
            format!("--new={n}:{}M:+{}M", entry.start_mib, entry.size_mib),
            format!("--typecode={n}:{kind}"),
            format!("--change-name={n}:{name}"),
        ]);
    }
    create.argv.push(device.into());
    add_destructive(&mut steps, create);
    steps.extend([
        PlanStep::command(
            Partition,
            "Refresh the kernel partition table",
            ["partprobe", device],
        ),
        PlanStep::command(
            Partition,
            "Wait for partition device nodes",
            ["udevadm", "settle"],
        ),
    ]);

    let mut format_efi = PlanStep::command(
        Filesystem,
        "Format the EFI filesystem",
        ["mkfs.vfat", "-F", "32", "-n", "EFI", &efi],
    );
    format_efi.point_of_no_return = true;
    add_destructive(&mut steps, format_efi);
    add_destructive(
        &mut steps,
        PlanStep::command(
            Filesystem,
            "Format the boot filesystem",
            ["mkfs.ext4", "-L", "boot", &boot],
        ),
    );
    add_destructive(
        &mut steps,
        PlanStep::command(
            Filesystem,
            "Format the root filesystem",
            ["mkfs.xfs", "-L", "root", &root],
        ),
    );

    steps.push(PlanStep::check(
        Mount,
        "Prepare root mount point",
        "Create and check /mnt/oxidation-target.",
    ));
    add_destructive(
        &mut steps,
        PlanStep::command(Mount, "Mount root", ["mount", &root, TARGET]),
    );
    steps.push(PlanStep::check(
        Mount,
        "Prepare boot mount point",
        "Create and check /mnt/oxidation-target/boot on the mounted root.",
    ));
    add_destructive(
        &mut steps,
        PlanStep::command(
            Mount,
            "Mount boot",
            ["mount", &boot, "/mnt/oxidation-target/boot"],
        ),
    );
    steps.push(PlanStep::check(
        Mount,
        "Prepare EFI mount point",
        "Create and check /mnt/oxidation-target/boot/efi on the mounted boot filesystem.",
    ));
    add_destructive(
        &mut steps,
        PlanStep::command(
            Mount,
            "Mount EFI",
            ["mount", &efi, "/mnt/oxidation-target/boot/efi"],
        ),
    );

    add_destructive(
        &mut steps,
        PlanStep::command(
            Install,
            "Install the pinned image (flags unverified against real bootc)",
            [
                "bootc",
                "install",
                "to-filesystem",
                "--root-mount-point",
                TARGET,
                &format!("docker://{}", pre.image_ref),
            ],
        ),
    );
    steps.extend([
        PlanStep::command(
            Bootloader,
            "Inspect EFI boot entries (read-only)",
            ["efibootmgr", "-v"],
        ),
        PlanStep::command(
            Verify,
            "Inspect partition filesystem metadata",
            ["blkid", &efi, &boot, &root],
        ),
        PlanStep::command(Verify, "Flush pending filesystem writes", ["sync"]),
    ]);

    let restore_gpt = "Only on failure before the point of no return: restore captured GPT";
    let mut gpt_step = if let Some(path) = gpt_backup {
        PlanStep::command(
            Rollback,
            restore_gpt,
            ["sgdisk", &format!("--load-backup={path}"), device],
        )
    } else {
        PlanStep::check(
            Rollback,
            restore_gpt,
            "Retrieve and validate the separately captured GPT backup before restoring it.",
        )
    };
    gpt_step.condition = StepCondition::OnFailureBeforePointOfNoReturn;
    add_destructive(&mut steps, gpt_step);
    let mut image_step = PlanStep::check(
        Rollback,
        "Only on failure at or after the point of no return: restore backup image",
        "Use rescue media, verify the backup image again, and follow the recorded rollback plan.",
    );
    image_step.condition = StepCondition::OnFailureAtOrAfterPointOfNoReturn;
    add_destructive(&mut steps, image_step);

    let mut plan = ExecutionPlan {
        steps,
        device: id.device.clone(),
        serial: id.serial.clone().expect("safety requires a probed serial"),
        fingerprint: String::new(),
        identity: id.clone(),
    };
    plan.fingerprint = plan.compute_fingerprint();
    let blockers = validate_execution_plan(&plan, id);
    if blockers.is_empty() {
        Ok(plan)
    } else {
        Err(blockers)
    }
}

pub fn check_identity_unchanged(before: &DiskIdentity, after: &DiskIdentity) -> Vec<String> {
    [
        (before.device != after.device, "target device changed"),
        (before.serial != after.serial, "target serial changed"),
        (before.size_bytes != after.size_bytes, "target size changed"),
        (
            before.logical_block_size != after.logical_block_size,
            "target logical block size changed",
        ),
        (before.model != after.model, "target model changed"),
        (
            before.removable != after.removable,
            "target removable flag changed",
        ),
        (!after.mounted.is_empty(), "target has mounted filesystems"),
        (after.hosts_running_root, "target hosts the running root"),
        (after.hosts_live_media, "target hosts live media"),
        (after.active_swap, "target has active swap"),
        (
            before.existing_partitions != after.existing_partitions,
            "target partition count changed",
        ),
    ]
    .into_iter()
    .filter(|(failed, _)| *failed)
    .map(|(_, blocker)| blocker.into())
    .collect()
}

pub fn validate_execution_plan(plan: &ExecutionPlan, id: &DiskIdentity) -> Vec<String> {
    let mut blockers = check_identity_unchanged(&plan.identity, id);
    if plan.device != id.device || Some(plan.serial.as_str()) != id.serial.as_deref() {
        blockers.push("plan target does not match the probed disk".into());
    }
    if !plan.verify_fingerprint() {
        blockers.push("execution plan fingerprint mismatch".into());
    }
    let partitions = [1, 2, 3].map(|n| partition_device(&id.device, n));
    // Destructiveness is derived from argv, never trusted from the flag.
    let argv_destructive = |step: &PlanStep| match step.argv.first().map(String::as_str) {
        Some("mkfs.vfat" | "mkfs.ext4" | "mkfs.xfs" | "bootc" | "mount" | "umount") => true,
        Some("sgdisk") => !step
            .argv
            .get(1)
            .is_some_and(|arg| arg.starts_with("--backup=")),
        _ => false,
    };
    let first_format = plan.steps.iter().position(|step| {
        matches!(
            step.argv.first().map(String::as_str),
            Some("mkfs.vfat" | "mkfs.ext4" | "mkfs.xfs")
        )
    });
    let mut gpt_captured = false;
    let mut previous = None;
    let mut backup_verified = false;
    let mut points_of_no_return = 0;
    for (index, step) in plan.steps.iter().enumerate() {
        let number = index + 1;
        if let Some(program) = step.argv.first() {
            if !REQUIRED_TOOLS.contains(&program.as_str())
                && !OTHER_ALLOWED_TOOLS.contains(&program.as_str())
            {
                blockers.push(format!(
                    "step {number}: program {program:?} is not allowlisted"
                ));
            }
        }
        // Allowlisted program is not enough: pin each program's argv
        // shape so a read-only tool cannot be turned destructive by
        // flags (efibootmgr -B, blkid -w, mkfs on a regular file...).
        if let Some(program) = step.argv.first().map(String::as_str) {
            let args = &step.argv[1..];
            let last = args.last().map(String::as_str);
            let shape_ok = match program {
                "efibootmgr" => args == ["-v"],
                "udevadm" => args == ["settle"],
                "sync" => args.is_empty(),
                "partprobe" => args == [id.device.as_str()],
                "blkid" => {
                    !args.is_empty()
                        && args
                            .iter()
                            .all(|arg| partitions.iter().any(|part| part == arg))
                }
                "mkfs.vfat" => args == ["-F", "32", "-n", "EFI", partitions[0].as_str()],
                "mkfs.ext4" => args == ["-L", "boot", partitions[1].as_str()],
                "mkfs.xfs" => args == ["-L", "root", partitions[2].as_str()],
                "sgdisk" => {
                    last == Some(id.device.as_str())
                        && (args.len() == 2
                            && (args[0] == "--zap-all"
                                || args[0].starts_with("--backup=")
                                || (args[0].starts_with("--load-backup=")
                                    && step.phase == Phase::Rollback))
                            || args.len() == 11
                                && args[0] == "--set-alignment=1"
                                && args[1..10].iter().all(|arg| {
                                    arg.starts_with("--new=")
                                        || arg.starts_with("--typecode=")
                                        || arg.starts_with("--change-name=")
                                }))
                }
                "mount" => {
                    args.len() == 2
                        && partitions.iter().any(|part| part == &args[0])
                        && (args[1] == TARGET || args[1].starts_with(&format!("{TARGET}/")))
                }
                "umount" => {
                    args.len() == 1
                        && (args[0] == TARGET || args[0].starts_with(&format!("{TARGET}/")))
                }
                "bootc" => {
                    args.len() == 5
                        && args[0] == "install"
                        && args[1] == "to-filesystem"
                        && args[2] == "--root-mount-point"
                        && args[3] == TARGET
                        && args[4].starts_with("docker://")
                        && args[4].contains("@sha256:")
                }
                "sha256sum" => args.len() == 2 && args[0] == "--" && args[1].starts_with('/'),
                _ => true,
            };
            if !shape_ok {
                blockers.push(format!(
                    "step {number}: {program} argv shape is not the pinned dry-run form"
                ));
            }
        }
        for token in &step.argv {
            if token.chars().any(char::is_control)
                || token.contains([';', '|', '&', '$', '`', '>', '<'])
            {
                blockers.push(format!("step {number}: unsafe argv token {token:?}"));
            }
            // Any embedded /dev/ path (bare, --opt=/dev/x, key=/dev/x,
            // docker:///dev/x) must be exactly the target or a partition.
            if let Some(at) = token.find("/dev/") {
                let path = &token[at..];
                if path != id.device && !partitions.iter().any(|part| part == path) {
                    blockers.push(format!(
                        "step {number}: device token {path:?} is outside the target and its partitions"
                    ));
                }
            }
            if token.split('/').any(|part| part == "..") {
                blockers.push(format!(
                    "step {number}: argv token {token:?} contains a .. path component"
                ));
            }
        }
        if previous.is_some_and(|prev: &PlanStep| prev.phase > step.phase) {
            blockers.push(format!("step {number}: phase out of order"));
        }
        if argv_destructive(step) && !step.destructive {
            blockers.push(format!(
                "step {number}: argv is destructive but the step is not flagged destructive"
            ));
        }
        if (step.phase == Phase::Rollback) != (step.condition != StepCondition::Always) {
            blockers.push(format!(
                "step {number}: rollback steps must carry a failure condition and other steps must be unconditional"
            ));
        }
        if step.argv.first().map(String::as_str) == Some("sgdisk")
            && step.argv.get(1).is_some_and(|arg| arg == "--zap-all")
            && !gpt_captured
        {
            blockers.push(format!(
                "step {number}: partition erase requires a prior GPT capture step"
            ));
        }
        if step.phase == Phase::BackupVerify
            && step.description.starts_with("Capture GPT backup")
            && step.gate.is_some()
        {
            gpt_captured = true;
        }
        if step.phase == Phase::BackupVerify
            && step.argv.first().map(String::as_str) == Some("sgdisk")
            && step
                .argv
                .get(1)
                .is_some_and(|arg| arg.starts_with("--backup="))
        {
            gpt_captured = true;
        }
        if step.destructive {
            if !backup_verified {
                blockers.push(format!(
                    "step {number}: destructive step requires prior backup verification"
                ));
            }
            if !previous.is_some_and(|prev| {
                prev.phase == step.phase
                    && prev.argv.is_empty()
                    && !prev.destructive
                    && prev.gate.as_deref() == Some(REPROBE)
            }) {
                blockers.push(format!("step {number}: destructive step requires an immediately preceding re-probe gate"));
            }
        }
        if step.phase == Phase::BackupVerify
            && step.description == BACKUP_VERIFY
            && !step.destructive
            && step.gate.is_some()
        {
            backup_verified = true;
        }
        if step.point_of_no_return {
            points_of_no_return += 1;
            if first_format != Some(index) {
                blockers.push(format!(
                    "step {number}: point of no return must be the first filesystem format step"
                ));
            }
            if !step.destructive || step.phase <= Phase::BackupVerify {
                blockers.push(format!("step {number}: point of no return must be destructive and follow backup verification"));
            }
        }
        previous = Some(step);
    }
    if points_of_no_return != 1 {
        blockers.push("execution plan must have exactly one point of no return".into());
    }
    blockers
}

impl ExecutionPlan {
    fn compute_fingerprint(&self) -> String {
        // Length-prefixed UTF-8 fields keep token boundaries unambiguous.
        let mut canonical = String::new();
        let mut field = |value: &str| {
            write!(canonical, "{}:{value}", value.len()).expect("writing to String");
        };
        field(&self.device);
        field(&self.serial);
        field(&self.identity.size_bytes.to_string());
        field(&self.steps.len().to_string());
        for step in &self.steps {
            field(&(step.phase as u8).to_string());
            field(&step.description);
            field(if step.destructive { "1" } else { "0" });
            field(if step.point_of_no_return { "1" } else { "0" });
            field(&(step.condition as u8).to_string());
            field(if step.gate.is_some() { "1" } else { "0" });
            field(step.gate.as_deref().unwrap_or_default());
            field(&step.argv.len().to_string());
            for arg in &step.argv {
                field(arg);
            }
        }
        let hash = canonical
            .bytes()
            .fold(0xcbf29ce484222325_u64, |hash, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
            });
        format!("{hash:016x}")
    }

    pub fn verify_fingerprint(&self) -> bool {
        self.fingerprint == self.compute_fingerprint()
    }

    pub fn render(&self) -> String {
        let mut out = format!(
            "Oxidation execution plan (DRY RUN)\nNothing executed. Destructive install is not implemented.\nTarget: {} (serial {}, {} bytes)\nFingerprint: {}\nArguments are displayed for review only.\n",
            self.device, self.serial, self.identity.size_bytes, self.fingerprint
        );
        for (index, step) in self.steps.iter().enumerate() {
            let destructive = if step.destructive {
                " [DESTRUCTIVE]"
            } else {
                ""
            };
            let point = if step.point_of_no_return {
                " [POINT OF NO RETURN]"
            } else {
                ""
            };
            let condition = match step.condition {
                StepCondition::Always => "",
                StepCondition::OnFailureBeforePointOfNoReturn => {
                    " [ONLY ON FAILURE BEFORE POINT OF NO RETURN]"
                }
                StepCondition::OnFailureAtOrAfterPointOfNoReturn => {
                    " [ONLY ON FAILURE AT/AFTER POINT OF NO RETURN]"
                }
            };
            writeln!(
                out,
                "{}. {:?}{destructive}{point}{condition} {}",
                index + 1,
                step.phase,
                step.description
            )
            .expect("writing to String");
            if !step.argv.is_empty() {
                let argv: Vec<_> = step.argv.iter().map(|token| shell_quote(token)).collect();
                writeln!(out, "   argv: {}", argv.join(" ")).expect("writing to String");
            }
            if let Some(gate) = &step.gate {
                writeln!(out, "   gate: {gate}").expect("writing to String");
            }
        }
        out
    }
}

fn shell_quote(token: &str) -> String {
    if !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_./:=+-@".contains(&b))
    {
        token.into()
    } else {
        format!("'{}'", token.replace('\'', "'\\''"))
    }
}

/// SHA-256 (FIPS 180-4), safe code, no dependency. Used to verify a
/// local backup file against the recorded evidence instead of trusting
/// the attestation. Streaming: constant memory for multi-GiB images.
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total: u64,
}

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0; 64],
            buf_len: 0,
            total: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        );
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(value);
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            Self::compress(&mut self.state, &data[..64]);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    pub fn finalize_hex(mut self) -> String {
        let bit_len = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 {
            self.update(&[0]);
        }
        // Append length without counting it in total: feed via buffer.
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        Self::compress(&mut self.state, &block);
        self.state
            .iter()
            .map(|word| format!("{word:08x}"))
            .collect()
    }
}

/// Verify a local backup file against recorded evidence: exact size and
/// SHA-256, streamed read-only. Returns blockers, empty when it matches.
pub fn verify_local_backup(path: &Path, ev: &BackupEvidence) -> Vec<String> {
    use std::io::Read as _;
    let mut blockers = Vec::new();
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => metadata,
        Ok(_) => return vec![format!("backup {} is not a regular file", path.display())],
        Err(error) => {
            return vec![format!(
                "backup {} cannot be stat'ed: {error}",
                path.display()
            )]
        }
    };
    if ev.size_bytes != Some(metadata.len()) {
        blockers.push(format!(
            "backup {} is {} bytes, evidence records {:?}",
            path.display(),
            metadata.len(),
            ev.size_bytes
        ));
    }
    let mut file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) => {
            blockers.push(format!("backup {} cannot be read: {error}", path.display()));
            return blockers;
        }
    };
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => hasher.update(&chunk[..n]),
            Err(error) => {
                blockers.push(format!("backup {} read failed: {error}", path.display()));
                return blockers;
            }
        }
    }
    let digest = hasher.finalize_hex();
    if !ev
        .sha256
        .as_deref()
        .is_some_and(|expected| expected.eq_ignore_ascii_case(&digest))
    {
        blockers.push(format!(
            "backup {} SHA-256 {digest} does not match the recorded evidence",
            path.display()
        ));
    }
    blockers
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn fixture() -> (Answers, DiskIdentity, BackupEvidence, PreflightInput) {
        let id = DiskIdentity {
            device: "/dev/nvme0n1".into(),
            serial: Some("DISK-1234".into()),
            model: None,
            size_bytes: 32 * 1024 * safety::MIB,
            logical_block_size: 512,
            removable: false,
            hosts_running_root: false,
            hosts_live_media: false,
            mounted: vec![],
            active_swap: false,
            existing_partitions: 2,
        };
        let image = format!("ghcr.io/example/oxidation@sha256:{}", "a".repeat(64));
        let answers = Answers {
            disk: id.device.clone(),
            disk_serial: id.serial.clone(),
            disk_size_bytes: Some(id.size_bytes),
            wipe: true,
            wipe_phrase: Some("WIPE /dev/nvme0n1 SERIAL DISK-1234".into()),
            backup_verified: true,
            backup_location: Some("/media/backup disk/backup.img".into()),
            rollback_plan: Some("Boot rescue media and restore the backup image.".into()),
            image: image.clone(),
            ..Answers::default()
        };
        let evidence = BackupEvidence {
            sha256: Some("ab".repeat(32)),
            size_bytes: Some(id.size_bytes),
            verified_at_unix: Some(NOW),
            restore_tested: true,
        };
        let preflight = PreflightInput {
            uefi: true,
            secure_boot_enabled: Some(true),
            tools_present: REQUIRED_TOOLS.iter().map(|tool| (*tool).into()).collect(),
            image_ref: image,
        };
        (answers, id, evidence, preflight)
    }

    fn plan() -> (ExecutionPlan, DiskIdentity) {
        let (a, id, ev, pre) = fixture();
        (build_execution_plan(&a, &id, &ev, &pre, NOW).unwrap(), id)
    }

    #[test]
    fn local_plan_orders_phases_and_guards_all_destructive_steps() {
        use Phase::*;

        let (plan, id) = plan();
        assert!(validate_execution_plan(&plan, &id).is_empty());
        let mut phases: Vec<_> = plan.steps.iter().map(|s| s.phase).collect();
        phases.dedup();
        assert_eq!(
            phases,
            [
                Preflight,
                BackupVerify,
                Partition,
                Filesystem,
                Mount,
                Install,
                Bootloader,
                Verify,
                Rollback
            ]
        );
        assert_eq!(
            plan.steps.iter().filter(|s| s.point_of_no_return).count(),
            1
        );
        let point = plan.steps.iter().find(|s| s.point_of_no_return).unwrap();
        assert!(point.destructive);
        assert_eq!(
            point.argv,
            ["mkfs.vfat", "-F", "32", "-n", "EFI", "/dev/nvme0n1p1"]
        );
        for (i, step) in plan.steps.iter().enumerate().filter(|(_, s)| s.destructive) {
            let gate = &plan.steps[i - 1];
            assert!(gate.argv.is_empty());
            assert_eq!(gate.phase, step.phase);
            assert_eq!(gate.gate.as_deref(), Some(REPROBE));
        }
        let argv = |program: &str| {
            plan.steps
                .iter()
                .find(|s| s.argv.first().is_some_and(|arg| arg == program))
                .unwrap()
                .argv
                .as_slice()
        };
        assert_eq!(
            argv("sha256sum"),
            ["sha256sum", "--", "/media/backup disk/backup.img"]
        );
        assert_eq!(
            argv("sgdisk"),
            [
                "sgdisk",
                "--backup=/media/backup disk/oxidation-gpt-backup-DISK-1234-34359738368.bin",
                "/dev/nvme0n1"
            ]
        );
        assert_eq!(
            argv("blkid"),
            [
                "blkid",
                "/dev/nvme0n1p1",
                "/dev/nvme0n1p2",
                "/dev/nvme0n1p3"
            ]
        );
        let create = plan
            .steps
            .iter()
            .find(|s| s.argv.iter().any(|arg| arg.starts_with("--new=")))
            .unwrap();
        for arg in [
            "--new=1:1M:+512M",
            "--new=2:513M:+1024M",
            "--new=3:1537M:+31230M",
        ] {
            assert!(
                create.argv.iter().any(|token| token == arg),
                "{:?}",
                create.argv
            );
        }
        assert_eq!(partition_device("/dev/mmcblk0", 3), "/dev/mmcblk0p3");
        assert_eq!(partition_device("/dev/vda", 2), "/dev/vda2");
        assert_eq!(partition_device("/dev/md0", 1), "/dev/md0p1");
    }

    #[test]
    fn uri_only_uses_gates_for_backup_and_restore() {
        let (mut a, id, ev, pre) = fixture();
        a.backup_location = Some("s3://backups/backup.img".into());
        let plan = build_execution_plan(&a, &id, &ev, &pre, NOW).unwrap();
        for step in plan
            .steps
            .iter()
            .filter(|step| matches!(step.phase, Phase::BackupVerify | Phase::Rollback))
        {
            assert!(step.argv.is_empty());
            assert!(step.gate.is_some());
        }
        assert!(plan.render().contains("s3://backups/backup.img"));
    }

    #[test]
    fn fingerprint_is_stable_and_detects_tampering() {
        let (mut plan, _) = plan();
        let (a, id, ev, pre) = fixture();
        let duplicate = build_execution_plan(&a, &id, &ev, &pre, NOW).unwrap();
        assert_eq!(plan.fingerprint, duplicate.fingerprint);
        assert_eq!(plan.fingerprint.len(), 16);
        assert!(plan.verify_fingerprint());
        plan.steps[0].description.push('.');
        assert!(!plan.verify_fingerprint());
    }

    #[test]
    fn accumulates_blockers_across_safety_backup_and_preflight() {
        let (mut a, id, mut ev, mut pre) = fixture();
        a.wipe = false;
        ev.sha256 = Some("nonhex".into());
        ev.size_bytes = Some(0);
        ev.verified_at_unix = Some(NOW - 30 * 24 * 60 * 60 - 1);
        ev.restore_tested = false;
        pre.uefi = false;
        pre.secure_boot_enabled = Some(false);
        pre.tools_present.retain(|tool| tool != "sgdisk");
        pre.image_ref = "ghcr.io/example/oxidation:latest".into();
        let errors = build_execution_plan(&a, &id, &ev, &pre, NOW).unwrap_err();
        for expected in [
            "disk.wipe",
            "backup_sha256",
            "backup_size_bytes",
            "stale",
            "backup_restore_tested",
            "UEFI",
            "Secure Boot",
            "sgdisk",
            "digest-pinned",
        ] {
            assert!(
                errors.iter().any(|error| error.contains(expected)),
                "{expected}: {errors:?}"
            );
        }
    }

    #[test]
    fn backup_evidence_checks_boundaries_and_missing_values() {
        let (a, id, mut ev, pre) = fixture();
        ev.verified_at_unix = Some(NOW + 301);
        let errors = build_execution_plan(&a, &id, &ev, &pre, NOW).unwrap_err();
        assert!(errors.iter().any(|error| error.contains("future")));
        for at in [NOW + 300, NOW - 30 * 24 * 60 * 60] {
            ev.verified_at_unix = Some(at);
            assert!(verify_backup_evidence(&ev, NOW).is_empty());
        }
        ev.sha256 = Some("0".repeat(64));
        assert_eq!(verify_backup_evidence(&ev, NOW).len(), 1);
        assert_eq!(
            verify_backup_evidence(&BackupEvidence::default(), NOW).len(),
            4
        );
    }

    #[test]
    fn validator_rejects_unsafe_arguments_and_ordering() {
        let (mut plan, id) = plan();
        let zap = plan
            .steps
            .iter()
            .position(|s| s.argv.iter().any(|arg| arg == "--zap-all"))
            .unwrap();
        plan.steps[zap].argv = ["dd", "/dev/sda", ";bad"].map(String::from).into();
        plan.steps.remove(zap - 1);
        // Refresh the fingerprint to exercise structural validation independently.
        plan.fingerprint = plan.compute_fingerprint();
        let errors = validate_execution_plan(&plan, &id);
        for expected in [
            "not allowlisted",
            "outside the target",
            "unsafe argv",
            "re-probe",
        ] {
            assert!(
                errors.iter().any(|error| error.contains(expected)),
                "{expected}: {errors:?}"
            );
        }

        plan.steps.retain(|step| step.description != BACKUP_VERIFY);
        plan.steps
            .push(PlanStep::check(Phase::Preflight, "Out of order", "Check"));
        plan.steps
            .iter_mut()
            .for_each(|step| step.point_of_no_return = false);
        let errors = validate_execution_plan(&plan, &id);
        for expected in [
            "prior backup verification",
            "phase out of order",
            "exactly one point of no return",
        ] {
            assert!(
                errors.iter().any(|error| error.contains(expected)),
                "{expected}: {errors:?}"
            );
        }
    }

    #[test]
    fn identity_change_reports_every_blocker() {
        let (_, before) = plan();
        assert!(check_identity_unchanged(&before, &before).is_empty());
        let after = DiskIdentity {
            device: "/dev/vda".into(),
            serial: Some("changed".into()),
            size_bytes: before.size_bytes + 1,
            mounted: vec!["/dev/vda1 on /home".into()],
            hosts_running_root: true,
            hosts_live_media: true,
            active_swap: true,
            existing_partitions: before.existing_partitions + 1,
            ..before.clone()
        };
        assert_eq!(check_identity_unchanged(&before, &after).len(), 8);
    }

    #[test]
    fn render_labels_dry_run_and_quotes_arguments() {
        let (plan, _) = plan();
        let output = plan.render();
        for expected in [
            "DRY RUN",
            "Nothing executed",
            "[DESTRUCTIVE]",
            "[POINT OF NO RETURN]",
            "Only on failure",
            "'/media/backup disk/backup.img'",
        ] {
            assert!(output.contains(expected), "{expected}: {output}");
        }
        assert_eq!(shell_quote("a'b"), "'a'\\''b'");
    }

    #[test]
    fn source_contains_no_process_execution() {
        assert!(!include_str!("exec_plan.rs").contains(concat!("process::", "Command")));
    }

    #[test]
    fn validator_pins_program_argv_shapes() {
        // Read-only tools must not become destructive via flags, and
        // mkfs must target a partition, never a regular file.
        for argv in [
            vec!["efibootmgr", "-B", "-b", "0001"],
            vec!["blkid", "-w", "/dev/nvme0n1p1"],
            vec!["mkfs.ext4", "/media/backup disk/backup.img"],
            vec!["mount", "/dev/nvme0n1p3", "/"],
            vec!["sgdisk", "--zap-all", "/dev/nvme0n1p1"],
            vec!["sha256sum", "/media/backup disk/backup.img"],
            vec!["bootc", "install", "to-disk", "/dev/nvme0n1"],
        ] {
            let (mut plan, id) = plan();
            let step = plan
                .steps
                .iter_mut()
                .find(|s| s.phase == Phase::Verify && !s.argv.is_empty())
                .unwrap();
            step.argv = argv.iter().map(|arg| (*arg).into()).collect();
            plan.fingerprint = plan.compute_fingerprint();
            let blockers = validate_execution_plan(&plan, &id);
            assert!(
                blockers.iter().any(|b| b.contains("argv shape")),
                "{argv:?}: {blockers:?}"
            );
        }
    }

    #[test]
    fn validator_rejects_embedded_other_device_and_dotdot() {
        for token in ["key=/dev/sdb", "docker:///dev/sdb", "/media/../dev/sdb"] {
            let (mut plan, id) = plan();
            let step = plan
                .steps
                .iter_mut()
                .find(|s| s.argv.first().is_some_and(|arg| arg == "sha256sum"))
                .unwrap();
            step.argv[2] = token.into();
            plan.fingerprint = plan.compute_fingerprint();
            assert!(
                !validate_execution_plan(&plan, &id).is_empty(),
                "{token} must refuse"
            );
        }
    }

    #[test]
    fn preflight_image_must_match_answer_file() {
        let (a, id, ev, mut pre) = fixture();
        pre.image_ref = format!("ghcr.io/example/other@sha256:{}", "b".repeat(64));
        let blockers = build_execution_plan(&a, &id, &ev, &pre, NOW).unwrap_err();
        assert!(
            blockers.iter().any(|b| b.contains("does not match")),
            "{blockers:?}"
        );
    }

    #[test]
    fn sha256_known_vectors_and_chunking() {
        let hash = |data: &[u8]| {
            let mut h = Sha256::new();
            h.update(data);
            h.finalize_hex()
        };
        assert_eq!(
            hash(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hash(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // 56-byte padding boundary, fed in odd chunks.
        let data = [b'a'; 100_000];
        let mut h = Sha256::new();
        for chunk in data.chunks(999) {
            h.update(chunk);
        }
        assert_eq!(h.finalize_hex(), hash(&data));
    }

    #[test]
    fn validator_derives_destructive_and_conditions() {
        let (mut plan, id) = plan();
        // Unflagging a format step must not remove its gate requirement.
        let step = plan
            .steps
            .iter_mut()
            .find(|s| s.argv.first().is_some_and(|arg| arg == "mkfs.xfs"))
            .unwrap();
        step.destructive = false;
        plan.fingerprint = plan.compute_fingerprint();
        assert!(validate_execution_plan(&plan, &id)
            .iter()
            .any(|b| b.contains("not flagged destructive")));
        // Rollback without a failure condition refuses.
        let (mut plan, id) = self::plan();
        for step in plan.steps.iter_mut().filter(|s| s.phase == Phase::Rollback) {
            step.condition = StepCondition::Always;
        }
        plan.fingerprint = plan.compute_fingerprint();
        assert!(validate_execution_plan(&plan, &id)
            .iter()
            .any(|b| b.contains("failure condition")));
        // Moving the point of no return to a later format refuses.
        let (mut plan, id) = self::plan();
        for step in &mut plan.steps {
            step.point_of_no_return = step.argv.first().is_some_and(|arg| arg == "mkfs.xfs");
        }
        plan.fingerprint = plan.compute_fingerprint();
        assert!(validate_execution_plan(&plan, &id)
            .iter()
            .any(|b| b.contains("first filesystem format")));
    }
}
