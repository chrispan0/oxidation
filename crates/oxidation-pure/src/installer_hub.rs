//! Anaconda-style hub-and-spoke installer TUI for live media.
//!
//! No graphical stack exists in the Pure guest (no framebuffer,
//! DRM or evdev code), so the installer is a text hub on the
//! VGA + serial consoles the first-boot wizard already mirrors:
//! a welcome/language screen, a hub listing each section with
//! its state, one spoke screen per section (destination disk,
//! network/hostname, admin user + user-set password), a
//! summary that can revisit any section, a destructive-action
//! confirmation that makes the operator type the disk name,
//! progress, and a done screen offering reboot or continuing
//! live. Branding is the flat two-tone Oxidation hexagon ring
//! in text, one turquoise segment, no gradients.
//!
//! The state machine is IO-agnostic ([`WizardIo`], shared with
//! the wizard) and execution is a caller-supplied closure, so
//! tests drive the whole hub with scripted answers and a fake
//! executor. Nothing is written until the operator types the
//! destination disk name at the summary; Ctrl-C / EOF / timeout
//! at any prompt aborts with nothing written, exactly like the
//! wizard. The admin password is user-set (12-256 characters,
//! typed twice, echo off, Argon2id-hashed in memory); there is
//! no generated or default password.

use crate::firstboot::{hash_console_password, valid_admin_user, validate_authorized_keys};
use crate::install::{hub_root_mib, DiskInfo, InstallPlan, InstallReport, MIN_DISK_MIB};
use crate::seed::{valid_hostname, StaticIpv4};
use crate::wizard::{prompt_set_password, prompt_validated, wipe, WizardError, WizardIo};
use std::net::Ipv4Addr;
use std::path::PathBuf;

/// Answers collected by the hub, ready to become an
/// [`InstallPlan`] once the caller adds payload paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubAnswers {
    pub disk: DiskInfo,
    pub hostname: String,
    pub static_ipv4: Option<StaticIpv4>,
    pub admin_user: String,
    /// `admin:$argon2id$...\nroot:!\n`; plaintext never leaves
    /// the password prompt.
    pub console_shadow_text: String,
    pub ssh_keys_text: Option<String>,
}

impl HubAnswers {
    /// Build the execution plan for a live-media install:
    /// payload kernel/bootloader from the live rootfs, rootfs
    /// staged from the running live root, slot initrd
    /// generated from the staged root.
    pub fn live_plan(&self, live_root: &std::path::Path) -> InstallPlan {
        let payload = live_root.join(crate::install::INSTALLER_PAYLOAD_DIR.trim_start_matches('/'));
        InstallPlan {
            target: self.disk.path.clone(),
            // The hub took the typed-disk-name confirmation.
            erase_block_device: true,
            bootloader: payload.join("oxidation-boot.efi"),
            kernel: payload.join("vmlinuz"),
            initrd_a: None,
            rootfs_a: live_root.to_path_buf(),
            rootfs_is_live_root: true,
            root_mib: hub_root_mib(self.disk.size_mib()),
            hostname: self.hostname.clone(),
            admin_user: self.admin_user.clone(),
            ssh_keys_text: self.ssh_keys_text.clone(),
            console_shadow_text: Some(self.console_shadow_text.clone()),
            static_ipv4: self.static_ipv4.clone(),
            ..InstallPlan::default()
        }
    }
}

/// How the hub finished. The caller owns rebooting (the
/// first-boot context reboots directly; the CLI just reports).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HubOutcome {
    /// Operator backed out before confirming; nothing written.
    BackToLive,
    /// Install finished; operator chose reboot into it.
    InstalledReboot(InstallReport),
    /// Install finished; operator chose to continue live.
    InstalledContinueLive(InstallReport),
}

const MAX_ATTEMPTS: usize = 3;

/// Install executor: answers + progress lines in, report out.
pub type HubExecutor<'a> =
    dyn FnMut(&HubAnswers, &mut dyn FnMut(&str)) -> Result<InstallReport, String> + 'a;

/// Flat two-tone header: hexagon ring in text, top-right
/// segment in turquoise (the brand mark), everything else
/// default foreground. ANSI only; VGA and serial consoles
/// both render it, and plain-text logs keep the wording.
fn header(screen: &str) -> String {
    format!(
        "\x1b[2J\x1b[H\
         \x20     ______\n\
         \x20    /      \x1b[36m\\\x1b[0m\n\
         \x20   /        \\\n\
         \x20   \\        /\n\
         \x20    \\______/\n\
         \x20  OXIDATION PURE  --  {screen}\n\
         \x20  ========================================\n\n"
    )
}

#[derive(Default)]
struct HubState {
    language_done: bool,
    disk: Option<DiskInfo>,
    hostname: Option<String>,
    static_ipv4: Option<Option<StaticIpv4>>,
    admin_user: Option<String>,
    console_shadow_text: Option<String>,
    ssh_keys_text: Option<Option<String>>,
}

impl HubState {
    fn complete(&self) -> bool {
        self.language_done
            && self.disk.is_some()
            && self.hostname.is_some()
            && self.static_ipv4.is_some()
            && self.admin_user.is_some()
            && self.console_shadow_text.is_some()
    }
    fn answers(&self) -> Option<HubAnswers> {
        Some(HubAnswers {
            disk: self.disk.clone()?,
            hostname: self.hostname.clone()?,
            static_ipv4: self.static_ipv4.clone()?,
            admin_user: self.admin_user.clone()?,
            console_shadow_text: self.console_shadow_text.clone()?,
            ssh_keys_text: self.ssh_keys_text.clone().flatten(),
        })
    }
    fn mark(done: bool) -> &'static str {
        if done {
            "[x]"
        } else {
            "[ ]"
        }
    }
    fn hub_text(&self) -> String {
        let destination = match &self.disk {
            Some(disk) => format!(
                "{} ({} MiB, erased and partitioned)",
                disk.path.display(),
                disk.size_mib()
            ),
            None => "not chosen".to_string(),
        };
        let network = match (&self.hostname, &self.static_ipv4) {
            (Some(hostname), Some(None)) => format!("{hostname}, DHCP"),
            (Some(hostname), Some(Some(net))) => {
                format!("{hostname}, static {}/{}", net.addr, net.prefix)
            }
            _ => "not set".to_string(),
        };
        let admin = match &self.admin_user {
            Some(user) => format!("{user}, console password set"),
            None => "not set".to_string(),
        };
        format!(
            "{} 1) Language: English (only language in this alpha)\n\
             {}2) Installation destination: {destination}\n\
             {} 3) Network & hostname: {network}\n\
             {} 4) Admin user & password: {admin}\n",
            Self::mark(self.language_done),
            Self::mark(self.disk.is_some()),
            Self::mark(self.hostname.is_some() && self.static_ipv4.is_some()),
            Self::mark(self.admin_user.is_some() && self.console_shadow_text.is_some()),
        )
    }
    /// First incomplete section number, for the Enter default.
    fn next_section(&self) -> usize {
        if !self.language_done {
            1
        } else if self.disk.is_none() {
            2
        } else if self.hostname.is_none() || self.static_ipv4.is_none() {
            3
        } else {
            4
        }
    }
}

fn language_spoke(io: &mut dyn WizardIo, state: &mut HubState) -> Result<(), WizardError> {
    io.say(&header("Welcome"));
    io.say(
        "Welcome to Oxidation Pure.\n\n\
         This installer writes Oxidation Pure to a disk you\n\
         choose: ESP + root-a + root-b + var, with A/B atomic\n\
         updates. The chosen disk is erased. Nothing is written\n\
         until you review the summary and type the disk name.\n\n\
         Language: English. This alpha ships one language;\n\
         there is no list to pick from yet.\n\n",
    );
    let _ = io.prompt("Press Enter to continue (Ctrl-C aborts, nothing written): ")?;
    state.language_done = true;
    Ok(())
}

fn destination_spoke(
    io: &mut dyn WizardIo,
    state: &mut HubState,
    disks: &[DiskInfo],
) -> Result<(), WizardError> {
    io.say(&header("Installation destination"));
    let offerable: Vec<&DiskInfo> = disks
        .iter()
        .filter(|disk| disk.excluded.is_none())
        .collect();
    if offerable.is_empty() {
        io.say(
            "No installable disk was found.\n\n\
             Disks seen (all excluded):\n",
        );
        for disk in disks {
            io.say(&format!(
                "  {} -- {}\n",
                disk.describe(),
                disk.excluded.as_deref().unwrap_or("excluded")
            ));
        }
        io.say(&format!(
            "\nAttach a blank disk of at least {MIN_DISK_MIB} MiB and reboot, \
             or continue live / trial instead. Nothing was written.\n\n"
        ));
        let _ = io.prompt("Press Enter to return to the hub: ")?;
        return Ok(());
    }
    io.say(
        "Choose the disk to erase and install onto.\n\
         Boot, mounted, swap and seed media are excluded.\n\n",
    );
    for (index, disk) in offerable.iter().enumerate() {
        io.say(&format!("  {}) {}\n", index + 1, disk.describe()));
    }
    let excluded: Vec<&DiskInfo> = disks
        .iter()
        .filter(|disk| disk.excluded.is_some())
        .collect();
    if !excluded.is_empty() {
        io.say("\nExcluded (cannot be chosen):\n");
        for disk in excluded {
            io.say(&format!(
                "  {} -- {}\n",
                disk.describe(),
                disk.excluded.as_deref().unwrap_or("excluded")
            ));
        }
    }
    io.say(
        "\nLayout on the chosen disk: ESP 512 MiB, root-a and\n\
         root-b (A/B slots), var takes the rest. All existing\n\
         partitions and data on it are destroyed at the\n\
         summary confirmation, not now.\n\n",
    );
    for attempt in 0..MAX_ATTEMPTS {
        let answer = io.prompt(&format!(
            "Destination disk number (1-{}), or Enter to go back: ",
            offerable.len()
        ))?;
        let answer = answer.trim();
        if answer.is_empty() {
            return Ok(());
        }
        match answer.parse::<usize>() {
            Ok(choice) if (1..=offerable.len()).contains(&choice) => {
                state.disk = Some(offerable[choice - 1].clone());
                return Ok(());
            }
            _ => {
                io.say(&format!(
                    "  Enter a number between 1 and {}; {}.\n",
                    offerable.len(),
                    if attempt + 1 < MAX_ATTEMPTS {
                        "try again"
                    } else {
                        "no tries left, returning to the hub"
                    }
                ));
            }
        }
    }
    Ok(())
}

fn network_spoke(io: &mut dyn WizardIo, state: &mut HubState) -> Result<(), WizardError> {
    io.say(&header("Network & hostname"));
    io.say(
        "The installed system gets this hostname. Wired network\n\
         is DHCP by default, or a static IPv4 address you set\n\
         here. Wi-Fi is configured after install, not here.\n\n",
    );
    let hostname = prompt_validated(io, "Hostname", "oxidation", |candidate| {
        if valid_hostname(candidate) {
            Ok(candidate.to_string())
        } else {
            Err("hostname must be lowercase DNS labels".to_string())
        }
    })?;
    for attempt in 0..MAX_ATTEMPTS {
        io.say(
            "\n  1) DHCP (recommended)\n\
             \x20 2) Static IPv4 address\n",
        );
        let choice = io.prompt("Choose 1 or 2 [1]: ")?;
        match choice.trim() {
            "" | "1" => {
                state.hostname = Some(hostname);
                state.static_ipv4 = Some(None);
                return Ok(());
            }
            "2" => {
                let net = prompt_static_ipv4(io)?;
                state.hostname = Some(hostname);
                state.static_ipv4 = Some(Some(net));
                return Ok(());
            }
            _ => {
                io.say(&format!(
                    "  Enter 1 or 2; {}.\n",
                    if attempt + 1 < MAX_ATTEMPTS {
                        "try again"
                    } else {
                        "no tries left"
                    }
                ));
                if attempt + 1 == MAX_ATTEMPTS {
                    return Err(WizardError::Aborted(
                        "no network choice was made; nothing was written".to_string(),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn prompt_static_ipv4(io: &mut dyn WizardIo) -> Result<StaticIpv4, WizardError> {
    for attempt in 0..MAX_ATTEMPTS {
        let addr_text = io.prompt("Static address with prefix (e.g. 192.168.1.50/24): ")?;
        let gateway_text = io.prompt("Gateway (e.g. 192.168.1.1, Enter for none): ")?;
        let dns_text = io.prompt("DNS server (e.g. 1.1.1.1, Enter for none): ")?;
        let parsed = (|| -> Result<StaticIpv4, String> {
            let (addr, prefix) = addr_text
                .trim()
                .split_once('/')
                .ok_or("address needs a /prefix, e.g. 192.168.1.50/24")?;
            let addr: Ipv4Addr = addr
                .trim()
                .parse()
                .map_err(|_| format!("bad IPv4 address {addr:?}"))?;
            let prefix: u8 = prefix
                .trim()
                .parse()
                .map_err(|_| format!("bad prefix {prefix:?}"))?;
            let gateway = if gateway_text.trim().is_empty() {
                None
            } else {
                Some(
                    gateway_text
                        .trim()
                        .parse::<Ipv4Addr>()
                        .map_err(|_| format!("bad gateway {:?}", gateway_text.trim()))?,
                )
            };
            crate::seed::validate_static(addr, prefix, gateway)
                .map_err(|e| e.replace("seed network: ", ""))?;
            let dns = if dns_text.trim().is_empty() {
                Vec::new()
            } else {
                vec![dns_text
                    .trim()
                    .parse::<Ipv4Addr>()
                    .map_err(|_| format!("bad DNS server {:?}", dns_text.trim()))?]
            };
            Ok(StaticIpv4 {
                addr,
                prefix,
                gateway,
                dns,
            })
        })();
        match parsed {
            Ok(net) => return Ok(net),
            Err(why) => {
                io.say(&format!(
                    "  {why}; {}.\n",
                    if attempt + 1 < MAX_ATTEMPTS {
                        "try again"
                    } else {
                        "no tries left"
                    }
                ));
                if attempt + 1 == MAX_ATTEMPTS {
                    return Err(WizardError::Aborted(
                        "static network was not set; nothing was written".to_string(),
                    ));
                }
            }
        }
    }
    unreachable!("bounded loop returns or errors")
}

fn admin_spoke(io: &mut dyn WizardIo, state: &mut HubState) -> Result<(), WizardError> {
    io.say(&header("Admin user & password"));
    io.say(
        "The first admin account on the installed system. You\n\
         set its console password yourself; there is no\n\
         generated or default password. An SSH public key is\n\
         optional and can be added later.\n\n",
    );
    let admin_user = prompt_validated(io, "Admin username", "oxidation", |candidate| {
        if valid_admin_user(candidate) {
            Ok(candidate.to_string())
        } else {
            Err("username must be lowercase letters/digits/_/-, not root".to_string())
        }
    })?;
    let password = prompt_set_password(io)?;
    let hashed = hash_console_password(&password);
    wipe(password);
    let hash = hashed.map_err(WizardError::Io)?;
    // Optional SSH key: blank is a complete answer, an invalid
    // paste retries bounded and never blocks the password path.
    let mut ssh_keys_text = None;
    for attempt in 0..MAX_ATTEMPTS {
        let answer = io.prompt("Optional SSH public key (ssh-ed25519 ...), or Enter for none: ")?;
        let answer = answer.trim();
        if answer.is_empty() {
            break;
        }
        match validate_authorized_keys(answer) {
            Ok(keys) => {
                ssh_keys_text = Some(keys.join("\n"));
                io.say(&format!("  {} SSH key(s) will be installed.\n", keys.len()));
                break;
            }
            Err(why) => {
                io.say(&format!(
                    "  {why}; {}.\n",
                    if attempt + 1 < MAX_ATTEMPTS {
                        "try again, or Enter for none"
                    } else {
                        "continuing without an SSH key"
                    }
                ));
            }
        }
    }
    state.admin_user = Some(admin_user.clone());
    state.console_shadow_text = Some(format!("{admin_user}:{hash}\nroot:!\n"));
    state.ssh_keys_text = Some(ssh_keys_text);
    Ok(())
}

/// Run the hub. `disks` is enumerated by the caller (fresh at
/// hub entry; the executor re-validates at write time).
/// `execute` performs the install with progress lines; it is
/// called exactly once, after the typed-disk-name confirmation.
pub fn run_installer_hub(
    io: &mut dyn WizardIo,
    disks: &[DiskInfo],
    execute: &mut HubExecutor<'_>,
) -> Result<HubOutcome, WizardError> {
    let mut state = HubState::default();
    language_spoke(io, &mut state)?;
    loop {
        io.say(&header("Installation hub"));
        io.say(&state.hub_text());
        if state.complete() {
            io.say(
                "\nAll sections are complete. Review above; enter a\n\
                 section number to change it, B to begin the\n\
                 installation, or Q to quit back to live / trial\n\
                 (nothing written).\n\n",
            );
        } else {
            io.say(
                "\nEnter a section number, Enter for the next\n\
                 incomplete section, or Q to quit back to live /\n\
                 trial (nothing written).\n\n",
            );
        }
        let default = state.next_section().to_string();
        let prompt = if state.complete() {
            "Section, B to begin, or Q to quit [B]: ".to_string()
        } else {
            format!("Section number [{default}]: ")
        };
        let answer = io.prompt(&prompt)?;
        let answer = answer.trim();
        match answer {
            "" if state.complete() => {
                if let Some(outcome) = summary_and_install(io, &state, execute)? {
                    return Ok(outcome);
                }
            }
            "" => match state.next_section() {
                1 => language_spoke(io, &mut state)?,
                2 => destination_spoke(io, &mut state, disks)?,
                3 => network_spoke(io, &mut state)?,
                _ => admin_spoke(io, &mut state)?,
            },
            "1" => language_spoke(io, &mut state)?,
            "2" => destination_spoke(io, &mut state, disks)?,
            "3" => network_spoke(io, &mut state)?,
            "4" => admin_spoke(io, &mut state)?,
            "b" | "B" if state.complete() => {
                if let Some(outcome) = summary_and_install(io, &state, execute)? {
                    return Ok(outcome);
                }
            }
            "q" | "Q" => {
                io.say(
                    "\nInstaller closed. Nothing was written; your disks\n\
                     are untouched. Continuing with live / trial setup.\n",
                );
                return Ok(HubOutcome::BackToLive);
            }
            _ => {
                io.say(
                    "  Enter 1, 2, 3 or 4 for a section, B to begin \
                     (once complete), or Q to quit.\n",
                );
                // Re-prompt at the hub; the loop redraws it.
                let _ = io.prompt("Press Enter to return to the hub: ")?;
            }
        }
    }
}

/// Summary + destructive confirmation + progress + done.
/// Returns `None` to go back to the hub (confirmation not
/// given, or install failed and the operator chose the hub).
fn summary_and_install(
    io: &mut dyn WizardIo,
    state: &HubState,
    execute: &mut HubExecutor<'_>,
) -> Result<Option<HubOutcome>, WizardError> {
    let Some(answers) = state.answers() else {
        return Ok(None);
    };
    let disk = &answers.disk;
    io.say(&header("Summary"));
    io.say(&state.hub_text());
    io.say(&format!(
        "\nWARNING: {} ({}) will be ERASED completely.\n\
         Every partition and file on it is destroyed and\n\
         replaced with Oxidation Pure (ESP 512 MiB, root-a/root-b\n\
         {} MiB each, var the rest). This cannot be undone.\n\n\
         To confirm, type the disk name exactly: {}\n\
         Anything else returns to the hub, nothing written.\n\n",
        disk.path.display(),
        disk.describe(),
        hub_root_mib(disk.size_mib()),
        disk.name
    ));
    let confirm = io.prompt(&format!("Type {} to erase and install: ", disk.name))?;
    if confirm.trim() != disk.name {
        io.say("\nConfirmation did not match; nothing was written.\n");
        let _ = io.prompt("Press Enter to return to the hub: ")?;
        return Ok(None);
    }
    io.say(&header("Installing"));
    io.say(&format!(
        "Installing Oxidation Pure to {}...\n\
         Do not power off. Progress:\n\n",
        disk.path.display()
    ));
    let mut progress = |line: &str| {
        io.say(&format!("{line}\n"));
    };
    let report = match execute(&answers, &mut progress) {
        Ok(report) => report,
        Err(error) => {
            io.say(&format!(
                "\nInstallation did not finish.\nWhat failed: {error}\n\n\
                 The destination disk may be partly written; do not\n\
                 boot from it. Fix the cause and run the installer\n\
                 again, or continue live / trial. Nothing else was\n\
                 changed.\n\n"
            ));
            let _ = io.prompt("Press Enter to return to the hub: ")?;
            return Ok(None);
        }
    };
    io.say(&header("Done"));
    io.say(&format!(
        "Oxidation Pure is installed on {}.\n\n\
         \x20 hostname:   {}\n\
         \x20 admin user: {}\n\
         \x20 layout:     ESP {} MiB, root-a/root-b {} MiB each, var {} MiB\n\
         \x20 login:      console password you set{}\n\n\
         Remove the install media, then reboot into the\n\
         installed system. First boot generates the SSH host\n\
         key on var; nothing about this live session carries over.\n\n\
         \x20 1) Reboot now (remove install media first)\n\
         \x20 2) Continue live / trial for this boot\n\n",
        report.target.display(),
        report.hostname,
        report.admin_user,
        report.esp_mib,
        report.root_mib,
        report.var_mib,
        if report.admin_keys > 0 {
            " + SSH key"
        } else {
            ""
        }
    ));
    for attempt in 0..MAX_ATTEMPTS {
        let choice = io.prompt("Choose 1 or 2 [1]: ")?;
        match choice.trim() {
            "" | "1" => return Ok(Some(HubOutcome::InstalledReboot(report))),
            "2" => return Ok(Some(HubOutcome::InstalledContinueLive(report))),
            _ => {
                io.say(&format!(
                    "  Enter 1 or 2; {}.\n",
                    if attempt + 1 < MAX_ATTEMPTS {
                        "try again"
                    } else {
                        "rebooting is the default"
                    }
                ));
            }
        }
    }
    Ok(Some(HubOutcome::InstalledReboot(report)))
}

/// Payload paths for a hub install from a live root, for
/// callers that build the plan themselves.
pub fn live_payload_paths(live_root: &std::path::Path) -> (PathBuf, PathBuf) {
    let payload = live_root.join(crate::install::INSTALLER_PAYLOAD_DIR.trim_start_matches('/'));
    (payload.join("oxidation-boot.efi"), payload.join("vmlinuz"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    struct MockIo {
        answers: VecDeque<Result<String, WizardError>>,
        secrets: VecDeque<Result<String, WizardError>>,
        said: String,
    }
    impl MockIo {
        fn new(answers: &[&str], secrets: &[&str]) -> Self {
            Self {
                answers: answers.iter().map(|s| Ok(s.to_string())).collect(),
                secrets: secrets.iter().map(|s| Ok(s.to_string())).collect(),
                said: String::new(),
            }
        }
    }
    impl WizardIo for MockIo {
        fn say(&mut self, text: &str) {
            self.said.push_str(text);
        }
        fn prompt(&mut self, text: &str) -> Result<String, WizardError> {
            self.said.push_str(text);
            self.answers.pop_front().unwrap_or(Err(WizardError::Eof))
        }
        fn prompt_secret(&mut self, text: &str) -> Result<String, WizardError> {
            self.said.push_str(text);
            self.secrets.pop_front().unwrap_or(Err(WizardError::Eof))
        }
    }

    fn disks() -> Vec<DiskInfo> {
        vec![
            DiskInfo {
                name: "vda".to_string(),
                path: PathBuf::from("/dev/vda"),
                size_bytes: 8192 * 1024 * 1024,
                model: "QEMU HARDDISK".to_string(),
                serial: "QM00001".to_string(),
                removable: false,
                excluded: None,
            },
            DiskInfo {
                name: "sdb".to_string(),
                path: PathBuf::from("/dev/sdb"),
                size_bytes: 16384 * 1024 * 1024,
                model: "Ventoy".to_string(),
                serial: String::new(),
                removable: true,
                excluded: Some("boot/seed media (label VENTOY)".to_string()),
            },
        ]
    }

    fn fake_report(answers: &HubAnswers) -> InstallReport {
        InstallReport {
            target: answers.disk.path.clone(),
            hostname: answers.hostname.clone(),
            admin_user: answers.admin_user.clone(),
            admin_keys: 0,
            console_password: true,
            secure_boot: false,
            block_device: true,
            disk_mib: answers.disk.size_mib(),
            esp_mib: 512,
            root_mib: 1024,
            var_mib: 5632,
        }
    }

    #[test]
    fn hub_happy_path_installs_after_typed_disk_name() {
        // Welcome, hub->destination (Enter default), disk 1,
        // hub->network, hostname, DHCP, hub->admin, user,
        // (secrets) password twice, key blank, hub B, type vda,
        // done reboot.
        let mut io = MockIo::new(
            &[
                "", "", "1", "", "pure-01", "", "", "chris", "", "", "vda", "",
            ],
            &["correct horse battery", "correct horse battery"],
        );
        let mut executed = false;
        let outcome = run_installer_hub(&mut io, &disks(), &mut |answers, progress| {
            executed = true;
            assert_eq!(answers.disk.name, "vda");
            assert_eq!(answers.hostname, "pure-01");
            assert_eq!(answers.admin_user, "chris");
            assert!(answers.console_shadow_text.contains("$argon2id$"));
            assert!(!answers.console_shadow_text.contains("correct horse"));
            progress("[100%] Install complete.");
            Ok(fake_report(answers))
        })
        .unwrap();
        assert!(executed);
        assert!(matches!(outcome, HubOutcome::InstalledReboot(_)));
        for needle in [
            "OXIDATION PURE",
            "Welcome",
            "Installation destination",
            "Excluded (cannot be chosen)",
            "Network & hostname",
            "Admin user & password",
            "Summary",
            "will be ERASED",
            "Type vda to erase and install",
            "Installing",
            "Done",
            "Remove the install media",
        ] {
            assert!(io.said.contains(needle), "missing {needle}:\n{}", io.said);
        }
        assert!(!io.said.contains("correct horse"));
    }

    #[test]
    fn wrong_confirmation_writes_nothing_and_quit_returns_live() {
        let mut io = MockIo::new(
            &["", "", "1", "", "", "", "", "", "", "", "vdb", "", "q"],
            &["correct horse battery", "correct horse battery"],
        );
        let outcome = run_installer_hub(&mut io, &disks(), &mut |_, _| {
            panic!("executor must not run without typed confirmation")
        })
        .unwrap();
        assert_eq!(outcome, HubOutcome::BackToLive);
        assert!(io.said.contains("Confirmation did not match"));
        assert!(io.said.contains("Nothing was written"));
    }

    #[test]
    fn no_offerable_disk_explains_and_returns() {
        let only_excluded = vec![disks().remove(1)];
        let mut io = MockIo::new(&["", "", "", "q"], &[]);
        let outcome = run_installer_hub(&mut io, &only_excluded, &mut |_, _| {
            panic!("no disk, no execute")
        })
        .unwrap();
        assert_eq!(outcome, HubOutcome::BackToLive);
        assert!(io.said.contains("No installable disk was found"));
    }

    #[test]
    fn static_network_and_continue_live() {
        let mut io = MockIo::new(
            &[
                "",
                "2",
                "1",
                "3",
                "pure-02",
                "2",
                "192.168.1.50/24",
                "192.168.1.1",
                "1.1.1.1",
                "4",
                "chris",
                "",
                "b",
                "vda",
                "2",
            ],
            &["correct horse battery", "correct horse battery"],
        );
        let outcome = run_installer_hub(&mut io, &disks(), &mut |answers, _| {
            let net = answers.static_ipv4.as_ref().unwrap();
            assert_eq!(net.addr.to_string(), "192.168.1.50");
            assert_eq!(net.prefix, 24);
            Ok(fake_report(answers))
        })
        .unwrap();
        assert!(matches!(outcome, HubOutcome::InstalledContinueLive(_)));
    }
}
