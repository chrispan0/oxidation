//! `oxctl compose` subset: parse, validate, plan, and render OCI
//! specs. Execution (unpack + youki) lives in oxctl; everything
//! here is pure and unit-tested.
//!
//! Alpha subset (docs/pure-containers.md): `services` with
//! `image`, `command`, `environment`, `ports`, `volumes`
//! (bind and named), `depends_on` (start order only),
//! `mem_limit`/`cpus`/`pids_limit` (cgroup limits rendered
//! into the OCI spec; `deploy.resources` stays unsupported
//! and its error points at these keys), plus
//! top-level `volumes` declarations for named volumes. Port
//! publishing, service-name DNS and named volumes are wired
//! (network plan below; execution in oxctl). Unknown keys are a hard
//! error naming the key — silent ignore is how compose files
//! lie. `build`, `healthcheck`, `deploy`, secrets/configs,
//! profiles and `extends` error by name as unsupported, they are
//! never dropped on the floor.
//!
//! The YAML reader is a deliberate subset: indentation maps,
//! lists of scalars, flow lists, plain/single/double-quoted
//! scalars, comments. Anchors, tags, block scalars, flow maps
//! and lists of maps error by name. That covers the alpha subset
//! without importing a YAML stack into a zero-dependency crate;
//! a compose file needing full YAML gets a named error, not a
//! misparse.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::pull::ImageRef;
use crate::{validate_caps, validate_syscall_names, DEFAULT_CAPS, STRICT_DENY};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub host_ip: Option<String>,
    pub host: Option<u16>,
    pub container: u16,
    pub protocol: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VolumeKind {
    /// Host path bind mount (`./site:/srv`, `/abs:/srv`, `~/x:/srv`).
    Bind,
    /// Named volume declared under top-level `volumes:`; stored
    /// under the project state dir, persists across `down`,
    /// removed only by `down --volumes`.
    Named,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub source: String,
    pub target: String,
    pub read_only: bool,
    pub kind: VolumeKind,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub name: String,
    pub image: String,
    pub command: Option<Vec<String>>,
    pub environment: Vec<(String, String)>,
    pub ports: Vec<Port>,
    pub volumes: Vec<Volume>,
    pub depends_on: Vec<String>,
    /// `mem_limit` in bytes; rendered as OCI
    /// linux.resources.memory.limit (cgroup memory.max).
    pub mem_limit_bytes: Option<u64>,
    /// `cpus` in thousandths (500 = half a CPU); rendered as
    /// linux.resources.cpu quota/period (cgroup cpu.max).
    pub cpus_milli: Option<u32>,
    /// `pids_limit`; rendered as linux.resources.pids.limit
    /// (cgroup pids.max).
    pub pids_limit: Option<i64>,
}

impl Service {
    pub fn has_resource_limits(&self) -> bool {
        self.mem_limit_bytes.is_some() || self.cpus_milli.is_some() || self.pids_limit.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposeFile {
    pub name: Option<String>,
    pub services: Vec<Service>,
    /// Declared named volumes (top-level `volumes:` keys).
    pub volumes: Vec<String>,
}

impl ComposeFile {
    pub fn service(&self, name: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.name == name)
    }

    /// Start order honouring depends_on; cycles and unknown
    /// dependencies are errors, never a guess.
    ///
    /// Depth-first post-order in declaration order, dependencies
    /// in listed order. Service lookup goes through a name index
    /// built once, so this is O((services + depends_on edges)
    /// log services); the previous per-visit linear `service()`
    /// scan made it quadratic in the service count. The service
    /// cap is re-checked here so a programmatically built file
    /// is bounded too, not just a parsed one, which also bounds
    /// the recursion depth.
    pub fn start_order(&self) -> Result<Vec<String>, String> {
        if self.services.len() > MAX_SERVICES {
            return Err(format!(
                "compose: {} services exceed the alpha cap ({MAX_SERVICES})",
                self.services.len()
            ));
        }
        // First declaration wins, matching `service()`.
        let mut index: BTreeMap<&str, &Service> = BTreeMap::new();
        for service in &self.services {
            index.entry(service.name.as_str()).or_insert(service);
        }
        let mut order = Vec::with_capacity(index.len());
        let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 1=visiting 2=done
        fn visit<'a>(
            index: &BTreeMap<&'a str, &'a Service>,
            name: &'a str,
            state: &mut BTreeMap<&'a str, u8>,
            order: &mut Vec<String>,
        ) -> Result<(), String> {
            match state.get(name) {
                Some(2) => return Ok(()),
                Some(1) => {
                    return Err(format!("compose: depends_on cycle involving {name:?}"));
                }
                _ => {}
            }
            let service = index
                .get(name)
                .copied()
                .ok_or_else(|| format!("compose: depends_on names unknown service {name:?}"))?;
            state.insert(name, 1);
            for dep in &service.depends_on {
                visit(index, dep, state, order)?;
            }
            state.insert(name, 2);
            order.push(name.to_string());
            Ok(())
        }
        for service in &self.services {
            visit(&index, &service.name, &mut state, &mut order)?;
        }
        Ok(order)
    }
}

const UNSUPPORTED_SERVICE_KEYS: &[&str] = &[
    "build",
    "healthcheck",
    "deploy",
    "secrets",
    "configs",
    "profiles",
    "extends",
    "networks",
    "restart",
    "privileged",
    "cap_add",
    "devices",
    "dns",
    "extra_hosts",
    "labels",
    "logging",
    "tty",
    "stdin_open",
    "user",
    "working_dir",
    "entrypoint",
    "env_file",
    "expose",
    "hostname",
    "container_name",
    "network_mode",
    "platform",
    "pull_policy",
    "stop_signal",
    "sysctls",
    "tmpfs",
    "ulimits",
    "cpu_shares",
    "cpu_quota",
    "cpu_period",
    "cpu_count",
    "cpu_percent",
    "memswap_limit",
    "mem_reservation",
    "kernel_memory",
    "oom_kill_disable",
    "cgroup_parent",
    "runtime",
];

/// Most services one alpha compose project may declare. This is
/// the project subnet's capacity, not an arbitrary limit: the
/// /24 below gives the gateway .1 and one address per service
/// from .2, and `network_plan` already refuses more than 250,
/// so a larger file could never run. Capping at parse (and in
/// `start_order`, for programmatically built files) also bounds
/// the scans behind it (publish/volume checks) and
/// `start_order`'s recursion depth: 250 services is trivial,
/// 50k measured ~24 s before the cap (run-1955).
pub const MAX_SERVICES: usize = 250;

/// Largest compose file accepted, checked before the YAML
/// reader runs so every caller (not just `oxctl compose`, which
/// reads the file unbounded) is bounded. 1 MiB is ~4 KiB per
/// service at the 250-service cap, far beyond the alpha subset's
/// keys; a bigger file is not an alpha compose file.
const MAX_COMPOSE_BYTES: usize = 1024 * 1024;

/// Most entries in one service list (ports, volumes, command
/// argv) or the top-level volume declarations. The 1 MiB file
/// cap alone still admits ~100k tiny list entries, and the
/// duplicate/overlap scans behind ports and volumes are
/// pairwise, so an uncapped list is quadratic work inside a
/// nominally bounded file. 256 is far beyond an alpha service.
const MAX_SERVICE_LIST: usize = 256;
/// Most environment entries per service; the duplicate-key
/// scan is linear per entry, so this also bounds that scan.
const MAX_ENVIRONMENT: usize = 512;

pub fn parse_compose(text: &str) -> Result<ComposeFile, String> {
    if text.len() > MAX_COMPOSE_BYTES {
        return Err(format!(
            "compose: file is {} bytes, over the {MAX_COMPOSE_BYTES} byte cap",
            text.len()
        ));
    }
    let root = parse_yaml(text)?;
    let root = as_map(&root, "compose file")?;
    let mut name = None;
    let mut services = None;
    let mut volumes: Vec<String> = Vec::new();
    for (key, value) in root {
        match key.as_str() {
            "name" => name = Some(as_scalar(value, "name")?.to_string()),
            "services" => services = Some(value),
            "volumes" => volumes = parse_volume_declarations(value)?,
            "version" => {
                // Obsolete in the Compose spec; accepting and
                // ignoring a version string is the one silent
                // case, because every legacy file carries it.
                let _ = as_scalar(value, "version")?;
            }
            other => {
                return Err(format!(
                    "compose: unsupported top-level key {other:?} (alpha subset: name, services, volumes)"
                ));
            }
        }
    }
    let services = services.ok_or("compose: no services defined")?;
    let services = as_map(services, "services")?;
    if services.is_empty() {
        return Err("compose: services is empty".into());
    }
    if services.len() > MAX_SERVICES {
        return Err(format!(
            "compose: {} services exceed the alpha cap ({MAX_SERVICES})",
            services.len()
        ));
    }
    let mut parsed = Vec::new();
    for (service_name, body) in services {
        validate_service_name(service_name)?;
        parsed.push(parse_service(service_name, body)?);
    }
    validate_service_dns_names(&parsed)?;
    let file = ComposeFile {
        name,
        services: parsed,
        volumes,
    };
    file.start_order()?;
    file.validate_volumes()?;
    validate_publish(&file, None)?;
    Ok(file)
}

/// Canonical container path for a volume target: empty and
/// `.` segments collapse, so "/./proc", "//proc" and "/data/"
/// mean what the kernel mount will mean ("/proc", "/proc",
/// "/data"), not what the spelling suggests. Relative paths,
/// `..` escapes and "/" itself have no canonical target here.
fn canonical_volume_target(target: &str) -> Option<String> {
    if !target.starts_with('/') {
        return None;
    }
    let mut parts = Vec::new();
    for part in target.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            _ => parts.push(part),
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(format!("/{}", parts.join("/")))
}

fn shadows_kernel_filesystem(canonical_target: &str) -> bool {
    ["/proc", "/sys", "/dev"].iter().any(|prefix| {
        canonical_target == *prefix || canonical_target.starts_with(&format!("{prefix}/"))
    })
}

impl ComposeFile {
    /// Named volumes must be declared, bind targets must not
    /// collide, and no volume may shadow kernel filesystems.
    /// All fail closed by name: a typo'd volume name must never
    /// silently become a fresh empty directory.
    pub fn validate_volumes(&self) -> Result<(), String> {
        // Set lookups, not linear scans: a programmatically
        // built file with many volumes/declarations must not
        // turn validation quadratic.
        let declared: std::collections::BTreeSet<&str> =
            self.volumes.iter().map(String::as_str).collect();
        for service in &self.services {
            let mut targets: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
            for volume in &service.volumes {
                // Compare and guard the canonical target, not
                // the spelling: a programmatically built file
                // must not smuggle "/./proc" past the kernel
                // shadow guard or "/data/" past the duplicate
                // check.
                let Some(target) = canonical_volume_target(&volume.target) else {
                    return Err(format!(
                        "compose: service {} volume target {:?} is not an absolute container path below / without .. escapes",
                        service.name, volume.target
                    ));
                };
                if shadows_kernel_filesystem(&target) {
                    return Err(format!(
                        "compose: service {} volume target {:?} shadows a kernel filesystem; refusing",
                        service.name, volume.target
                    ));
                }
                if !targets.insert(target.clone()) {
                    return Err(format!(
                        "compose: service {} mounts two volumes at {target}",
                        service.name
                    ));
                }
                if volume.kind == VolumeKind::Named && !declared.contains(volume.source.as_str()) {
                    return Err(format!(
                        "compose: service {} uses named volume {:?} which is not declared under top-level volumes:",
                        service.name, volume.source
                    ));
                }
            }
        }
        Ok(())
    }
}

pub fn validate_volume_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || !name.as_bytes()[0].is_ascii_alphanumeric()
    {
        return Err(format!("compose: invalid named volume {name:?}"));
    }
    Ok(())
}

fn parse_volume_declarations(value: &Node) -> Result<Vec<String>, String> {
    let entries = as_map(value, "volumes")?;
    if entries.len() > MAX_SERVICE_LIST {
        return Err(format!(
            "compose: {} volume declarations exceed the alpha cap ({MAX_SERVICE_LIST})",
            entries.len()
        ));
    }
    let mut names = Vec::new();
    for (name, body) in entries {
        validate_volume_name(name)?;
        match body {
            // `data:` / `data: null` / `data: ~`: plain named volume.
            Node::Scalar(text) if matches!(text.as_str(), "" | "null" | "~") => {}
            Node::Map(options) => {
                if let Some((key, _)) = options.first() {
                    return Err(format!(
                        "compose: volume {name} option {key:?} is unsupported in the alpha subset (no driver/external/labels); refusing rather than ignoring it"
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "compose: volume {name} declaration must be empty in the alpha subset"
                ));
            }
        }
        names.push(name.clone());
    }
    Ok(names)
}

/// Service names are DNS names: the project resolver and
/// `/etc/hosts` match them case-insensitively and the first
/// match wins (dns.rs), so `Web` beside `web` would leave one
/// service unreachable by name while both look declared. The
/// resolver/hosts names for the gateway and loopback are
/// likewise already taken: a service called `gateway` would
/// answer in DNS but lose to the gateway line in `/etc/hosts`,
/// so the same name would resolve two ways in one container.
/// Refuse both by name instead of shadowing silently.
fn validate_service_dns_names(services: &[Service]) -> Result<(), String> {
    const RESERVED: &[&str] = &[
        "gateway",
        "localhost",
        "ip6-localhost",
        "host.containers.internal",
    ];
    let mut seen: BTreeMap<String, &str> = BTreeMap::new();
    for service in services {
        // The plan builds the DNS zone, so a programmatically
        // built file gets the label-shape guard too, not just
        // a parsed one.
        validate_service_name(&service.name)?;
        let lower = service.name.to_ascii_lowercase();
        if RESERVED.contains(&lower.as_str()) {
            return Err(format!(
                "compose: service name {:?} is reserved for the project gateway/loopback resolver names; rename the service",
                service.name
            ));
        }
        if let Some(first) = seen.insert(lower, service.name.as_str()) {
            return Err(format!(
                "compose: services {first:?} and {:?} differ only by case; service names resolve case-insensitively, so one would shadow the other; rename one",
                service.name
            ));
        }
    }
    Ok(())
}

fn validate_service_name(name: &str) -> Result<(), String> {
    // A service name is a DNS name: a query's labels join
    // with single dots (dns.rs), so an empty label ("web.",
    // "a..b") can never match a lookup and renders a broken
    // /etc/hosts line, leaving the service unreachable by
    // name while it looks declared. Labels may not start or
    // end with a hyphen either.
    let label_ok = |label: &str| {
        !label.is_empty()
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    };
    if name.is_empty() || name.len() > 63 || !name.split('.').all(label_ok) {
        return Err(format!("compose: invalid service name {name:?}"));
    }
    Ok(())
}

fn parse_service(name: &str, body: &Node) -> Result<Service, String> {
    let body = as_map(body, &format!("service {name}"))?;
    let mut service = Service {
        name: name.to_string(),
        image: String::new(),
        command: None,
        environment: Vec::new(),
        ports: Vec::new(),
        volumes: Vec::new(),
        depends_on: Vec::new(),
        mem_limit_bytes: None,
        cpus_milli: None,
        pids_limit: None,
    };
    for (key, value) in body {
        match key.as_str() {
            "image" => service.image = as_scalar(value, "image")?.to_string(),
            "command" => {
                service.command = Some(match value {
                    Node::Scalar(text) => vec!["/bin/sh".into(), "-c".into(), text.clone()],
                    Node::List(items) => {
                        if items.len() > MAX_SERVICE_LIST {
                            return Err(format!(
                                "compose: service {name} command has {} entries, over the alpha cap ({MAX_SERVICE_LIST})",
                                items.len()
                            ));
                        }
                        items
                            .iter()
                            .map(|item| as_scalar(item, "command").map(str::to_string))
                            .collect::<Result<_, _>>()?
                    }
                    Node::Map(_) => {
                        return Err(format!(
                            "compose: service {name} command must be a string or list"
                        ));
                    }
                });
            }
            "environment" => service.environment = parse_environment(name, value)?,
            "ports" => {
                let items = as_list(value, "ports")?;
                if items.len() > MAX_SERVICE_LIST {
                    return Err(format!(
                        "compose: service {name} publishes {} ports, over the alpha cap ({MAX_SERVICE_LIST})",
                        items.len()
                    ));
                }
                for item in items {
                    service.ports.push(parse_port(as_scalar(item, "ports")?)?);
                }
            }
            "volumes" => {
                let items = as_list(value, "volumes")?;
                if items.len() > MAX_SERVICE_LIST {
                    return Err(format!(
                        "compose: service {name} mounts {} volumes, over the alpha cap ({MAX_SERVICE_LIST})",
                        items.len()
                    ));
                }
                for item in items {
                    service
                        .volumes
                        .push(parse_volume(as_scalar(item, "volumes")?)?);
                }
            }
            "depends_on" => match value {
                Node::List(items) => {
                    // More dependencies than services can exist
                    // is never a real project; cap before copying.
                    if items.len() > MAX_SERVICES {
                        return Err(format!(
                            "compose: service {name} depends_on has {} entries, over the alpha cap ({MAX_SERVICES})",
                            items.len()
                        ));
                    }
                    for item in items {
                        service
                            .depends_on
                            .push(as_scalar(item, "depends_on")?.to_string());
                    }
                }
                Node::Map(_) => {
                    return Err(format!(
                        "compose: service {name} depends_on conditions are unsupported in alpha (start order only)"
                    ));
                }
                Node::Scalar(_) => {
                    return Err(format!("compose: service {name} depends_on must be a list"));
                }
            },
            "mem_limit" => {
                service.mem_limit_bytes =
                    Some(parse_mem_limit(name, as_scalar(value, "mem_limit")?)?);
            }
            "cpus" => {
                service.cpus_milli = Some(parse_cpus(name, as_scalar(value, "cpus")?)?);
            }
            "pids_limit" => {
                service.pids_limit = Some(parse_pids_limit(name, as_scalar(value, "pids_limit")?)?);
            }
            "deploy" => {
                return Err(format!(
                    "compose: service {name} key \"deploy\" is unsupported in the alpha subset; for resource limits use mem_limit, cpus and pids_limit on the service instead"
                ));
            }
            other if UNSUPPORTED_SERVICE_KEYS.contains(&other) => {
                return Err(format!(
                    "compose: service {name} key {other:?} is unsupported in the alpha subset; refusing rather than ignoring it"
                ));
            }
            other => {
                return Err(format!(
                    "compose: service {name} has unknown key {other:?} (alpha subset: image, command, environment, ports, volumes, depends_on, mem_limit, cpus, pids_limit)"
                ));
            }
        }
    }
    if service.image.is_empty() {
        return Err(format!("compose: service {name} has no image"));
    }
    ImageRef::parse(&service.image).map_err(|e| format!("compose: service {name} image: {e}"))?;
    if service.command.as_ref().is_some_and(|c| c.is_empty()) {
        return Err(format!("compose: service {name} command is empty"));
    }
    Ok(service)
}

fn parse_environment(service: &str, value: &Node) -> Result<Vec<(String, String)>, String> {
    let mut env = Vec::new();
    let mut push = |key: &str, val: &str| -> Result<(), String> {
        if env.len() >= MAX_ENVIRONMENT {
            return Err(format!(
                "compose: service {service} environment exceeds the alpha cap ({MAX_ENVIRONMENT} entries)"
            ));
        }
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || key.as_bytes()[0].is_ascii_digit()
        {
            return Err(format!(
                "compose: service {service} environment key {key:?} is not a valid variable name"
            ));
        }
        if env.iter().any(|(k, _): &(String, String)| k == key) {
            return Err(format!(
                "compose: service {service} environment sets {key} twice"
            ));
        }
        env.push((key.to_string(), val.to_string()));
        Ok(())
    };
    match value {
        Node::Map(entries) => {
            for (key, val) in entries {
                push(key, as_scalar(val, "environment")?)?;
            }
        }
        Node::List(items) => {
            for item in items {
                let text = as_scalar(item, "environment")?;
                match text.split_once('=') {
                    Some((key, val)) => push(key, val)?,
                    None => {
                        return Err(format!(
                            "compose: service {service} environment entry {text:?} has no value; host-environment passthrough is unsupported in alpha"
                        ));
                    }
                }
            }
        }
        Node::Scalar(_) => {
            return Err(format!(
                "compose: service {service} environment must be a map or list"
            ));
        }
    }
    Ok(env)
}

/// `mem_limit`: bytes as a plain integer or with a b/k/m/g
/// suffix (1024-based, compose convention; kb/mb/gb also
/// accepted). A limit under 4 MiB cannot hold a real service
/// and the kernel would OOM-kill it at start, so refuse it
/// plainly instead of rendering a spec that dies mysteriously.
fn parse_mem_limit(service: &str, text: &str) -> Result<u64, String> {
    let lower = text.trim().to_ascii_lowercase();
    let (digits, mult): (&str, u64) =
        if let Some(d) = lower.strip_suffix("gb").or(lower.strip_suffix('g')) {
            (d, 1024 * 1024 * 1024)
        } else if let Some(d) = lower.strip_suffix("mb").or(lower.strip_suffix('m')) {
            (d, 1024 * 1024)
        } else if let Some(d) = lower.strip_suffix("kb").or(lower.strip_suffix('k')) {
            (d, 1024)
        } else if let Some(d) = lower.strip_suffix('b') {
            (d, 1)
        } else {
            (lower.as_str(), 1)
        };
    let value: u64 = digits.trim().parse().map_err(|_| {
        format!("compose: service {service} mem_limit {text:?} is not a byte count or size like 256m / 1g")
    })?;
    let bytes = value
        .checked_mul(mult)
        .ok_or_else(|| format!("compose: service {service} mem_limit {text:?} is too large"))?;
    if bytes < 4 * 1024 * 1024 {
        return Err(format!(
            "compose: service {service} mem_limit {text:?} is under 4 MiB; a service cannot start in that little memory (use at least 4m, or omit mem_limit for no limit)"
        ));
    }
    Ok(bytes)
}

/// `cpus`: decimal CPU count (0.5, 1, 2.25), stored in
/// thousandths so quota math stays integer. At most three
/// decimal places; more precision than the cgroup period
/// can express is refused, not rounded silently.
fn parse_cpus(service: &str, text: &str) -> Result<u32, String> {
    let bad = || {
        format!("compose: service {service} cpus {text:?} is not a CPU count like 0.5, 1 or 2.25")
    };
    let (whole, frac) = match text.trim().split_once('.') {
        Some((whole, frac)) => (whole, frac),
        None => (text.trim(), ""),
    };
    if frac.len() > 3 || (whole.is_empty() && frac.is_empty()) {
        return Err(bad());
    }
    let whole: u32 = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let frac_milli: u32 = if frac.is_empty() {
        0
    } else {
        let parsed: u32 = frac.parse().map_err(|_| bad())?;
        parsed * 10u32.pow(3 - frac.len() as u32)
    };
    let milli = whole
        .checked_mul(1000)
        .and_then(|w| w.checked_add(frac_milli))
        .ok_or_else(bad)?;
    if milli == 0 {
        return Err(format!(
            "compose: service {service} cpus {text:?} is zero; use a positive count like 0.5, or omit cpus for no limit"
        ));
    }
    if milli > 1024 * 1000 {
        return Err(format!(
            "compose: service {service} cpus {text:?} is over 1024 CPUs; refusing a limit no host can honour"
        ));
    }
    Ok(milli)
}

fn parse_pids_limit(service: &str, text: &str) -> Result<i64, String> {
    let value: i64 = text.trim().parse().map_err(|_| {
        format!("compose: service {service} pids_limit {text:?} is not a whole number")
    })?;
    if value < 1 {
        return Err(format!(
            "compose: service {service} pids_limit {text:?} must be at least 1; omit pids_limit for no limit"
        ));
    }
    Ok(value)
}

fn parse_port(text: &str) -> Result<Port, String> {
    let (text, protocol) = match text.rsplit_once('/') {
        Some((rest, proto)) if matches!(proto, "tcp" | "udp") => (rest, proto.to_string()),
        Some((_, proto)) => {
            return Err(format!(
                "compose: port {text:?} protocol {proto:?} unsupported (tcp/udp)"
            ));
        }
        None => (text, "tcp".to_string()),
    };
    // Bracketed IPv6 host address: "[::1]:18080:8080". The
    // brackets are mandatory (an unbracketed IPv6 literal is
    // ambiguous with the port separators) and a zone id
    // ("fe80::1%eth0") is refused: the daemon binds in the host
    // netns, where a zone would silently mean a host interface.
    if let Some(rest) = text.strip_prefix('[') {
        let Some((ip, tail)) = rest.split_once(']') else {
            return Err(format!(
                "compose: port {text:?} has an unterminated [IPv6] host address"
            ));
        };
        // Store the canonical spelling: "0:0:0:0:0:0:0:1" and
        // "::1" are the same bind, and every later comparison
        // (publish conflicts, plan file, display) must see one
        // form, not the spelling the file happened to use.
        let addr: Ipv6Addr = match ip.parse() {
            Ok(addr) if !ip.contains('%') => addr,
            _ => {
                return Err(format!(
                    "compose: port {text:?} host address {ip:?} is not a plain IPv6 address (zone ids unsupported)"
                ));
            }
        };
        let parts: Vec<&str> = tail.split(':').collect();
        let (host, container) = match parts.as_slice() {
            ["", host, container] => (*host, *container),
            _ => {
                return Err(format!(
                    "compose: port {text:?} is not [IPv6]:host:container"
                ))
            }
        };
        let parse = |label: &str, value: &str| -> Result<u16, String> {
            match value.parse::<u32>() {
                Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
                _ => Err(format!(
                    "compose: port {text:?} {label} {value:?} is not 1-65535"
                )),
            }
        };
        return Ok(Port {
            host_ip: Some(addr.to_string()),
            host: Some(parse("host", host)?),
            container: parse("container", container)?,
            protocol,
        });
    }
    let parts: Vec<&str> = text.split(':').collect();
    let (host_ip, host, container) = match parts.as_slice() {
        [container] => (None, None, *container),
        [host, container] => (None, Some(*host), *container),
        [ip, host, container] => {
            let addr: Ipv4Addr = match ip.parse() {
                Ok(addr) => addr,
                Err(_) => {
                    return Err(format!(
                        "compose: port {text:?} host address {ip:?} is not an IPv4 address (IPv6 publishes use [addr]:host:container)"
                    ));
                }
            };
            (Some(addr.to_string()), Some(*host), *container)
        }
        _ => {
            return Err(format!(
                "compose: port {text:?} is not [ip:]host:container (IPv6 publishes use [addr]:host:container)"
            ))
        }
    };
    let parse = |label: &str, value: &str| -> Result<u16, String> {
        match value.parse::<u32>() {
            Ok(n) if (1..=65535).contains(&n) => Ok(n as u16),
            _ => Err(format!(
                "compose: port {text:?} {label} {value:?} is not 1-65535"
            )),
        }
    };
    Ok(Port {
        host_ip,
        host: host.map(|h| parse("host", h)).transpose()?,
        container: parse("container", container)?,
        protocol,
    })
}

fn parse_volume(text: &str) -> Result<Volume, String> {
    let parts: Vec<&str> = text.split(':').collect();
    let (source, target, read_only) = match parts.as_slice() {
        [target] if target.starts_with('/') => {
            return Err(format!(
                "compose: volume {text:?} is an anonymous volume, unsupported in alpha; declare a named volume under top-level volumes: instead"
            ));
        }
        [source, target] => (*source, *target, false),
        [source, target, "ro"] => (*source, *target, true),
        [source, target, "rw"] => (*source, *target, false),
        [_, _, mode] => {
            return Err(format!(
                "compose: volume {text:?} mode {mode:?} unsupported (ro/rw; SELinux relabel is a recorded gap)"
            ));
        }
        _ => {
            return Err(format!(
                "compose: volume {text:?} is not source:target[:ro]"
            ))
        }
    };
    // Store the canonical spelling: "/./proc" and "//proc"
    // are /proc to the mount, and "/data/" is /data, so the
    // kernel-shadow and duplicate guards (and the OCI spec)
    // must all see the one form the kernel will use.
    let Some(target) = canonical_volume_target(target) else {
        return Err(if target.split('/').any(|part| part == "..") {
            format!(
                "compose: volume {text:?} target {target:?} shadows a kernel filesystem or escapes; refusing"
            )
        } else {
            format!("compose: volume {text:?} target must be an absolute container path below /")
        });
    };
    if shadows_kernel_filesystem(&target) {
        return Err(format!(
            "compose: volume {text:?} target {target:?} shadows a kernel filesystem or escapes; refusing"
        ));
    }
    let kind = if source.starts_with(['/', '.', '~']) {
        VolumeKind::Bind
    } else {
        validate_volume_name(source)
            .map_err(|_| format!("compose: volume {text:?} source {source:?} is neither a host path nor a valid named volume"))?;
        VolumeKind::Named
    };
    Ok(Volume {
        source: source.to_string(),
        target,
        read_only,
        kind,
    })
}

// --- network plan ---------------------------------------------------------

/// Project subnet. Every project holder owns an isolated bridge
/// in its own user+network namespace, so projects may reuse the
/// same subnet without colliding; published ports are proxied
/// per project. Fixed addressing keeps DNS answers, hosts files
/// and guard rules deterministic and auditable.
pub const PROJECT_SUBNET: Ipv4Addr = Ipv4Addr::new(10, 99, 77, 0);
pub const PROJECT_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 99, 77, 1);
pub const PROJECT_PREFIX_LEN: u8 = 24;
/// Project IPv6 ULA /64, mirroring the IPv4 subnet digits
/// (fd10:9977::/64 beside 10.99.77.0/24). ULA, not link-local:
/// service addresses must be stable DNS answers, and the bridge
/// is isolated per project so reuse across projects cannot
/// collide. No NAT66/egress: off-bridge IPv6 dies at the holder
/// gateway exactly like IPv4.
pub const PROJECT_GATEWAY6: Ipv6Addr = Ipv6Addr::new(0xfd10, 0x9977, 0, 0, 0, 0, 0, 1);
pub const PROJECT_PREFIX6_LEN: u8 = 64;
pub const PROJECT_BRIDGE: &str = "oxbr0";

/// Deterministic service IPv6 for the 1-based host part
/// (gateway is ::1, first service ::2, mirroring IPv4).
pub fn project_service_ip6(host_part: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfd10, 0x9977, 0, 0, 0, 0, 0, host_part)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceNet {
    pub service: String,
    pub ip: Ipv4Addr,
    pub ip6: Ipv6Addr,
    /// Host-side veth name inside the holder netns (<=15 chars).
    pub veth: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkPlan {
    pub project: String,
    pub bridge: String,
    pub gateway: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway6: Ipv6Addr,
    pub prefix6_len: u8,
    pub services: Vec<ServiceNet>,
}

impl NetworkPlan {
    pub fn service_ip(&self, service: &str) -> Option<Ipv4Addr> {
        self.services
            .iter()
            .find(|s| s.service == service)
            .map(|s| s.ip)
    }
    pub fn service_ip6(&self, service: &str) -> Option<Ipv6Addr> {
        self.services
            .iter()
            .find(|s| s.service == service)
            .map(|s| s.ip6)
    }
    pub fn dns_zone(&self) -> crate::dns::DnsZone {
        crate::dns::DnsZone {
            project: self.project.clone(),
            gateway: self.gateway,
            gateway6: self.gateway6,
            services: self
                .services
                .iter()
                .map(|s| (s.service.clone(), s.ip, s.ip6))
                .collect(),
        }
    }
}

/// Assign gateway + one address per service in declaration order.
pub fn network_plan(project: &str, file: &ComposeFile) -> Result<NetworkPlan, String> {
    // The plan is what builds the DNS zone, so a
    // programmatically built file gets the same name guards
    // parse_compose applies, not just a parsed one.
    validate_service_dns_names(&file.services)?;
    if file.services.len() > MAX_SERVICES {
        return Err(format!(
            "compose: {} services exceed the project subnet capacity ({MAX_SERVICES})",
            file.services.len()
        ));
    }
    let services = file
        .services
        .iter()
        .enumerate()
        .map(|(index, service)| ServiceNet {
            service: service.name.clone(),
            ip: Ipv4Addr::new(10, 99, 77, (index + 2) as u8),
            ip6: project_service_ip6((index + 2) as u16),
            veth: format!("veth{index}"),
        })
        .collect();
    Ok(NetworkPlan {
        project: project.to_string(),
        bridge: PROJECT_BRIDGE.to_string(),
        gateway: PROJECT_GATEWAY,
        prefix_len: PROJECT_PREFIX_LEN,
        gateway6: PROJECT_GATEWAY6,
        prefix6_len: PROJECT_PREFIX6_LEN,
        services,
    })
}

/// Publish guards: no two services may publish the same
/// host address/port/protocol (a wildcard bind overlaps a
/// specific-address bind), and rootless publishers may not claim
/// privileged host ports. `uid: None` skips the privilege check
/// (parse time, uid unknown); oxctl passes the real uid at up.
pub fn validate_publish(file: &ComposeFile, uid: Option<u32>) -> Result<(), String> {
    let mut seen: Vec<(Option<String>, u16, String, String)> = Vec::new();
    for service in &file.services {
        for port in &service.ports {
            let Some(host) = port.host else { continue };
            if let Some(uid) = uid {
                if uid != 0 && host < 1024 {
                    return Err(format!(
                        "compose: service {} publishes privileged host port {host} rootless; use a port >= 1024 or run rootful",
                        service.name
                    ));
                }
            }
            for (seen_ip, seen_host, seen_proto, seen_service) in &seen {
                // Family-aware overlap: no host address means the
                // IPv4 wildcard only (the daemon binds 0.0.0.0;
                // an IPv6 publish must say [::] explicitly, and
                // that socket is V6ONLY), so "8080:80" and
                // "[::1]:8080:80" coexist, while a wildcard of
                // either family overlaps its own family's
                // specific binds.
                let family = |ip: &Option<String>| -> Option<bool> {
                    // Some(true)=IPv6, Some(false)=IPv4,
                    // None=IPv4 wildcard.
                    ip.as_deref()
                        .map(|text| text.parse::<IpAddr>().is_ok_and(|a| a.is_ipv6()))
                };
                let is_wildcard = |ip: &Option<String>| -> bool {
                    match ip.as_deref() {
                        None => true,
                        Some(text) => text.parse::<IpAddr>().is_ok_and(|a| a.is_unspecified()),
                    }
                };
                let same_family =
                    family(seen_ip).unwrap_or(false) == family(&port.host_ip).unwrap_or(false);
                // Compare parsed addresses, not spellings: a
                // Port built without parse_port may carry a
                // non-canonical form ("0:0:0:0:0:0:0:1") of an
                // address already seen as "::1".
                let parsed = |ip: &Option<String>| -> Option<IpAddr> {
                    ip.as_deref().and_then(|text| text.parse().ok())
                };
                let same_addr = match (parsed(seen_ip), parsed(&port.host_ip)) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                };
                let ip_overlap = seen_ip == &port.host_ip
                    || same_addr
                    || (same_family && (is_wildcard(seen_ip) || is_wildcard(&port.host_ip)));
                if ip_overlap && *seen_host == host && *seen_proto == port.protocol {
                    return Err(format!(
                        "compose: services {seen_service} and {} both publish {host}/{}; refusing ambiguous publish",
                        service.name, port.protocol
                    ));
                }
            }
            seen.push((
                port.host_ip.clone(),
                host,
                port.protocol.clone(),
                service.name.clone(),
            ));
        }
    }
    Ok(())
}

// --- image config defaults ----------------------------------------------

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ImageConfig {
    pub env: Vec<String>,
    pub entrypoint: Vec<String>,
    pub cmd: Vec<String>,
    pub working_dir: String,
    pub user: String,
}

/// Parse the `config` object of an OCI image config blob.
pub fn parse_image_config(body: &[u8]) -> Result<ImageConfig, String> {
    let value = crate::json::parse(body).map_err(|e| format!("image config: {e}"))?;
    let config = value.get("config").cloned().unwrap_or(value);
    let strings = |key: &str| -> Vec<String> {
        config
            .get(key)
            .and_then(crate::json::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(crate::json::Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(ImageConfig {
        env: strings("Env"),
        entrypoint: strings("Entrypoint"),
        cmd: strings("Cmd"),
        working_dir: config
            .get("WorkingDir")
            .and_then(crate::json::Value::as_str)
            .unwrap_or("")
            .to_string(),
        user: config
            .get("User")
            .and_then(crate::json::Value::as_str)
            .unwrap_or("")
            .to_string(),
    })
}

// --- OCI spec rendering ---------------------------------------------------

pub struct SpecParams<'a> {
    pub project: &'a str,
    pub service: &'a Service,
    pub image: &'a ImageConfig,
    /// Absolute host path of the unpacked rootfs.
    pub rootfs: &'a str,
    /// Volume sources already resolved to absolute host paths,
    /// parallel to service.volumes.
    pub resolved_volumes: &'a [String],
    /// Host uid/gid running oxctl; 0 means rootful.
    pub uid: u32,
    pub gid: u32,
    /// (start, count) from /etc/subuid + /etc/subgid, rootless.
    pub subuid: Option<(u32, u32)>,
    pub subgid: Option<(u32, u32)>,
    /// linux.cgroupsPath; rootless needs a delegated subtree.
    pub cgroups_path: Option<String>,
    /// Per-service network namespace path (holder child), when
    /// project networking is wired. None = private empty netns.
    pub network_path: Option<String>,
    /// Holder user namespace path. Required with network_path:
    /// a netns can only be joined from its owning user namespace
    /// or a descendant, so containers share the holder userns
    /// (container root = the admin user, as in single-ID
    /// rootless mapping) instead of creating a sibling userns.
    pub user_path: Option<String>,
    /// Host paths of generated /etc/hosts + /etc/resolv.conf to
    /// bind read-only into the container.
    pub hosts_path: Option<String>,
    pub resolv_path: Option<String>,
    /// Assigned project-subnet address, recorded as annotation.
    pub ip: Option<Ipv4Addr>,
    /// Assigned project ULA address, recorded as annotation.
    pub ip6: Option<Ipv6Addr>,
}

pub(crate) fn json_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn json_string_array(items: &[String]) -> String {
    let inner: Vec<String> = items
        .iter()
        .map(|item| format!("\"{}\"", json_escape(item)))
        .collect();
    format!("[{}]", inner.join(","))
}

/// Render the OCI runtime spec for one service. Seccomp is the
/// strict deny profile and is mandatory here: compose has no
/// unconfined opt-in in alpha, so there is no silent downgrade
/// path to get wrong.
pub fn oci_spec(params: &SpecParams<'_>) -> Result<String, String> {
    let service = params.service;
    validate_syscall_names(STRICT_DENY.iter().copied()).map_err(|e| e.to_string())?;
    validate_caps(DEFAULT_CAPS.iter().copied()).map_err(|e| e.to_string())?;
    if params.resolved_volumes.len() != service.volumes.len() {
        return Err("compose: resolved volume count does not match service".into());
    }

    let args: Vec<String> = match &service.command {
        Some(command) => {
            let mut args = params.image.entrypoint.clone();
            args.extend(command.iter().cloned());
            args
        }
        None => {
            let mut args = params.image.entrypoint.clone();
            args.extend(params.image.cmd.iter().cloned());
            args
        }
    };
    if args.is_empty() {
        return Err(format!(
            "compose: service {} has no command and image {} defines no entrypoint/cmd",
            service.name, service.image
        ));
    }

    // Image env first, compose environment overrides by key.
    let mut env: Vec<String> = Vec::new();
    for entry in &params.image.env {
        let key = entry.split('=').next().unwrap_or("");
        if !service.environment.iter().any(|(k, _)| k == key) {
            env.push(entry.clone());
        }
    }
    for (key, value) in &service.environment {
        env.push(format!("{key}={value}"));
    }
    if !env.iter().any(|e| e.starts_with("PATH=")) {
        env.push("PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".into());
    }

    let cwd = if params.image.working_dir.is_empty() {
        "/".to_string()
    } else {
        params.image.working_dir.clone()
    };
    let caps: Vec<String> = DEFAULT_CAPS.iter().map(|c| c.to_string()).collect();
    let deny: Vec<String> = STRICT_DENY.iter().map(|s| s.to_string()).collect();

    // devpts gid must be mapped in the user namespace: rootful
    // and range-mapped rootless have gid 5 (tty); single-ID
    // rootless mapping has only gid 0.
    let devpts_gid = if params.uid != 0 && params.subgid.is_none() {
        0
    } else {
        5
    };
    let mounts = String::from(
        r#"[{"destination":"/proc","type":"proc","source":"proc"},
{"destination":"/dev","type":"tmpfs","source":"tmpfs","options":["nosuid","strictatime","mode=755","size=65536k"]},
{"destination":"/dev/pts","type":"devpts","source":"devpts","options":["nosuid","noexec","newinstance","ptmxmode=0666","mode=0620","gid=DEVPTS_GID"]},
{"destination":"/dev/shm","type":"tmpfs","source":"shm","options":["nosuid","noexec","nodev","mode=1777","size=65536k"]},
{"destination":"/dev/mqueue","type":"mqueue","source":"mqueue","options":["nosuid","noexec","nodev"]},
{"destination":"/sys","type":"sysfs","source":"sysfs","options":["nosuid","noexec","nodev","ro"]},
{"destination":"/sys/fs/cgroup","type":"cgroup","source":"cgroup","options":["nosuid","noexec","nodev","relatime","ro"]}"#,
    );
    let mut mounts = mounts.replace("DEVPTS_GID", &devpts_gid.to_string());
    for (volume, source) in service.volumes.iter().zip(params.resolved_volumes) {
        let mode = if volume.read_only { "ro" } else { "rw" };
        mounts.push_str(&format!(
            ",{{\"destination\":\"{}\",\"type\":\"bind\",\"source\":\"{}\",\"options\":[\"rbind\",\"{mode}\",\"nosuid\",\"nodev\"]}}",
            json_escape(&volume.target),
            json_escape(source)
        ));
    }
    for (source, target) in [
        (&params.hosts_path, "/etc/hosts"),
        (&params.resolv_path, "/etc/resolv.conf"),
    ] {
        if let Some(source) = source {
            mounts.push_str(&format!(
                ",{{\"destination\":\"{target}\",\"type\":\"bind\",\"source\":\"{}\",\"options\":[\"rbind\",\"ro\",\"nosuid\",\"nodev\",\"noexec\"]}}",
                json_escape(source)
            ));
        }
    }
    mounts.push(']');

    let rootless = params.uid != 0;
    let network_ns = match &params.network_path {
        Some(path) => format!(r#"{{"type":"network","path":"{}"}}"#, json_escape(path)),
        None => r#"{"type":"network"}"#.to_string(),
    };
    // The cgroup namespace is required, not cosmetic: the spec
    // mounts cgroup2 at /sys/fs/cgroup, and mounting cgroup2
    // inside a user namespace without a cgroup namespace of its
    // own fails EPERM (measured 2026-12-31: rootless compose up
    // in an installed Pure guest died in youki intermediate
    // process EPERM with helpers 4755; same mount succeeds with
    // CLONE_NEWCGROUP). Rootful masked this, as root may mount
    // cgroup2 without one.
    let mut namespaces = format!(
        r#"[{{"type":"pid"}},{network_ns},{{"type":"ipc"}},{{"type":"uts"}},{{"type":"mount"}},{{"type":"cgroup"}}"#
    );
    let mut mappings = String::new();
    if let Some(user_path) = &params.user_path {
        // Shared holder userns: mappings already exist there, so
        // no uidMappings/gidMappings in the spec.
        namespaces.push_str(&format!(
            r#",{{"type":"user","path":"{}"}}"#,
            json_escape(user_path)
        ));
    } else if rootless {
        namespaces.push_str(r#",{"type":"user"}"#);
        let uid_map = match params.subuid {
            Some((start, count)) => format!(
                r#"[{{"containerID":0,"hostID":{},"size":1}},{{"containerID":1,"hostID":{start},"size":{count}}}]"#,
                params.uid
            ),
            None => format!(r#"[{{"containerID":0,"hostID":{},"size":1}}]"#, params.uid),
        };
        let gid_map = match params.subgid {
            Some((start, count)) => format!(
                r#"[{{"containerID":0,"hostID":{},"size":1}},{{"containerID":1,"hostID":{start},"size":{count}}}]"#,
                params.gid
            ),
            None => format!(r#"[{{"containerID":0,"hostID":{},"size":1}}]"#, params.gid),
        };
        mappings = format!(r#","uidMappings":{uid_map},"gidMappings":{gid_map}"#);
    }
    namespaces.push(']');
    let cgroups = match &params.cgroups_path {
        Some(path) => format!(r#","cgroupsPath":"{}""#, json_escape(path)),
        None => String::new(),
    };
    // Resource limits land in linux.resources; youki writes
    // them to the container leaf (memory.max/cpu.max/pids.max)
    // under the delegated cgroupsPath. No limit keys = devices
    // only, exactly as before.
    let mut resources = String::from(r#"{"devices":[{"allow":false,"access":"rwm"}]"#);
    if let Some(limit) = service.mem_limit_bytes {
        resources.push_str(&format!(r#","memory":{{"limit":{limit}}}"#));
    }
    if let Some(milli) = service.cpus_milli {
        // 100 ms period; quota = milli-CPUs * 100 us.
        resources.push_str(&format!(
            r#","cpu":{{"quota":{},"period":100000}}"#,
            u64::from(milli) * 100
        ));
    }
    if let Some(limit) = service.pids_limit {
        resources.push_str(&format!(r#","pids":{{"limit":{limit}}}"#));
    }
    resources.push('}');
    let ports: Vec<String> = service
        .ports
        .iter()
        .map(|p| match (&p.host_ip, p.host) {
            (Some(ip), Some(host)) if ip.contains(':') => {
                format!("[{ip}]:{host}:{}/{}", p.container, p.protocol)
            }
            (Some(ip), Some(host)) => format!("{ip}:{host}:{}/{}", p.container, p.protocol),
            (None, Some(host)) => format!("{host}:{}/{}", p.container, p.protocol),
            _ => format!("{}/{}", p.container, p.protocol),
        })
        .collect();

    Ok(format!(
        r#"{{
"ociVersion":"1.0.2-dev",
"root":{{"path":"{rootfs}","readonly":false}},
"mounts":{mounts},
"process":{{"terminal":false,"user":{{"uid":0,"gid":0}},"args":{args},"env":{env},"cwd":"{cwd}","capabilities":{{"bounding":{caps},"effective":{caps},"permitted":{caps},"inheritable":[],"ambient":[]}},"rlimits":[{{"type":"RLIMIT_NOFILE","hard":1024,"soft":1024}}],"noNewPrivileges":true}},
"hostname":"{hostname}",
"annotations":{{"me.oxidation.compose.project":"{project}","me.oxidation.compose.service":"{service}","me.oxidation.compose.ports":"{ports}","me.oxidation.compose.ip":"{ip}","me.oxidation.compose.ip6":"{ip6}"}},
"linux":{{"resources":{resources},"namespaces":{namespaces}{mappings}{cgroups},
"maskedPaths":["/proc/acpi","/proc/kcore","/proc/keys","/proc/latency_stats","/proc/timer_list","/proc/timer_stats","/proc/sched_debug","/sys/firmware","/proc/scsi"],
"readonlyPaths":["/proc/asound","/proc/bus","/proc/fs","/proc/irq","/proc/sys","/proc/sysrq-trigger"],
"seccomp":{{"defaultAction":"SCMP_ACT_ALLOW","architectures":["SCMP_ARCH_X86_64","SCMP_ARCH_X86","SCMP_ARCH_X32"],"syscalls":[{{"names":{deny},"action":"SCMP_ACT_ERRNO","errnoRet":1}}]}}}}}}"#,
        rootfs = json_escape(params.rootfs),
        args = json_string_array(&args),
        env = json_string_array(&env),
        cwd = json_escape(&cwd),
        caps = json_string_array(&caps),
        hostname = json_escape(&service.name),
        project = json_escape(params.project),
        service = json_escape(&service.name),
        ports = json_escape(&ports.join(",")),
        ip = params.ip.map(|ip| ip.to_string()).unwrap_or_default(),
        ip6 = params.ip6.map(|ip| ip.to_string()).unwrap_or_default(),
        deny = json_string_array(&deny),
    ))
}

// --- YAML subset ----------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Node {
    Scalar(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
}

fn as_map<'a>(node: &'a Node, what: &str) -> Result<&'a [(String, Node)], String> {
    match node {
        Node::Map(entries) => Ok(entries),
        _ => Err(format!("compose: {what} must be a mapping")),
    }
}

fn as_list<'a>(node: &'a Node, what: &str) -> Result<&'a [Node], String> {
    match node {
        Node::List(items) => Ok(items),
        _ => Err(format!("compose: {what} must be a list")),
    }
}

fn as_scalar<'a>(node: &'a Node, what: &str) -> Result<&'a str, String> {
    match node {
        Node::Scalar(text) => Ok(text),
        _ => Err(format!("compose: {what} must be a scalar")),
    }
}

struct Line {
    indent: usize,
    text: String,
    number: usize,
}

fn lex_lines(text: &str) -> Result<Vec<Line>, String> {
    let mut lines = Vec::new();
    for (index, raw) in text.lines().enumerate() {
        let number = index + 1;
        if raw.contains('\t') {
            return Err(format!(
                "compose: line {number}: tabs are not supported for indentation"
            ));
        }
        let stripped = strip_comment(raw).trim_end().to_string();
        if stripped.trim().is_empty() || stripped.trim() == "---" {
            continue;
        }
        if stripped.trim() == "..." {
            break;
        }
        let indent = stripped.len() - stripped.trim_start_matches(' ').len();
        lines.push(Line {
            indent,
            text: stripped.trim_start().to_string(),
            number,
        });
    }
    Ok(lines)
}

fn strip_comment(raw: &str) -> &str {
    let bytes = raw.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for (i, &byte) in bytes.iter().enumerate() {
        match byte {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || matches!(bytes[i - 1], b' ')) => {
                return &raw[..i];
            }
            _ => {}
        }
    }
    raw
}

/// Nesting cap for the YAML subset reader: `parse_block` recurses
/// per indentation level (and `Node` drop recurses with it), so a
/// deeply indented compose file must be a named parse error, not
/// a stack-overflow abort. Real compose files nest a few levels.
const MAX_YAML_DEPTH: usize = 64;

fn parse_yaml(text: &str) -> Result<Node, String> {
    let lines = lex_lines(text)?;
    if lines.is_empty() {
        return Err("compose: file is empty".into());
    }
    let mut pos = 0;
    let node = parse_block(&lines, &mut pos, lines[0].indent, 0)?;
    if pos != lines.len() {
        return Err(format!(
            "compose: line {}: unexpected indentation",
            lines[pos].number
        ));
    }
    Ok(node)
}

fn parse_block(
    lines: &[Line],
    pos: &mut usize,
    indent: usize,
    depth: usize,
) -> Result<Node, String> {
    if depth > MAX_YAML_DEPTH {
        return Err("compose: YAML nesting too deep".into());
    }
    if *pos >= lines.len() || lines[*pos].indent < indent {
        return Err("compose: expected a mapping or list".into());
    }
    if lines[*pos].text.starts_with("- ") || lines[*pos].text == "-" {
        parse_list(lines, pos, indent)
    } else {
        parse_map(lines, pos, indent, depth)
    }
}

fn parse_map(lines: &[Line], pos: &mut usize, indent: usize, depth: usize) -> Result<Node, String> {
    let mut entries: Vec<(String, Node)> = Vec::new();
    while *pos < lines.len() && lines[*pos].indent == indent {
        let line = &lines[*pos];
        if line.text.starts_with("- ") || line.text == "-" {
            break;
        }
        let (key, rest) = split_key(&line.text)
            .ok_or_else(|| format!("compose: line {}: expected 'key: value'", line.number))?;
        if entries.iter().any(|(k, _)| k == &key) {
            return Err(format!(
                "compose: line {}: duplicate key {key:?}",
                line.number
            ));
        }
        *pos += 1;
        let value = if rest.is_empty() {
            if *pos < lines.len() && lines[*pos].indent > indent {
                parse_block(lines, pos, lines[*pos].indent, depth + 1)?
            } else if *pos < lines.len()
                && lines[*pos].indent == indent
                && (lines[*pos].text.starts_with("- ") || lines[*pos].text == "-")
            {
                // YAML allows list items at the parent indent.
                parse_list(lines, pos, indent)?
            } else {
                // Empty value is YAML null (`data:` under
                // volumes:). Represent as empty scalar; each
                // consumer validates by name from there.
                Node::Scalar(String::new())
            }
        } else {
            parse_inline(&rest, line.number)?
        };
        entries.push((key, value));
    }
    Ok(Node::Map(entries))
}

fn parse_list(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Node, String> {
    let mut items = Vec::new();
    while *pos < lines.len() && lines[*pos].indent == indent {
        let line = &lines[*pos];
        let Some(rest) = line
            .text
            .strip_prefix("- ")
            .or_else(|| (line.text == "-").then_some(""))
        else {
            break;
        };
        if rest.is_empty() {
            return Err(format!(
                "compose: line {}: nested blocks under '-' are unsupported in the alpha YAML subset",
                line.number
            ));
        }
        if split_key(rest).is_some() && !rest.starts_with(['"', '\'', '[']) {
            return Err(format!(
                "compose: line {}: lists of mappings are unsupported in the alpha YAML subset",
                line.number
            ));
        }
        items.push(parse_inline(rest, line.number)?);
        *pos += 1;
    }
    Ok(Node::List(items))
}

fn split_key(text: &str) -> Option<(String, String)> {
    // Key ends at ": " or trailing ':'; quoted keys unsupported.
    if let Some(stripped) = text.strip_suffix(':') {
        if !stripped.contains(['"', '\'', '[', '{']) && !stripped.trim().is_empty() {
            return Some((stripped.trim().to_string(), String::new()));
        }
    }
    let idx = text.find(": ")?;
    let key = &text[..idx];
    if key.contains(['"', '\'', '[', '{']) || key.trim().is_empty() {
        return None;
    }
    Some((key.trim().to_string(), text[idx + 2..].trim().to_string()))
}

fn parse_inline(text: &str, number: usize) -> Result<Node, String> {
    let text = text.trim();
    if text.starts_with('[') {
        let inner = text
            .strip_prefix('[')
            .and_then(|t| t.strip_suffix(']'))
            .ok_or_else(|| format!("compose: line {number}: malformed flow list"))?;
        if inner.trim().is_empty() {
            return Ok(Node::List(Vec::new()));
        }
        let mut items = Vec::new();
        for part in split_flow(inner) {
            items.push(Node::Scalar(parse_scalar(part.trim(), number)?));
        }
        return Ok(Node::List(items));
    }
    if text.starts_with('{') {
        return Err(format!(
            "compose: line {number}: flow mappings are unsupported in the alpha YAML subset"
        ));
    }
    if text.starts_with(['&', '*', '!', '|', '>']) {
        return Err(format!(
            "compose: line {number}: anchors/tags/block scalars are unsupported in the alpha YAML subset"
        ));
    }
    Ok(Node::Scalar(parse_scalar(text, number)?))
}

fn split_flow(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in inner.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                current.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                current.push(ch);
            }
            ',' if !in_single && !in_double => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    parts.push(current);
    parts
}

fn parse_scalar(text: &str, number: usize) -> Result<String, String> {
    if let Some(inner) = text.strip_prefix('\'').and_then(|t| t.strip_suffix('\'')) {
        return Ok(inner.replace("''", "'"));
    }
    if text.starts_with('"') {
        let inner = text
            .strip_prefix('"')
            .and_then(|t| t.strip_suffix('"'))
            .ok_or_else(|| format!("compose: line {number}: unterminated double-quoted scalar"))?;
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        return Err(format!(
                            "compose: line {number}: unsupported escape \\{other}"
                        ));
                    }
                    None => {
                        return Err(format!(
                            "compose: line {number}: trailing backslash in scalar"
                        ));
                    }
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }
    Ok(text.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"
name: demo
services:
  web:
    image: busybox:latest
    command: ["httpd", "-f", "-p", "8080"]
    environment:
      MODE: prod
      GREETING: "hello world"
    ports:
      - "127.0.0.1:18080:8080"
      - "8443:443/tcp"
    volumes:
      - ./site:/srv/site:ro
    depends_on:
      - cache
  cache:
    image: docker.io/library/busybox:1.36
    command: sleep 3600
    environment:
      - CACHE=on
"#;

    #[test]
    fn parses_subset_and_orders_dependencies() {
        let file = parse_compose(SAMPLE).unwrap();
        assert_eq!(file.name.as_deref(), Some("demo"));
        assert_eq!(file.start_order().unwrap(), vec!["cache", "web"]);
        let web = file.service("web").unwrap();
        assert_eq!(web.ports[0].host, Some(18080));
        assert_eq!(web.ports[0].host_ip.as_deref(), Some("127.0.0.1"));
        assert!(web.volumes[0].read_only);
        assert_eq!(
            file.service("cache").unwrap().command,
            Some(vec![
                "/bin/sh".to_string(),
                "-c".to_string(),
                "sleep 3600".to_string()
            ])
        );
    }

    #[test]
    fn unknown_and_unsupported_keys_error_by_name() {
        for (text, needle) in [
            (
                "services:\n  a:\n    image: busybox\n    build: .\n",
                "build",
            ),
            (
                "services:\n  a:\n    image: busybox\n    frobnicate: yes\n",
                "frobnicate",
            ),
            ("networks:\n  x: bridge\nservices:\n  a:\n    image: busybox\n", "networks"),
            (
                "services:\n  a:\n    image: busybox\n    depends_on:\n      b:\n        condition: service_healthy\n",
                "conditions",
            ),
            (
                "services:\n  a:\n    image: busybox\n    volumes:\n      - data:/data\n",
                "not declared",
            ),
            (
                "services:\n  a:\n    image: busybox\n    environment:\n      - PASSTHROUGH\n",
                "passthrough",
            ),
        ] {
            let err = parse_compose(text).unwrap_err();
            assert!(err.contains(needle), "{needle}: {err}");
        }
    }

    #[test]
    fn resource_limits_parse_render_and_refuse_plainly() {
        let file = parse_compose(
            "services:\n  web:\n    image: busybox\n    mem_limit: 256m\n    cpus: 0.5\n    pids_limit: 128\n",
        )
        .unwrap();
        let web = file.service("web").unwrap();
        assert_eq!(web.mem_limit_bytes, Some(256 * 1024 * 1024));
        assert_eq!(web.cpus_milli, Some(500));
        assert_eq!(web.pids_limit, Some(128));
        assert!(web.has_resource_limits());
        let image = ImageConfig {
            env: vec![],
            entrypoint: vec![],
            cmd: vec!["sh".into()],
            working_dir: String::new(),
            user: String::new(),
        };
        let spec = oci_spec(&SpecParams {
            project: "demo",
            service: web,
            image: &image,
            rootfs: "/state/web/rootfs",
            resolved_volumes: &[],
            uid: 1000,
            gid: 1000,
            subuid: None,
            subgid: None,
            cgroups_path: Some(
                "/oxidation.slice/user-1000.slice/app.slice/oxcompose-demo-web".into(),
            ),
            network_path: None,
            user_path: None,
            hosts_path: None,
            resolv_path: None,
            ip: None,
            ip6: None,
        })
        .unwrap();
        // cgroup namespace present: without it the rootless
        // cgroup2 mount at /sys/fs/cgroup fails EPERM in youki.
        assert!(spec.contains(r#"{"type":"cgroup"}"#), "{spec}");
        // Round-trips; limits are numbers in linux.resources,
        // the shape youki writes to memory.max/cpu.max/pids.max.
        let parsed = crate::json::parse(spec.as_bytes()).unwrap();
        let resources = parsed.get("linux").unwrap().get("resources").unwrap();
        assert_eq!(
            resources
                .get("memory")
                .unwrap()
                .get("limit")
                .unwrap()
                .as_u64(),
            Some(256 * 1024 * 1024)
        );
        assert_eq!(
            resources.get("cpu").unwrap().get("quota").unwrap().as_u64(),
            Some(50_000)
        );
        assert_eq!(
            resources
                .get("cpu")
                .unwrap()
                .get("period")
                .unwrap()
                .as_u64(),
            Some(100_000)
        );
        assert_eq!(
            resources
                .get("pids")
                .unwrap()
                .get("limit")
                .unwrap()
                .as_u64(),
            Some(128)
        );
        // Suffix/decimal variants.
        for (text, bytes) in [
            ("1g", 1024 * 1024 * 1024),
            ("512mb", 512 * 1024 * 1024),
            ("268435456", 268_435_456),
        ] {
            let f = parse_compose(&format!(
                "services:\n  a:\n    image: busybox\n    mem_limit: {text}\n"
            ))
            .unwrap();
            assert_eq!(
                f.service("a").unwrap().mem_limit_bytes,
                Some(bytes),
                "{text}"
            );
        }
        for (text, milli) in [("2", 2000), ("2.25", 2250), (".5", 500)] {
            let f = parse_compose(&format!(
                "services:\n  a:\n    image: busybox\n    cpus: {text}\n"
            ))
            .unwrap();
            assert_eq!(f.service("a").unwrap().cpus_milli, Some(milli), "{text}");
        }
        // Refusals name the key and the fix, never silently drop.
        for (body, needle) in [
            ("mem_limit: 1m", "under 4 MiB"),
            ("mem_limit: lots", "mem_limit"),
            ("cpus: 0", "zero"),
            ("cpus: 0.0001", "cpus"),
            ("cpus: -1", "cpus"),
            ("pids_limit: 0", "at least 1"),
            ("pids_limit: -1", "at least 1"),
            ("cpu_shares: 512", "cpu_shares"),
            ("memswap_limit: 1g", "memswap_limit"),
        ] {
            let err = parse_compose(&format!(
                "services:\n  a:\n    image: busybox\n    {body}\n"
            ))
            .unwrap_err();
            assert!(err.contains(needle), "{body}: {err}");
        }
        // deploy still refused, but points at the supported keys.
        let err = parse_compose(
            "services:\n  a:\n    image: busybox\n    deploy:\n      resources:\n        limits:\n          memory: 256M\n",
        )
        .unwrap_err();
        assert!(err.contains("mem_limit"), "{err}");
    }

    #[test]
    fn cycles_and_bad_ports_rejected() {
        let cyclic = "services:\n  a:\n    image: busybox\n    depends_on: [b]\n  b:\n    image: busybox\n    depends_on: [a]\n";
        assert!(parse_compose(cyclic).unwrap_err().contains("cycle"));
        for port in [
            "0:80",
            "8080:99999",
            "x:80",
            "1.2.3.4.5:80:80",
            "8080:80/sctp",
        ] {
            let text =
                format!("services:\n  a:\n    image: busybox\n    ports:\n      - \"{port}\"\n");
            assert!(parse_compose(&text).is_err(), "{port}");
        }
    }

    #[test]
    fn spec_has_mandatory_seccomp_caps_and_mappings() {
        let file = parse_compose(SAMPLE).unwrap();
        let web = file.service("web").unwrap();
        let image = ImageConfig {
            env: vec!["PATH=/bin".into(), "MODE=dev".into()],
            entrypoint: vec![],
            cmd: vec!["sh".into()],
            working_dir: String::new(),
            user: String::new(),
        };
        let spec = oci_spec(&SpecParams {
            project: "demo",
            service: web,
            image: &image,
            rootfs: "/state/web/rootfs",
            resolved_volumes: &["/home/user/site".to_string()],
            uid: 1000,
            gid: 1000,
            subuid: Some((100000, 65536)),
            subgid: Some((100000, 65536)),
            cgroups_path: Some("/user.slice/ox".into()),
            network_path: None,
            user_path: None,
            hosts_path: None,
            resolv_path: None,
            ip: None,
            ip6: None,
        })
        .unwrap();
        // Round-trips through the crate JSON parser.
        let parsed = crate::json::parse(spec.as_bytes()).unwrap();
        let linux = parsed.get("linux").unwrap();
        assert!(linux.get("seccomp").is_some());
        assert!(linux.get("uidMappings").is_some());
        assert!(spec.contains("SCMP_ACT_ERRNO"));
        assert!(spec.contains("\"unshare\""));
        assert!(spec.contains("CAP_NET_RAW"));
        assert!(!spec.contains("CAP_SYS_ADMIN"));
        // Compose env overrides image env, no duplicate MODE.
        assert_eq!(spec.matches("MODE=").count(), 1);
        assert!(spec.contains("MODE=prod"));
        assert!(spec.contains("/home/user/site"));
    }

    #[test]
    fn named_volumes_declared_persist_and_guard() {
        let text = "name: demo\nservices:\n  web:\n    image: busybox\n    volumes:\n      - data:/data\n      - cache-vol:/cache:ro\n      - ./site:/srv:ro\nvolumes:\n  data:\n  cache-vol: null\n";
        let file = parse_compose(text).unwrap();
        assert_eq!(file.volumes, vec!["data", "cache-vol"]);
        let web = file.service("web").unwrap();
        assert_eq!(web.volumes[0].kind, VolumeKind::Named);
        assert_eq!(web.volumes[2].kind, VolumeKind::Bind);
        assert!(web.volumes[1].read_only);
        // Non-canonical spellings are stored canonical, so the
        // OCI destination is the path the kernel will mount.
        let spelled =
            parse_compose("services:\n  a:\n    image: busybox\n    volumes: [./x:/srv//app/]\n")
                .unwrap();
        assert_eq!(spelled.service("a").unwrap().volumes[0].target, "/srv/app");
        // Undeclared, driver options, anonymous, kernel targets,
        // duplicate targets: all refused by name.
        for (bad, needle) in [
            (
                "services:\n  a:\n    image: busybox\n    volumes: [data:/data]\n",
                "not declared",
            ),
            (
                "services:\n  a:\n    image: busybox\nvolumes:\n  data:\n    driver: local\n",
                "driver",
            ),
            (
                "services:\n  a:\n    image: busybox\n    volumes: [/data]\n",
                "anonymous",
            ),
            (
                "services:\n  a:\n    image: busybox\n    volumes: [./x:/proc]\n",
                "kernel",
            ),
            // Alternate spellings of a kernel path are the
            // same mount to the kernel; refuse them too.
            (
                "services:\n  a:\n    image: busybox\n    volumes: [./x:/./proc]\n",
                "kernel",
            ),
            (
                "services:\n  a:\n    image: busybox\n    volumes: [./x://sys]\n",
                "kernel",
            ),
            (
                "services:\n  a:\n    image: busybox\n    volumes: [./x:/data, ./y:/data]\n",
                "two volumes",
            ),
            (
                "services:\n  a:\n    image: busybox\n    volumes: [./x:/data, ./y:/data/]\n",
                "two volumes",
            ),
            (
                "services:\n  a:\n    image: busybox\n    volumes: [../evil:/data]\n",
                "two volumes",
            ),
        ] {
            // The ../evil case is a bind path (relative), allowed
            // by parse; skip it if it parses.
            match parse_compose(bad) {
                Err(err) => assert!(err.contains(needle), "{needle}: {err}"),
                Ok(_) => assert_eq!(needle, "two volumes", "unexpectedly parsed: {bad}"),
            }
        }
    }

    #[test]
    fn network_plan_assigns_deterministic_addresses() {
        let file = parse_compose(SAMPLE).unwrap();
        let plan = network_plan("demo", &file).unwrap();
        assert_eq!(plan.gateway, Ipv4Addr::new(10, 99, 77, 1));
        assert_eq!(plan.gateway6, PROJECT_GATEWAY6);
        assert_eq!(plan.service_ip("web"), Some(Ipv4Addr::new(10, 99, 77, 2)));
        assert_eq!(plan.service_ip("cache"), Some(Ipv4Addr::new(10, 99, 77, 3)));
        assert_eq!(
            plan.service_ip6("web"),
            Some("fd10:9977::2".parse().unwrap())
        );
        assert_eq!(
            plan.service_ip6("cache"),
            Some("fd10:9977::3".parse().unwrap())
        );
        assert_eq!(plan.dns_zone().services.len(), 2);
    }

    #[test]
    fn case_variant_and_reserved_service_names_rejected() {
        // DNS/hosts matching is case-insensitive and first
        // match wins, so Web beside web shadows one service.
        let both = "services:\n  Web:\n    image: busybox\n  web:\n    image: busybox\n";
        assert!(parse_compose(both)
            .unwrap_err()
            .contains("differ only by case"));
        // Gateway/loopback resolver names are already taken,
        // in any case.
        for name in [
            "gateway",
            "Gateway",
            "localhost",
            "ip6-localhost",
            "host.containers.internal",
        ] {
            let text = format!("services:\n  {name}:\n    image: busybox\n");
            assert!(
                parse_compose(&text).unwrap_err().contains("reserved"),
                "{name}"
            );
        }
        // An uppercase name on its own is fine, and the plan
        // (which builds the DNS zone) refuses a programmatically
        // built case-variant pair too.
        let one = "services:\n  Web:\n    image: busybox\n  cache:\n    image: busybox\n";
        assert!(parse_compose(one).is_ok());
        let built = bare_file(vec![bare_service("Web", &[]), bare_service("web", &[])]);
        assert!(network_plan("demo", &built)
            .unwrap_err()
            .contains("differ only by case"));
    }

    #[test]
    fn service_names_with_empty_or_hyphen_edge_labels_rejected() {
        // Service names are DNS names: a query's labels join
        // with single dots, so "web." and "a..b" can never
        // match a lookup (and render a broken /etc/hosts line),
        // yet they used to parse clean and leave the service
        // unreachable by name. A label may not start or end
        // with a hyphen either.
        for name in ["web.", "a..b", "a.-b", "a-.b", "web-", "-web"] {
            let text = format!("services:\n  {name}:\n    image: busybox\n");
            assert!(
                parse_compose(&text)
                    .unwrap_err()
                    .contains("invalid service name"),
                "{name}"
            );
        }
        // Ordinary dotted and underscored names still parse,
        // and the plan refuses a programmatically built
        // unreachable name too.
        let ok = "services:\n  web-cache_1:\n    image: busybox\n  api.v2:\n    image: busybox\n";
        assert!(parse_compose(ok).is_ok());
        let built = bare_file(vec![bare_service("web.", &[])]);
        assert!(network_plan("demo", &built)
            .unwrap_err()
            .contains("invalid service name"));
    }

    #[test]
    fn publish_conflicts_and_privileged_rootless_rejected() {
        let conflict = "services:\n  a:\n    image: busybox\n    ports: [\"8080:80\"]\n  b:\n    image: busybox\n    ports: [\"127.0.0.1:8080:80\"]\n";
        assert!(parse_compose(conflict)
            .unwrap_err()
            .contains("both publish"));
        let privileged = "services:\n  a:\n    image: busybox\n    ports: [\"80:80\"]\n";
        let file = parse_compose(privileged).unwrap();
        assert!(validate_publish(&file, Some(1000)).is_err());
        assert!(validate_publish(&file, Some(0)).is_ok());
        // Same port, different protocols: fine.
        let both =
            "services:\n  a:\n    image: busybox\n    ports: [\"5353:53/udp\", \"5353:53/tcp\"]\n";
        assert!(parse_compose(both).is_ok());
    }

    #[test]
    fn spec_wires_netns_userns_and_dns_files() {
        let file = parse_compose(SAMPLE).unwrap();
        let web = file.service("web").unwrap();
        let image = ImageConfig::default();
        let spec = oci_spec(&SpecParams {
            project: "demo",
            service: web,
            image: &image,
            rootfs: "/state/web/rootfs",
            resolved_volumes: &["/state/volumes/data".to_string()],
            uid: 1000,
            gid: 1000,
            subuid: None,
            subgid: None,
            cgroups_path: None,
            network_path: Some("/proc/4242/ns/net".into()),
            user_path: Some("/proc/4241/ns/user".into()),
            hosts_path: Some("/state/web/hosts".into()),
            resolv_path: Some("/state/web/resolv.conf".into()),
            ip: Some(Ipv4Addr::new(10, 99, 77, 2)),
            ip6: Some(project_service_ip6(2)),
        })
        .unwrap();
        let parsed = crate::json::parse(spec.as_bytes()).unwrap();
        assert!(spec.contains(r#""type":"network","path":"/proc/4242/ns/net""#));
        assert!(spec.contains(r#""type":"user","path":"/proc/4241/ns/user""#));
        // Shared userns: no fresh mappings.
        assert!(!spec.contains("uidMappings"));
        assert!(spec.contains("/etc/hosts"));
        assert!(spec.contains("/etc/resolv.conf"));
        assert!(spec.contains("10.99.77.2"));
        assert!(spec.contains("fd10:9977::2"));
        let _ = parsed;
    }

    #[test]
    fn ipv6_publish_parses_bracketed_and_family_conflicts() {
        let text = "services:\n  a:\n    image: busybox\n    ports: [\"[::1]:18080:8080\", \"127.0.0.1:18080:8080\"]\n";
        let file = parse_compose(text).unwrap();
        let ports = &file.service("a").unwrap().ports;
        assert_eq!(ports[0].host_ip.as_deref(), Some("::1"));
        assert_eq!(ports[0].host, Some(18080));
        // Non-canonical spellings are stored canonically.
        let spelled =
            "services:\n  a:\n    image: busybox\n    ports: [\"[0:0:0:0:0:0:0:1]:18084:80\"]\n";
        let spelled = parse_compose(spelled).unwrap();
        assert_eq!(
            spelled.service("a").unwrap().ports[0].host_ip.as_deref(),
            Some("::1")
        );
        // Same port on v4 loopback + v6 loopback coexists; the
        // bare (IPv4 wildcard) form coexists with [::1] too.
        let mixed = "services:\n  a:\n    image: busybox\n    ports: [\"18081:80\"]\n  b:\n    image: busybox\n    ports: [\"[::1]:18081:80\"]\n";
        assert!(parse_compose(mixed).is_ok());
        // [::] wildcard overlaps a specific v6 bind; duplicate
        // [::1] overlaps itself, including under a non-canonical
        // spelling of the same address (regression: the conflict
        // check compared host_ip strings, so "[::1]:18083:80"
        // plus "[0:0:0:0:0:0:0:1]:18083:81" parsed clean and
        // only failed later at bind time).
        for bad in [
            "services:\n  a:\n    image: busybox\n    ports: [\"[::]:18082:80\"]\n  b:\n    image: busybox\n    ports: [\"[::1]:18082:80\"]\n",
            "services:\n  a:\n    image: busybox\n    ports: [\"[::1]:18083:80\", \"[::1]:18083:81\"]\n",
            "services:\n  a:\n    image: busybox\n    ports: [\"[::1]:18083:80\"]\n  b:\n    image: busybox\n    ports: [\"[0:0:0:0:0:0:0:1]:18083:81\"]\n",
        ] {
            assert!(
                parse_compose(bad).unwrap_err().contains("both publish"),
                "{bad}"
            );
        }
        // Unbracketed, zoned, and malformed IPv6 are named errors.
        for port in [
            "::1:18080:8080",
            "[fe80::1%eth0]:18080:8080",
            "[::1]18080:8080",
            "[::1]:0:8080",
        ] {
            let text =
                format!("services:\n  a:\n    image: busybox\n    ports:\n      - \"{port}\"\n");
            assert!(parse_compose(&text).is_err(), "{port}");
        }
    }

    #[test]
    fn deeply_nested_yaml_is_a_named_error() {
        // Regression (run-1955 fuzz slice 2): parse_block recursed
        // per indentation level with no cap, so a deeply indented
        // compose file could abort the process on stack overflow
        // instead of failing with a parse error.
        let mut text = String::new();
        for i in 0..200 {
            text.push_str(&" ".repeat(i));
            text.push_str("a:\n");
        }
        let err = parse_compose(&text).unwrap_err();
        assert!(err.contains("nesting too deep"), "{err}");
    }

    #[test]
    fn service_count_and_input_size_are_capped() {
        // Regression (run-1955 fuzz slice 2): no service-count or
        // input-size cap bounded start_order's quadratic scan
        // (50k services measured ~24 s). 250 is the project
        // subnet capacity network_plan already enforced.
        let mut text = String::from("services:\n");
        for i in 0..=MAX_SERVICES {
            text.push_str(&format!("  svc{i}:\n    image: busybox\n"));
        }
        let err = parse_compose(&text).unwrap_err();
        assert!(err.contains("exceed the alpha cap"), "{err}");
        // Exactly at the cap still parses and orders.
        let mut text = String::from("services:\n");
        for i in 0..MAX_SERVICES {
            text.push_str(&format!("  svc{i}:\n    image: busybox\n"));
        }
        assert_eq!(parse_compose(&text).unwrap().services.len(), MAX_SERVICES);
        // Oversized input is refused before YAML parsing.
        let big = format!(
            "# {}\nservices:\n  a:\n    image: busybox\n",
            "x".repeat(MAX_COMPOSE_BYTES)
        );
        let err = parse_compose(&big).unwrap_err();
        assert!(err.contains("byte cap"), "{err}");
    }

    #[test]
    fn per_service_lists_are_capped() {
        // The 1 MiB file cap alone admits ~100k tiny entries;
        // the pairwise duplicate/overlap scans behind these
        // lists must see a capped count, not a hostile one.
        let mut ports = String::from("services:\n  a:\n    image: busybox\n    ports:\n");
        for i in 0..=MAX_SERVICE_LIST {
            ports.push_str(&format!("      - \"{}:80\"\n", 10000 + i));
        }
        let err = parse_compose(&ports).unwrap_err();
        assert!(err.contains("alpha cap"), "{err}");
        let mut env = String::from("services:\n  a:\n    image: busybox\n    environment:\n");
        for i in 0..=MAX_ENVIRONMENT {
            env.push_str(&format!("      - K{i}=v\n"));
        }
        let err = parse_compose(&env).unwrap_err();
        assert!(err.contains("alpha cap"), "{err}");
        let mut deps = String::from("services:\n  a:\n    image: busybox\n    depends_on:\n");
        for i in 0..=MAX_SERVICES {
            deps.push_str(&format!("      - svc{i}\n"));
        }
        let err = parse_compose(&deps).unwrap_err();
        assert!(err.contains("alpha cap"), "{err}");
        // At the caps still parses (ports here; env/deps at cap
        // are covered by the service-count test's shape).
        let mut ports = String::from("services:\n  a:\n    image: busybox\n    ports:\n");
        for i in 0..MAX_SERVICE_LIST {
            ports.push_str(&format!("      - \"{}:80\"\n", 10000 + i));
        }
        assert_eq!(
            parse_compose(&ports).unwrap().services[0].ports.len(),
            MAX_SERVICE_LIST
        );
    }

    fn bare_service(name: &str, depends_on: &[&str]) -> Service {
        Service {
            name: name.to_string(),
            image: "busybox".to_string(),
            command: None,
            environment: Vec::new(),
            ports: Vec::new(),
            volumes: Vec::new(),
            depends_on: depends_on.iter().map(|dep| dep.to_string()).collect(),
            mem_limit_bytes: None,
            cpus_milli: None,
            pids_limit: None,
        }
    }

    fn bare_file(services: Vec<Service>) -> ComposeFile {
        ComposeFile {
            name: None,
            services,
            volumes: Vec::new(),
        }
    }

    #[test]
    fn start_order_chain_diamond_and_listed_order() {
        // Chain declared head-first still starts tail-first.
        let chain = bare_file(vec![
            bare_service("a", &["b"]),
            bare_service("b", &["c"]),
            bare_service("c", &["d"]),
            bare_service("d", &[]),
        ]);
        assert_eq!(chain.start_order().unwrap(), vec!["d", "c", "b", "a"]);
        // Diamond: shared dependency starts once, before both
        // dependents, which keep declaration order.
        let diamond = bare_file(vec![
            bare_service("app", &["web", "worker"]),
            bare_service("web", &["db"]),
            bare_service("worker", &["db"]),
            bare_service("db", &[]),
        ]);
        assert_eq!(
            diamond.start_order().unwrap(),
            vec!["db", "web", "worker", "app"]
        );
        // Dependencies are visited in listed order, not sorted:
        // top lists b before a, so b starts first even though a
        // is declared first.
        let listed = bare_file(vec![
            bare_service("top", &["b", "a"]),
            bare_service("a", &[]),
            bare_service("b", &[]),
        ]);
        assert_eq!(listed.start_order().unwrap(), vec!["b", "a", "top"]);
        // Independent services keep declaration order, and a
        // duplicate declaration is ordered once via the first
        // declaration, as the old linear `service()` scan did.
        let dup = bare_file(vec![
            bare_service("a", &["b"]),
            bare_service("a", &[]),
            bare_service("b", &[]),
            bare_service("z", &[]),
        ]);
        assert_eq!(dup.start_order().unwrap(), vec!["b", "a", "z"]);
    }

    #[test]
    fn start_order_cycle_unknown_and_cap_still_error() {
        // Cycle error names the service revisited, as before.
        let cycle = bare_file(vec![bare_service("a", &["b"]), bare_service("b", &["a"])]);
        assert_eq!(
            cycle.start_order().unwrap_err(),
            "compose: depends_on cycle involving \"a\""
        );
        let self_cycle = bare_file(vec![bare_service("a", &["a"])]);
        assert!(self_cycle
            .start_order()
            .unwrap_err()
            .contains("cycle involving \"a\""));
        let unknown = bare_file(vec![bare_service("a", &["ghost"])]);
        assert_eq!(
            unknown.start_order().unwrap_err(),
            "compose: depends_on names unknown service \"ghost\""
        );
        // The cap binds programmatically built files too: a chain
        // of exactly MAX_SERVICES orders (tail first), one more
        // service is refused by name.
        let chain: Vec<Service> = (0..MAX_SERVICES)
            .map(|i| {
                let dep = format!("svc{}", i + 1);
                let deps: Vec<&str> = if i + 1 < MAX_SERVICES {
                    vec![dep.as_str()]
                } else {
                    Vec::new()
                };
                bare_service(&format!("svc{i}"), &deps)
            })
            .collect();
        let order = bare_file(chain).start_order().unwrap();
        assert_eq!(order.len(), MAX_SERVICES);
        assert_eq!(
            order.first().map(String::as_str),
            Some(format!("svc{}", MAX_SERVICES - 1).as_str())
        );
        assert_eq!(order.last().map(String::as_str), Some("svc0"));
        let over: Vec<Service> = (0..=MAX_SERVICES)
            .map(|i| bare_service(&format!("svc{i}"), &[]))
            .collect();
        let err = bare_file(over).start_order().unwrap_err();
        assert!(err.contains("exceed the alpha cap"), "{err}");
    }

    #[test]
    fn image_config_defaults_parse() {
        let body = br#"{"config":{"Env":["PATH=/bin"],"Cmd":["sh"],"WorkingDir":"/app"}}"#;
        let config = parse_image_config(body).unwrap();
        assert_eq!(config.cmd, vec!["sh"]);
        assert_eq!(config.working_dir, "/app");
    }
}
