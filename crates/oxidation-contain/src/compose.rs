//! `oxctl compose` subset: parse, validate, plan, and render OCI
//! specs. Execution (unpack + youki) lives in oxctl; everything
//! here is pure and unit-tested.
//!
//! Alpha subset (docs/pure-containers.md): `services` with
//! `image`, `command`, `environment`, `ports`, `volumes`,
//! `depends_on` (start order only). Unknown keys are a hard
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

use crate::pull::ImageRef;
use crate::{validate_caps, validate_syscall_names, DEFAULT_CAPS, STRICT_DENY};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Port {
    pub host_ip: Option<String>,
    pub host: Option<u16>,
    pub container: u16,
    pub protocol: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Volume {
    pub source: String,
    pub target: String,
    pub read_only: bool,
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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ComposeFile {
    pub name: Option<String>,
    pub services: Vec<Service>,
}

impl ComposeFile {
    pub fn service(&self, name: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.name == name)
    }

    /// Start order honouring depends_on; cycles and unknown
    /// dependencies are errors, never a guess.
    pub fn start_order(&self) -> Result<Vec<String>, String> {
        let mut order = Vec::new();
        let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 1=visiting 2=done
        fn visit<'a>(
            file: &'a ComposeFile,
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
            let service = file
                .service(name)
                .ok_or_else(|| format!("compose: depends_on names unknown service {name:?}"))?;
            state.insert(name, 1);
            for dep in &service.depends_on {
                visit(file, dep, state, order)?;
            }
            state.insert(name, 2);
            order.push(name.to_string());
            Ok(())
        }
        for service in &self.services {
            visit(self, &service.name, &mut state, &mut order)?;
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
];

pub fn parse_compose(text: &str) -> Result<ComposeFile, String> {
    let root = parse_yaml(text)?;
    let root = as_map(&root, "compose file")?;
    let mut name = None;
    let mut services = None;
    for (key, value) in root {
        match key.as_str() {
            "name" => name = Some(as_scalar(value, "name")?.to_string()),
            "services" => services = Some(value),
            "version" => {
                // Obsolete in the Compose spec; accepting and
                // ignoring a version string is the one silent
                // case, because every legacy file carries it.
                let _ = as_scalar(value, "version")?;
            }
            other => {
                return Err(format!(
                    "compose: unsupported top-level key {other:?} (alpha subset: name, services)"
                ));
            }
        }
    }
    let services = services.ok_or("compose: no services defined")?;
    let services = as_map(services, "services")?;
    if services.is_empty() {
        return Err("compose: services is empty".into());
    }
    let mut parsed = Vec::new();
    for (service_name, body) in services {
        validate_service_name(service_name)?;
        parsed.push(parse_service(service_name, body)?);
    }
    let file = ComposeFile {
        name,
        services: parsed,
    };
    file.start_order()?;
    Ok(file)
}

fn validate_service_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 63
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || name.starts_with(['-', '.'])
    {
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
    };
    for (key, value) in body {
        match key.as_str() {
            "image" => service.image = as_scalar(value, "image")?.to_string(),
            "command" => {
                service.command = Some(match value {
                    Node::Scalar(text) => vec!["/bin/sh".into(), "-c".into(), text.clone()],
                    Node::List(items) => items
                        .iter()
                        .map(|item| as_scalar(item, "command").map(str::to_string))
                        .collect::<Result<_, _>>()?,
                    Node::Map(_) => {
                        return Err(format!(
                            "compose: service {name} command must be a string or list"
                        ));
                    }
                });
            }
            "environment" => service.environment = parse_environment(name, value)?,
            "ports" => {
                for item in as_list(value, "ports")? {
                    service.ports.push(parse_port(as_scalar(item, "ports")?)?);
                }
            }
            "volumes" => {
                for item in as_list(value, "volumes")? {
                    service
                        .volumes
                        .push(parse_volume(as_scalar(item, "volumes")?)?);
                }
            }
            "depends_on" => match value {
                Node::List(items) => {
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
            other if UNSUPPORTED_SERVICE_KEYS.contains(&other) => {
                return Err(format!(
                    "compose: service {name} key {other:?} is unsupported in the alpha subset; refusing rather than ignoring it"
                ));
            }
            other => {
                return Err(format!(
                    "compose: service {name} has unknown key {other:?} (alpha subset: image, command, environment, ports, volumes, depends_on)"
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
    let parts: Vec<&str> = text.split(':').collect();
    let (host_ip, host, container) = match parts.as_slice() {
        [container] => (None, None, *container),
        [host, container] => (None, Some(*host), *container),
        [ip, host, container] => {
            if ip.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(format!(
                    "compose: port {text:?} host address {ip:?} is not an IPv4 address (IPv6 publish is a recorded gap)"
                ));
            }
            (Some(ip.to_string()), Some(*host), *container)
        }
        _ => return Err(format!("compose: port {text:?} is not [ip:]host:container")),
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
    if !target.starts_with('/') {
        return Err(format!(
            "compose: volume {text:?} target must be an absolute container path"
        ));
    }
    if !(source.starts_with(['/', '.', '~'])) {
        return Err(format!(
            "compose: volume {text:?} named volumes are unsupported in alpha; use a host path"
        ));
    }
    Ok(Volume {
        source: source.to_string(),
        target: target.to_string(),
        read_only,
    })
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
    mounts.push(']');

    let rootless = params.uid != 0;
    let mut namespaces = String::from(
        r#"[{"type":"pid"},{"type":"network"},{"type":"ipc"},{"type":"uts"},{"type":"mount"}"#,
    );
    let mut mappings = String::new();
    if rootless {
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
    let ports: Vec<String> = service
        .ports
        .iter()
        .map(|p| match (&p.host_ip, p.host) {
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
"annotations":{{"me.oxidation.compose.project":"{project}","me.oxidation.compose.service":"{service}","me.oxidation.compose.ports":"{ports}"}},
"linux":{{"resources":{{"devices":[{{"allow":false,"access":"rwm"}}]}},"namespaces":{namespaces}{mappings}{cgroups},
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

fn parse_yaml(text: &str) -> Result<Node, String> {
    let lines = lex_lines(text)?;
    if lines.is_empty() {
        return Err("compose: file is empty".into());
    }
    let mut pos = 0;
    let node = parse_block(&lines, &mut pos, lines[0].indent)?;
    if pos != lines.len() {
        return Err(format!(
            "compose: line {}: unexpected indentation",
            lines[pos].number
        ));
    }
    Ok(node)
}

fn parse_block(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Node, String> {
    if *pos >= lines.len() || lines[*pos].indent < indent {
        return Err("compose: expected a mapping or list".into());
    }
    if lines[*pos].text.starts_with("- ") || lines[*pos].text == "-" {
        parse_list(lines, pos, indent)
    } else {
        parse_map(lines, pos, indent)
    }
}

fn parse_map(lines: &[Line], pos: &mut usize, indent: usize) -> Result<Node, String> {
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
                parse_block(lines, pos, lines[*pos].indent)?
            } else if *pos < lines.len()
                && lines[*pos].indent == indent
                && (lines[*pos].text.starts_with("- ") || lines[*pos].text == "-")
            {
                // YAML allows list items at the parent indent.
                parse_list(lines, pos, indent)?
            } else {
                return Err(format!(
                    "compose: line {}: key {key:?} has no value",
                    line.number
                ));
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
                "named volumes",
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
    fn image_config_defaults_parse() {
        let body = br#"{"config":{"Env":["PATH=/bin"],"Cmd":["sh"],"WorkingDir":"/app"}}"#;
        let config = parse_image_config(body).unwrap();
        assert_eq!(config.cmd, vec!["sh"]);
        assert_eq!(config.working_dir, "/app");
    }
}
