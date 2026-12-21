//! Best-effort cgroup v2 operations. Controller delegation and enabling
//! controllers through cgroup.subtree_control are outside this prototype.

use std::{fs, io, path::PathBuf};

#[derive(Debug, Clone)]
pub struct CgroupManager {
    pub root: PathBuf,
}

#[derive(Debug, PartialEq, Eq)]
pub enum CgroupOutcome {
    Placed { path: PathBuf },
    Skipped { reason: String },
}

impl Default for CgroupManager {
    fn default() -> Self {
        Self {
            root: "/sys/fs/cgroup".into(),
        }
    }
}

pub(crate) fn valid_service_name(service: &str) -> bool {
    !service.is_empty() && !service.contains('/') && !service.contains("..")
}

impl CgroupManager {
    pub fn probe(&self) -> bool {
        self.root.join("cgroup.controllers").exists()
    }

    pub fn place(&self, service: &str, pid: u32) -> CgroupOutcome {
        self.with_service_dir(service, |path| {
            fs::create_dir_all(path)?;
            fs::write(path.join("cgroup.procs"), format!("{pid}\n"))
        })
    }

    /// Write requested limits only to existing controller files.
    pub fn set_limits(
        &self,
        service: &str,
        memory_max: Option<u64>,
        cpu_max: Option<&str>,
    ) -> CgroupOutcome {
        self.with_service_dir(service, |path| {
            let memory_file = path.join("memory.max");
            let cpu_file = path.join("cpu.max");
            for (requested, file) in [
                (memory_max.is_some(), &memory_file),
                (cpu_max.is_some(), &cpu_file),
            ] {
                if requested && !file.try_exists()? {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{} is absent", file.display()),
                    ));
                }
            }
            if let Some(limit) = memory_max {
                fs::write(memory_file, format!("{limit}\n"))?;
            }
            if let Some(limit) = cpu_max {
                fs::write(cpu_file, limit)?;
            }
            Ok(())
        })
    }

    fn with_service_dir(
        &self,
        service: &str,
        operation: impl FnOnce(&PathBuf) -> io::Result<()>,
    ) -> CgroupOutcome {
        if !valid_service_name(service) {
            return CgroupOutcome::Skipped {
                reason: format!("invalid service name {service:?}"),
            };
        }
        if !self.probe() {
            return CgroupOutcome::Skipped {
                reason: format!(
                    "{} lacks an accessible cgroup.controllers marker",
                    self.root.display()
                ),
            };
        }
        let path = self
            .root
            .join("oxidation.slice")
            .join(format!("{service}.service"));
        match operation(&path) {
            Ok(()) => CgroupOutcome::Placed { path },
            Err(error) => CgroupOutcome::Skipped {
                reason: format!("{}: {error}", path.display()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TempDir;

    #[test]
    fn mock_placement_and_limits() {
        let temp = TempDir::new();
        let manager = CgroupManager {
            root: temp.0.clone(),
        };
        fs::write(temp.0.join("cgroup.controllers"), "cpu memory").unwrap();
        let CgroupOutcome::Placed { path } = manager.place("worker", 42) else {
            panic!("mock placement failed");
        };
        assert_eq!(path, temp.0.join("oxidation.slice/worker.service"));
        assert_eq!(
            fs::read_to_string(path.join("cgroup.procs")).unwrap(),
            "42\n"
        );
        assert!(matches!(
            manager.set_limits("worker", Some(512), None),
            CgroupOutcome::Skipped { .. }
        ));
        fs::write(path.join("memory.max"), "").unwrap();
        fs::write(path.join("cpu.max"), "").unwrap();
        assert!(matches!(
            manager.set_limits("worker", Some(512), Some("1000 10000")),
            CgroupOutcome::Placed { .. }
        ));
        assert_eq!(
            fs::read_to_string(path.join("memory.max")).unwrap(),
            "512\n"
        );
        assert_eq!(
            fs::read_to_string(path.join("cpu.max")).unwrap(),
            "1000 10000"
        );
        for name in ["", "bad/name", "bad..name"] {
            assert!(
                matches!(manager.place(name, 42), CgroupOutcome::Skipped { reason } if reason.contains("invalid service name"))
            );
        }
    }

    #[test]
    fn skips_non_cgroup_roots() {
        let temp = TempDir::new();
        let file = temp.0.join("file");
        fs::write(&file, "").unwrap();
        for root in [temp.0.clone(), file] {
            assert!(matches!(
                (CgroupManager { root }).place("worker", 42),
                CgroupOutcome::Skipped { .. }
            ));
        }
    }
}
