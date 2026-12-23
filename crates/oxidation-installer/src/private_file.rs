//! Answer files and opt-in Kickstarts may contain an admin credential.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub(crate) fn write(path: &Path, contents: &str) -> Result<(), (String, u8)> {
    save(path, contents).map_err(|error| {
        let path = path.display();
        if error.kind() == io::ErrorKind::AlreadyExists {
            (format!("error: not writing {path}: file already exists"), 2)
        } else {
            (format!("error: cannot write {path}: {error}"), 1)
        }
    })
}

fn save(path: &Path, contents: &str) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    for sequence in 0u64.. {
        let temp = path.with_file_name(format!(".oxidation-{}-{sequence}.tmp", std::process::id()));
        if temp == path {
            continue;
        }
        let mut file = match options.open(&temp) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let result = file.write_all(contents.as_bytes());
        let result = result.and_then(|()| file.set_permissions(fs::Permissions::from_mode(0o600)));
        let result = result.and_then(|()| file.sync_all());
        drop(file);
        // A hard link installs the complete file atomically and fails if the
        // destination appeared since the check above.
        let result = result.and_then(|()| fs::hard_link(&temp, path));
        let cleanup = fs::remove_file(&temp);
        return result.and(cleanup);
    }
    unreachable!()
}
