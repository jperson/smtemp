//! Private file and directory creation for the spool and the maildirs.
//!
//! Mail is personal data: everything mailserv stores is created readable
//! by the service user only — files `0600`, directories `0700` — whatever
//! the process umask is. The startup `umask(0o077)` in `main` is defense
//! in depth for anything created elsewhere. The modes only ever remove permissions relative to
//! the umask, never add them.

use std::fs::File;
use std::io;
use std::path::Path;
use std::time::Duration;

/// How old an uncommitted file (in the spool, or in a maildir's `tmp/`)
/// must be before a sweep removes it as crash debris. A write takes
/// seconds, so an hour leaves a wide margin (and covers an operator
/// mid-way through the requeue procedure).
pub const DEBRIS_MIN_AGE: Duration = Duration::from_secs(60 * 60);

/// Mode for every directory mailserv creates (owner only).
pub const PRIVATE_DIR_MODE: u32 = 0o700;

/// Mode for every file mailserv creates (owner read/write).
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Create `path` and any missing parents, like `create_dir_all`, giving
/// each newly created directory [`PRIVATE_DIR_MODE`].
///
/// Existing directories are left as they are (see [`shared_bits`] for
/// detecting ones that are too open).
///
/// # Errors
///
/// Any I/O error from creating a directory.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(PRIVATE_DIR_MODE);
    }
    builder.create(path)
}

/// Open `path` for writing like `File::create` (create or truncate),
/// giving a newly created file [`PRIVATE_FILE_MODE`]. An existing file
/// keeps its mode. A symlink at `path` is refused (`ELOOP`) rather than
/// followed, so a staging name planted in a spool or maildir directory
/// can never redirect a write (AUDIT W2).
///
/// Returns the open, write-only file.
///
/// # Errors
///
/// Any I/O error from opening the file, including `ELOOP` for a symlink.
pub fn create_private_file(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(PRIVATE_FILE_MODE);
        options.custom_flags(libc::O_NOFOLLOW);
    }
    options.open(path)
}

/// Write `bytes` to a new private file at `path` (truncating any
/// existing file) and fsync it before returning: callers can rely on the
/// bytes surviving a crash once this returns `Ok`.
///
/// # Errors
///
/// The file cannot be created, written, or fsynced. The error message
/// names the path, and the caller decides whether partial state at
/// `path` needs cleanup.
pub fn write_durable(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    use anyhow::Context as _;
    use std::io::Write as _;
    let mut f =
        create_private_file(path).with_context(|| format!("cannot create {}", path.display()))?;
    f.write_all(bytes)
        .with_context(|| format!("cannot write {}", path.display()))?;
    f.sync_all()
        .with_context(|| format!("cannot fsync {}", path.display()))?;
    Ok(())
}

/// Check whether `path` is accessible to group or other users, for the
/// startup warning.
///
/// Returns the group/other permission bits that are set (`mode & 0o077`),
/// or `None` when `path` is private, missing, or the platform is not Unix.
///
/// Existing directories are never changed automatically: an operator may
/// have opened one up deliberately (e.g. for a reader process's group).
pub fn shared_bits(path: &Path) -> Option<u32> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path).ok()?.permissions().mode();
        let open = mode & 0o077;
        (open != 0).then_some(open)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

/// Returns when the file at `path` last changed, in Unix seconds: its
/// ctime on Unix (updated by rename, write and chmod), its mtime
/// elsewhere. `None` if it can't be read.
pub fn changed_at(path: &Path) -> Option<u64> {
    let meta = std::fs::metadata(path).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        u64::try_from(meta.ctime()).ok()
    }
    #[cfg(not(unix))]
    {
        meta.modified()
            .ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs())
    }
}

/// Returns the bytes available to unprivileged users on the filesystem
/// holding `path` (`statvfs`: available blocks × fragment size).
///
/// # Errors
///
/// `path` contains a NUL byte or `statvfs` fails (e.g. it doesn't exist).
pub fn free_bytes(path: &Path) -> std::io::Result<u64> {
    use std::os::unix::ffi::OsStrExt as _;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c_path` is a valid NUL-terminated string and `stat` is a
    // properly sized, writable `statvfs` the call fills in.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    #[allow(clippy::useless_conversion)] // the field types vary by platform
    Ok(u64::from(stat.f_bavail).saturating_mul(u64::from(stat.f_frsize)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The free space of an existing directory is reported; a missing
    /// path is an error.
    #[test]
    fn free_bytes_reports_the_filesystem() {
        let dir = tempfile::tempdir().unwrap();
        assert!(free_bytes(dir.path()).unwrap() > 0);
        assert!(free_bytes(&dir.path().join("missing")).is_err());
    }

    /// Created files and directories are private even under a permissive
    /// umask (the test process's umask is typically 022).
    #[cfg(unix)]
    #[test]
    fn created_paths_are_private() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let nested = dir.path().join("a/b/c");
        create_private_dir_all(&nested).unwrap();
        for d in ["a", "a/b", "a/b/c"] {
            let mode = std::fs::metadata(dir.path().join(d))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700, "{d}: {mode:o}");
        }
        let file = nested.join("msg.eml");
        create_private_file(&file).unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");

        assert_eq!(shared_bits(&nested), None);
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(shared_bits(&nested), Some(0o055));
    }

    /// AUDIT W2: a symlink standing where a new private file should go is
    /// refused, not followed, so a planted staging name can't redirect a
    /// write; the symlink's target is untouched.
    #[cfg(unix)]
    #[test]
    fn private_file_creation_does_not_follow_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("precious");
        std::fs::write(&target, b"do not overwrite").unwrap();
        let link = dir.path().join("staged.eml");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = create_private_file(&link).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"do not overwrite");

        // The ordinary path (no symlink) still creates a private file.
        let file = dir.path().join("real.eml");
        create_private_file(&file).unwrap();
        assert!(file.is_file());
    }
}
