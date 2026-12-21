//! Private file publication boundary. No provider, journal, or Controller access.
use crate::{FileCopyResult, FileCopySpec};

/// Separates failures before publication from an installed file with uncertain durability.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensitiveFileError {
    InvalidPath,
    UnsafeParent,
    UnsafeDestination,
    InvalidMode,
    ResourceLimit,
    BeforeCommit,
    CleanupUnconfirmed,
    PublishedDurabilityUnknown,
}

impl std::fmt::Display for SensitiveFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidPath => "sensitive file path rejected",
            Self::UnsafeParent => "sensitive file parent rejected",
            Self::UnsafeDestination => "sensitive file destination rejected",
            Self::InvalidMode => "sensitive file mode rejected",
            Self::ResourceLimit => "sensitive file resource limit exceeded",
            Self::BeforeCommit => "sensitive file not published",
            Self::CleanupUnconfirmed => "sensitive temporary file cleanup unconfirmed",
            Self::PublishedDurabilityUnknown => "sensitive file published; durability unconfirmed",
        })
    }
}
impl std::error::Error for SensitiveFileError {}

/// Publishes secret material atomically with private permissions; never overwrites in place.
/// Unsupported platforms fail closed. Precommit failure preserves destination bytes/mode.
pub fn copy_sensitive_file_atomic(
    spec: &FileCopySpec,
) -> Result<FileCopyResult, SensitiveFileError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        unix::copy_with_checkpoint(spec, |_, _| Ok(()))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = spec;
        Err(SensitiveFileError::BeforeCommit)
    }
}

/// Counts validated stage directories; live locks survive reconnect cleanup.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SensitiveCleanupSummary {
    pub removed: usize,
    pub live: usize,
}

/// Cleans abandoned stages under one protected parent with owner/inode checks.
/// At most 4096 directory entries and 64 candidate stages are examined.
pub fn cleanup_sensitive_file_temps(
    parent: &std::path::Path,
) -> Result<SensitiveCleanupSummary, SensitiveFileError> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        unix::cleanup_abandoned(parent)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = parent;
        Err(SensitiveFileError::CleanupUnconfirmed)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix {
    use super::*;
    use rustix::fs::{self, AtFlags, FlockOperation, Mode, OFlags};
    use sha2::{Digest, Sha256};
    use std::ffi::{OsStr, OsString};
    use std::fs::{File, Metadata, Permissions};
    use std::io::{Read, Write};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Component, Path};
    use zeroize::Zeroizing;

    const PREFIX: &str = ".fleet-secret-";
    const PAYLOAD: &str = "payload";
    const OWNER: &str = "owner";
    const DIRECTORY: OFlags = OFlags::RDONLY
        .union(OFlags::DIRECTORY)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);
    const PRIVATE_CREATE: OFlags = OFlags::RDWR
        .union(OFlags::CREATE)
        .union(OFlags::EXCL)
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC)
        .union(OFlags::NONBLOCK);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) enum Checkpoint {
        PrivateCreated,
        Write,
        Mode,
        SyncFile,
        Rename,
        SyncParent,
    }

    fn before<T>(result: std::io::Result<T>) -> Result<T, SensitiveFileError> {
        result.map_err(|_| SensitiveFileError::BeforeCommit)
    }

    fn open_directory(path: &Path) -> Result<File, SensitiveFileError> {
        if !path.is_absolute()
            || path
                .components()
                .any(|p| !matches!(p, Component::RootDir | Component::Normal(_)))
        {
            return Err(SensitiveFileError::InvalidPath);
        }
        let mut directory = File::from(
            fs::open("/", DIRECTORY, Mode::empty())
                .map_err(|_| SensitiveFileError::UnsafeParent)?,
        );
        let names: Vec<_> = path
            .components()
            .filter_map(|p| match p {
                Component::Normal(p) => Some(p),
                _ => None,
            })
            .collect();
        if names.is_empty() {
            return Err(SensitiveFileError::UnsafeParent);
        }
        let uid = rustix::process::geteuid().as_raw();
        for (index, name) in names.iter().enumerate() {
            directory = File::from(
                fs::openat(&directory, *name, DIRECTORY, Mode::empty())
                    .map_err(|_| SensitiveFileError::UnsafeParent)?,
            );
            let meta = before(directory.metadata())?;
            let root_sticky_ancestor =
                index + 1 < names.len() && meta.uid() == 0 && meta.mode() & 0o1000 != 0;
            if !meta.is_dir()
                || (meta.uid() != uid && meta.uid() != 0)
                || (meta.mode() & 0o022 != 0 && !root_sticky_ancestor)
            {
                return Err(SensitiveFileError::UnsafeParent);
            }
        }
        Ok(directory)
    }

    fn valid_owned_file(meta: &Metadata) -> bool {
        meta.is_file() && meta.uid() == rustix::process::geteuid().as_raw() && meta.nlink() == 1
    }

    fn existing(
        directory: &File,
        name: &OsStr,
    ) -> Result<Option<(String, u32)>, SensitiveFileError> {
        let mut file = match fs::openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(_) => return Err(SensitiveFileError::UnsafeDestination),
        };
        let meta = before(file.metadata())?;
        if !valid_owned_file(&meta) {
            return Err(SensitiveFileError::UnsafeDestination);
        }
        if meta.len() > fleet_domain::secret_preparation::SECRET_MAX_RENDERED_FILE_BYTES as u64 {
            return Err(SensitiveFileError::ResourceLimit);
        }
        let mut buffer = Zeroizing::new([0u8; 8192]);
        let mut hash = Sha256::new();
        let mut bytes = 0usize;
        loop {
            let count = before(file.read(&mut *buffer))?;
            if count == 0 {
                break;
            }
            bytes = bytes
                .checked_add(count)
                .filter(|n| *n <= fleet_domain::secret_preparation::SECRET_MAX_RENDERED_FILE_BYTES)
                .ok_or(SensitiveFileError::ResourceLimit)?;
            hash.update(&buffer[..count]);
        }
        Ok(Some((
            format!("{:x}", hash.finalize()),
            meta.mode() & 0o7777,
        )))
    }

    // Scalar, non-secret crash ownership evidence is synced before any secret byte.
    struct Record {
        directory_dev: u64,
        directory_ino: u64,
        payload_dev: u64,
        payload_ino: u64,
        owner_dev: u64,
        owner_ino: u64,
    }
    struct Stage {
        parent: File,
        directory: File,
        marker: File,
        payload: File,
        name: OsString,
        record: Record,
        published: bool,
        cleaned: bool,
    }

    impl Stage {
        fn create(parent: &File) -> Result<Self, SensitiveFileError> {
            let mut nonce = [0u8; 16];
            getrandom::getrandom(&mut nonce).map_err(|_| SensitiveFileError::BeforeCommit)?;
            let name = OsString::from(format!(
                "{PREFIX}{}",
                nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ));
            fs::mkdirat(parent, &name, Mode::RWXU).map_err(|_| SensitiveFileError::BeforeCommit)?;
            let directory = File::from(
                fs::openat(parent, &name, DIRECTORY, Mode::empty())
                    .map_err(|_| SensitiveFileError::BeforeCommit)?,
            );
            let payload = File::from(
                fs::openat(&directory, PAYLOAD, PRIVATE_CREATE, Mode::RUSR | Mode::WUSR)
                    .map_err(|_| SensitiveFileError::BeforeCommit)?,
            );
            let mut marker = File::from(
                fs::openat(&directory, OWNER, PRIVATE_CREATE, Mode::RUSR | Mode::WUSR)
                    .map_err(|_| SensitiveFileError::BeforeCommit)?,
            );
            fs::flock(&marker, FlockOperation::NonBlockingLockExclusive)
                .map_err(|_| SensitiveFileError::BeforeCommit)?;
            let d = before(directory.metadata())?;
            let p = before(payload.metadata())?;
            let m = before(marker.metadata())?;
            let record = Record {
                directory_dev: d.dev(),
                directory_ino: d.ino(),
                payload_dev: p.dev(),
                payload_ino: p.ino(),
                owner_dev: m.dev(),
                owner_ino: m.ino(),
            };
            before(writeln!(
                marker,
                "fleet-secret-v1 {} {} {} {} {} {}",
                record.directory_dev,
                record.directory_ino,
                record.payload_dev,
                record.payload_ino,
                record.owner_dev,
                record.owner_ino
            ))?;
            before(marker.sync_all())?;
            before(directory.sync_all())?;
            before(parent.sync_all())?;
            Ok(Self {
                parent: before(parent.try_clone())?,
                directory,
                marker,
                payload,
                name,
                record,
                published: false,
                cleaned: false,
            })
        }

        fn cleanup(&mut self) -> Result<(), SensitiveFileError> {
            if self.cleaned {
                return Ok(());
            }
            cleanup_owned(
                &self.parent,
                &self.directory,
                &self.marker,
                &self.name,
                &self.record,
                self.published,
            )?;
            self.cleaned = true;
            Ok(())
        }
    }

    impl Drop for Stage {
        fn drop(&mut self) {
            let _ = self.cleanup();
        }
    }

    fn same_entry(directory: &File, name: &OsStr, dev: u64, ino: u64) -> bool {
        fs::statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|s| s.st_dev as u64 == dev && s.st_ino == ino)
    }

    fn cleanup_owned(
        parent: &File,
        directory: &File,
        marker: &File,
        name: &OsStr,
        record: &Record,
        published: bool,
    ) -> Result<(), SensitiveFileError> {
        let fail = |_| SensitiveFileError::CleanupUnconfirmed;
        let meta = directory.metadata().map_err(fail)?;
        let owner = marker.metadata().map_err(fail)?;
        if meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o7777 != 0o700
            || meta.dev() != record.directory_dev
            || meta.ino() != record.directory_ino
            || !valid_owned_file(&owner)
            || owner.mode() & 0o7777 != 0o600
            || !same_entry(parent, name, record.directory_dev, record.directory_ino)
            || !same_entry(
                directory,
                OsStr::new(OWNER),
                record.owner_dev,
                record.owner_ino,
            )
        {
            return Err(SensitiveFileError::CleanupUnconfirmed);
        }
        match fs::statat(directory, PAYLOAD, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(s)
                if s.st_dev as u64 == record.payload_dev
                    && s.st_ino == record.payload_ino
                    && s.st_nlink == 1
                    && s.st_uid == rustix::process::geteuid().as_raw()
                    && s.st_mode & 0o7777 & !0o600 == 0 =>
            {
                fs::unlinkat(directory, PAYLOAD, AtFlags::empty())
                    .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
            }
            Err(rustix::io::Errno::NOENT) if published => {}
            _ => return Err(SensitiveFileError::CleanupUnconfirmed),
        }
        fs::unlinkat(directory, OWNER, AtFlags::empty())
            .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
        fs::unlinkat(parent, name, AtFlags::REMOVEDIR)
            .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
        parent
            .sync_all()
            .map_err(|_| SensitiveFileError::CleanupUnconfirmed)
    }

    pub(super) fn cleanup_abandoned(
        path: &Path,
    ) -> Result<SensitiveCleanupSummary, SensitiveFileError> {
        let parent = open_directory(path)?;
        let entries =
            fs::Dir::read_from(&parent).map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
        let mut summary = SensitiveCleanupSummary::default();
        let mut candidates = 0;
        for (index, entry) in entries.enumerate() {
            if index >= 4096 {
                return Err(SensitiveFileError::ResourceLimit);
            }
            let entry = entry.map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
            let bytes = entry.file_name().to_bytes();
            if !bytes.starts_with(PREFIX.as_bytes())
                || bytes.len() != PREFIX.len() + 32
                || !bytes[PREFIX.len()..].iter().all(u8::is_ascii_hexdigit)
            {
                continue;
            }
            candidates += 1;
            if candidates > 64 {
                return Err(SensitiveFileError::ResourceLimit);
            }
            let name = OsStr::from_bytes(bytes);
            let directory = File::from(
                fs::openat(&parent, name, DIRECTORY, Mode::empty())
                    .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?,
            );
            let meta = directory
                .metadata()
                .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
            if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & 0o7777 != 0o700 {
                return Err(SensitiveFileError::CleanupUnconfirmed);
            }
            let mut marker = File::from(
                fs::openat(
                    &directory,
                    OWNER,
                    OFlags::RDWR | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?,
            );
            let meta = marker
                .metadata()
                .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
            if !valid_owned_file(&meta) || meta.mode() & 0o7777 != 0o600 || meta.len() > 512 {
                return Err(SensitiveFileError::CleanupUnconfirmed);
            }
            match fs::flock(&marker, FlockOperation::NonBlockingLockExclusive) {
                Ok(()) => {}
                Err(rustix::io::Errno::WOULDBLOCK) => {
                    summary.live += 1;
                    continue;
                }
                Err(_) => return Err(SensitiveFileError::CleanupUnconfirmed),
            }
            let mut text = String::new();
            Read::by_ref(&mut marker)
                .take(513)
                .read_to_string(&mut text)
                .map_err(|_| SensitiveFileError::CleanupUnconfirmed)?;
            if text.len() > 512 {
                return Err(SensitiveFileError::CleanupUnconfirmed);
            }
            let mut fields = text.split_whitespace();
            if fields.next() != Some("fleet-secret-v1") {
                return Err(SensitiveFileError::CleanupUnconfirmed);
            }
            let mut number = || {
                fields
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or(SensitiveFileError::CleanupUnconfirmed)
            };
            let record = Record {
                directory_dev: number()?,
                directory_ino: number()?,
                payload_dev: number()?,
                payload_ino: number()?,
                owner_dev: number()?,
                owner_ino: number()?,
            };
            if fields.next().is_some() {
                return Err(SensitiveFileError::CleanupUnconfirmed);
            }
            cleanup_owned(&parent, &directory, &marker, name, &record, true)?;
            summary.removed += 1;
        }
        Ok(summary)
    }

    pub(super) fn copy_with_checkpoint(
        spec: &FileCopySpec,
        mut checkpoint: impl FnMut(Checkpoint, &File) -> Result<(), SensitiveFileError>,
    ) -> Result<FileCopyResult, SensitiveFileError> {
        let mode = spec.mode.unwrap_or(0o600);
        if !matches!(mode, 0o400 | 0o600) {
            return Err(SensitiveFileError::InvalidMode);
        }
        if spec.content.len() > fleet_domain::secret_preparation::SECRET_MAX_RENDERED_FILE_BYTES {
            return Err(SensitiveFileError::ResourceLimit);
        }
        if !spec.destination.is_absolute()
            || spec
                .destination
                .components()
                .any(|p| !matches!(p, Component::RootDir | Component::Normal(_)))
        {
            return Err(SensitiveFileError::InvalidPath);
        }
        let parent_path = spec
            .destination
            .parent()
            .ok_or(SensitiveFileError::InvalidPath)?;
        let name = spec
            .destination
            .file_name()
            .ok_or(SensitiveFileError::InvalidPath)?;
        let parent = open_directory(parent_path)?;
        let old = existing(&parent, name)?;
        let after_checksum = crate::sha256_hex(&spec.content);
        let unchanged = old
            .as_ref()
            .is_some_and(|(hash, old_mode)| hash == &after_checksum && *old_mode == mode);
        let result = FileCopyResult {
            changed: !unchanged,
            before_checksum: old.map(|(hash, _)| hash),
            after_checksum,
            bytes_written: spec.content.len(),
            audit_metadata: format!(
                "primitive=sensitive_file,changed={},atomic=true",
                !unchanged
            ),
            atomic: true,
        };
        if unchanged {
            return Ok(result);
        }
        let mut stage = Stage::create(&parent)?;
        let operation = (|| {
            checkpoint(Checkpoint::PrivateCreated, &stage.payload)?;
            checkpoint(Checkpoint::Write, &stage.payload)?;
            before(stage.payload.write_all(&spec.content))?;
            checkpoint(Checkpoint::Mode, &stage.payload)?;
            before(stage.payload.set_permissions(Permissions::from_mode(mode)))?;
            checkpoint(Checkpoint::SyncFile, &stage.payload)?;
            before(stage.payload.sync_all())?;
            checkpoint(Checkpoint::Rename, &stage.payload)?;
            // Revalidate links/ownership immediately before publication. Parent is protected.
            let _ = existing(&parent, name)?;
            fs::renameat(&stage.directory, PAYLOAD, &parent, name)
                .map_err(|_| SensitiveFileError::BeforeCommit)?;
            stage.published = true;
            checkpoint(Checkpoint::SyncParent, &stage.payload)
                .map_err(|_| SensitiveFileError::PublishedDurabilityUnknown)?;
            parent
                .sync_all()
                .map_err(|_| SensitiveFileError::PublishedDurabilityUnknown)?;
            Ok(())
        })();
        let cleanup = stage.cleanup();
        if let Err(error) = operation {
            return Err(if cleanup.is_err() && !stage.published {
                SensitiveFileError::CleanupUnconfirmed
            } else {
                error
            });
        }
        cleanup.map_err(|_| SensitiveFileError::PublishedDurabilityUnknown)?;
        Ok(result)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::OpenOptionsExt;

        #[test]
        #[ignore = "owned subprocess checkpoint helper; requires explicit test bootstrap paths"]
        fn owned_sensitive_crash_checkpoint_child() {
            let root = std::path::PathBuf::from(
                std::env::var_os("FLEET_TEST_SENSITIVE_CRASH_PARENT")
                    .expect("owned parent required"),
            );
            let phase =
                std::env::var("FLEET_TEST_SENSITIVE_CRASH_PHASE").expect("checkpoint required");
            assert!(std::fs::read(root.join("fixture-owner")).unwrap() == b"owned-sensitive-crash");
            let checkpoint = match phase.as_str() {
                "created" => Checkpoint::PrivateCreated,
                "written" => Checkpoint::SyncFile,
                "published" => Checkpoint::SyncParent,
                _ => panic!("unknown checkpoint"),
            };
            let spec = FileCopySpec {
                sensitive: true,
                destination: root.join("value"),
                content: b"private-crash-fixture".to_vec(),
                mode: Some(0o600),
                artifact_retention_class: None,
                include_artifact_content: false,
            };
            let _ = copy_with_checkpoint(&spec, |at, _| {
                if at == checkpoint {
                    let mut ready = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(root.join("checkpoint-ready"))
                        .unwrap();
                    ready.write_all(b"ready").unwrap();
                    ready.sync_all().unwrap();
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
                    while std::time::Instant::now() < deadline {
                        std::thread::sleep(std::time::Duration::from_millis(10));
                    }
                    panic!("parent did not terminate owned checkpoint child");
                }
                Ok(())
            });
            panic!("checkpoint child unexpectedly completed");
        }

        #[test]
        fn sensitive_file_real_sigkill_reclaims_stages_without_reverting_publication() {
            struct ChildOwner(std::process::Child);
            impl Drop for ChildOwner {
                fn drop(&mut self) {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
            for phase in ["created", "written", "published"] {
                let directory = tempfile::Builder::new()
                    .permissions(Permissions::from_mode(0o700))
                    .tempdir()
                    .unwrap();
                let root = directory.path().canonicalize().unwrap();
                std::fs::write(root.join("fixture-owner"), b"owned-sensitive-crash").unwrap();
                std::fs::write(root.join("value"), b"original").unwrap();
                std::fs::set_permissions(root.join("value"), Permissions::from_mode(0o640))
                    .unwrap();
                let mut child = ChildOwner(
                    std::process::Command::new(std::env::current_exe().unwrap())
                        .args([
                            "--exact",
                            "sensitive_file::unix::tests::owned_sensitive_crash_checkpoint_child",
                            "--ignored",
                        ])
                        .env("FLEET_TEST_SENSITIVE_CRASH_PARENT", &root)
                        .env("FLEET_TEST_SENSITIVE_CRASH_PHASE", phase)
                        .stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .unwrap(),
                );
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                while !root.join("checkpoint-ready").exists()
                    && std::time::Instant::now() < deadline
                {
                    assert!(
                        child.0.try_wait().unwrap().is_none(),
                        "owned checkpoint child exited early"
                    );
                    std::thread::sleep(std::time::Duration::from_millis(5));
                }
                assert!(
                    root.join("checkpoint-ready").exists(),
                    "owned checkpoint not reached"
                );
                assert_eq!(cleanup_sensitive_file_temps(&root).unwrap().live, 1);
                child.0.kill().unwrap();
                let status = child.0.wait().unwrap();
                assert!(!status.success());
                assert_eq!(cleanup_sensitive_file_temps(&root).unwrap().removed, 1);
                assert_eq!(cleanup_sensitive_file_temps(&root).unwrap().removed, 0);
                let expected = if phase == "published" {
                    b"private-crash-fixture".as_slice()
                } else {
                    b"original".as_slice()
                };
                assert!(std::fs::read(root.join("value")).unwrap() == expected);
                assert_eq!(
                    std::fs::metadata(root.join("value")).unwrap().mode() & 0o7777,
                    if phase == "published" { 0o600 } else { 0o640 }
                );
                assert!(!std::fs::read_dir(&root).unwrap().any(|entry| {
                    entry
                        .unwrap()
                        .file_name()
                        .as_bytes()
                        .starts_with(PREFIX.as_bytes())
                }));
            }
        }

        #[test]
        fn sensitive_file_crash_cleanup_preserves_live_and_validates_inode() {
            let dir = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let root = dir.path().canonicalize().unwrap();
            let parent = open_directory(&root).unwrap();
            let mut stage = Stage::create(&parent).unwrap();
            stage.payload.write_all(b"private-crash-fixture").unwrap();
            stage.payload.sync_all().unwrap();
            assert_eq!(cleanup_sensitive_file_temps(&root).unwrap().live, 1);
            let name = stage.name.clone();
            stage.cleaned = true; // Close all descriptors as at process exit, without cleanup.
            drop(stage);
            assert_eq!(cleanup_sensitive_file_temps(&root).unwrap().removed, 1);
            assert!(!root.join(name).exists());

            let mut replaced = Stage::create(&parent).unwrap();
            let name = replaced.name.clone();
            replaced.cleaned = true;
            drop(replaced);
            let payload = root.join(&name).join(PAYLOAD);
            // Retain the original inode elsewhere to prevent allocator reuse in this test.
            std::fs::rename(&payload, root.join("saved-inode")).unwrap();
            std::fs::write(&payload, b"replacement-user-file").unwrap();
            std::fs::set_permissions(&payload, Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                cleanup_sensitive_file_temps(&root),
                Err(SensitiveFileError::CleanupUnconfirmed)
            );
            assert_eq!(std::fs::read(&payload).unwrap(), b"replacement-user-file");
        }

        #[test]
        fn sensitive_file_faults_preserve_original_and_private_stage() {
            for point in [
                Checkpoint::Write,
                Checkpoint::Mode,
                Checkpoint::SyncFile,
                Checkpoint::Rename,
            ] {
                let dir = tempfile::Builder::new()
                    .permissions(std::fs::Permissions::from_mode(0o700))
                    .tempdir()
                    .unwrap();
                let root = dir.path().canonicalize().unwrap();
                let destination = root.join("secret.conf");
                let spec = FileCopySpec {
                    sensitive: true,
                    destination: destination.clone(),
                    content: b"private".to_vec(),
                    mode: None,
                    artifact_retention_class: None,
                    include_artifact_content: false,
                };
                std::fs::write(&destination, b"original").unwrap();
                std::fs::set_permissions(&destination, Permissions::from_mode(0o640)).unwrap();
                let mut private_seen = false;
                let error = copy_with_checkpoint(&spec, |at, file| {
                    if at == Checkpoint::PrivateCreated {
                        private_seen = true;
                        assert_eq!(file.metadata().unwrap().mode() & 0o7777, 0o600);
                        assert_eq!(file.metadata().unwrap().len(), 0);
                    }
                    if at == point {
                        Err(SensitiveFileError::BeforeCommit)
                    } else {
                        Ok(())
                    }
                })
                .unwrap_err();
                assert_eq!(error, SensitiveFileError::BeforeCommit);
                assert!(private_seen);
                assert_eq!(std::fs::read(&destination).unwrap(), b"original");
                assert_eq!(
                    std::fs::metadata(&destination).unwrap().mode() & 0o777,
                    0o640
                );
                assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
            }
        }

        #[test]
        fn sensitive_file_published_durability_failure_is_truthful() {
            let dir = tempfile::Builder::new()
                .permissions(std::fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap();
            let root = dir.path().canonicalize().unwrap();
            let spec = FileCopySpec {
                sensitive: true,
                destination: root.join("secret.conf"),
                content: b"private".to_vec(),
                mode: None,
                artifact_retention_class: None,
                include_artifact_content: false,
            };
            let error = copy_with_checkpoint(&spec, |at, _| {
                if at == Checkpoint::SyncParent {
                    Err(SensitiveFileError::BeforeCommit)
                } else {
                    Ok(())
                }
            })
            .unwrap_err();
            assert_eq!(error, SensitiveFileError::PublishedDurabilityUnknown);
            assert_eq!(std::fs::read(&spec.destination).unwrap(), spec.content);
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 1);
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sensitive_file_private_creation_and_same_content_mode_repair() {
        let dir = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let dir = dir.path().canonicalize().unwrap();
        let destination = dir.join("secret.conf");
        let spec = FileCopySpec {
            sensitive: true,
            destination: destination.clone(),
            content: b"private-value".to_vec(),
            mode: None,
            artifact_retention_class: None,
            include_artifact_content: false,
        };
        assert!(copy_sensitive_file_atomic(&spec).unwrap().changed);
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert!(!copy_sensitive_file_atomic(&spec).unwrap().changed);
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(copy_sensitive_file_atomic(&spec).unwrap().changed);
        assert_eq!(std::fs::read(&destination).unwrap(), b"private-value");
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn sensitive_file_rejects_links_unsafe_parent_mode_and_path() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = temp.path().canonicalize().unwrap();
        let source = root.join("source");
        std::fs::write(&source, b"original").unwrap();
        let linked = root.join("linked");
        symlink(&source, &linked).unwrap();
        let mut spec = FileCopySpec {
            sensitive: true,
            destination: linked.clone(),
            content: b"replacement".to_vec(),
            mode: None,
            artifact_retention_class: None,
            include_artifact_content: false,
        };
        assert_eq!(
            copy_sensitive_file_atomic(&spec),
            Err(SensitiveFileError::UnsafeDestination)
        );
        std::fs::remove_file(&linked).unwrap();
        std::fs::hard_link(&source, &linked).unwrap();
        assert_eq!(
            copy_sensitive_file_atomic(&spec),
            Err(SensitiveFileError::UnsafeDestination)
        );
        std::fs::remove_file(&linked).unwrap();
        spec.destination = root.join("new");
        spec.mode = Some(0o644);
        assert_eq!(
            copy_sensitive_file_atomic(&spec),
            Err(SensitiveFileError::InvalidMode)
        );
        spec.mode = None;
        spec.destination = root.join("../escape");
        assert_eq!(
            copy_sensitive_file_atomic(&spec),
            Err(SensitiveFileError::InvalidPath)
        );
        spec.destination = root.join("new");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(
            copy_sensitive_file_atomic(&spec),
            Err(SensitiveFileError::UnsafeParent)
        );
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(std::fs::read(&source).unwrap(), b"original");
        assert!(!root.join("new").exists());
    }
}
