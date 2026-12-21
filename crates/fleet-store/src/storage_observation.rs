//! Filesystem-only storage observations, independent of SQLite connection owners.
//! This adapter reads metadata, never database/nonce/artifact contents.

use fleet_application::storage_observation::{
    StorageCapacityObservation, StorageCapacityPort, StorageLocation, StorageLocationCapacity,
    StorageObservationError, StorageVolumeCapacity,
};
use fleet_application::storage_observation::{
    StorageComponent, StorageComponentUsage, StorageUsageMeasurement, StorageUsageObservation,
    StorageUsagePort,
};
use fleet_domain::storage_pressure::{CapacitySample, ObservationCompleteness, StorageSeries};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use fleet_application::storage_observation::{
    STORAGE_CAPACITY_DEADLINE as CAPACITY_DEADLINE, STORAGE_METADATA_DEADLINE,
    STORAGE_METADATA_MAX_DEPTH, STORAGE_METADATA_MAX_ENTRIES,
};

/// Bootstrap-only local targets. Debug output deliberately omits their paths.
#[derive(Clone)]
pub struct StoragePaths {
    entries: Vec<StoragePath>,
}

#[derive(Clone)]
struct StoragePath {
    location: StorageLocation,
    path: PathBuf,
    optional: bool,
}

impl StoragePaths {
    pub fn controller(database: PathBuf, artifacts: PathBuf) -> Self {
        Self {
            entries: vec![
                StoragePath {
                    location: StorageLocation::ControllerDatabase,
                    path: database,
                    optional: false,
                },
                StoragePath {
                    location: StorageLocation::ControllerArtifacts,
                    path: artifacts,
                    optional: true,
                },
            ],
        }
    }

    /// An uncreated journal/nonce uses its existing parent, never the root disk.
    pub fn agent(journal: PathBuf, nonce: PathBuf) -> Self {
        Self {
            entries: vec![
                StoragePath {
                    location: StorageLocation::AgentJournal,
                    path: journal,
                    optional: true,
                },
                StoragePath {
                    location: StorageLocation::AgentNonce,
                    path: nonce,
                    optional: true,
                },
            ],
        }
    }
}

/// Synchronous metadata adapter; runtime owners must keep it off session/store locks.
pub struct FilesystemStorageObserver {
    paths: StoragePaths,
    scope_generation: Option<u64>,
}

impl FilesystemStorageObserver {
    pub fn new(paths: StoragePaths) -> Self {
        let mut generation = [0u8; 8];
        let scope_generation = getrandom::getrandom(&mut generation)
            .ok()
            .map(|()| u64::from_le_bytes(generation));
        Self {
            paths,
            scope_generation,
        }
    }
}

impl StorageCapacityPort for FilesystemStorageObserver {
    fn observe_capacity(&self) -> StorageCapacityObservation {
        collect_capacity(&self.paths, &OsCapacityFilesystem, CAPACITY_DEADLINE)
    }
}

impl StorageUsagePort for FilesystemStorageObserver {
    fn observe_usage(&self) -> StorageUsageObservation {
        let observed_at = SystemTime::now();
        let mut budget = UsageBudget::new(
            STORAGE_METADATA_MAX_ENTRIES,
            STORAGE_METADATA_MAX_DEPTH,
            STORAGE_METADATA_DEADLINE,
        );
        let mut components = Vec::new();
        for entry in &self.paths.entries {
            let mut observe_file = |component, path: &Path, optional| {
                let measurement = budget
                    .take_entry()
                    .and_then(|()| file_usage(path, optional, self.scope_generation));
                components.push(StorageComponentUsage {
                    component,
                    measurement,
                });
            };
            match entry.location {
                StorageLocation::ControllerDatabase => {
                    observe_file(StorageComponent::ControllerDatabase, &entry.path, false);
                    observe_file(
                        StorageComponent::ControllerWal,
                        &with_suffix(&entry.path, "-wal"),
                        true,
                    );
                    observe_file(
                        StorageComponent::ControllerShm,
                        &with_suffix(&entry.path, "-shm"),
                        true,
                    );
                }
                StorageLocation::ControllerArtifacts => {
                    components.push(StorageComponentUsage {
                        component: StorageComponent::Artifacts,
                        measurement: directory_usage(
                            &entry.path,
                            self.scope_generation,
                            &mut budget,
                        ),
                    });
                }
                StorageLocation::AgentJournal => {
                    observe_file(StorageComponent::AgentJournal, &entry.path, true);
                    observe_file(
                        StorageComponent::AgentRollbackJournal,
                        &with_suffix(&entry.path, "-journal"),
                        true,
                    );
                }
                StorageLocation::AgentNonce => {
                    observe_file(StorageComponent::AgentNonce, &entry.path, true)
                }
            }
        }
        let elapsed = budget.started.elapsed();
        if elapsed > budget.deadline {
            for component in &mut components {
                if let Ok(usage) = &mut component.measurement {
                    usage.logical_bytes = None;
                    usage.allocated_bytes = None;
                    usage.completeness = ObservationCompleteness::Partial;
                    usage.issue = Some(StorageObservationError::TimedOut);
                }
            }
        }
        StorageUsageObservation {
            observed_at,
            elapsed,
            components,
        }
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

struct UsageBudget {
    started: Instant,
    deadline: Duration,
    max_entries: u32,
    max_depth: u32,
    entries: u32,
}

impl UsageBudget {
    fn new(max_entries: u32, max_depth: u32, deadline: Duration) -> Self {
        Self {
            started: Instant::now(),
            deadline,
            max_entries,
            max_depth,
            entries: 0,
        }
    }
    fn check(&self) -> Result<(), StorageObservationError> {
        if self.started.elapsed() > self.deadline {
            Err(StorageObservationError::TimedOut)
        } else {
            Ok(())
        }
    }
    fn take_entry(&mut self) -> Result<(), StorageObservationError> {
        self.check()?;
        if self.entries >= self.max_entries {
            return Err(StorageObservationError::BudgetExceeded);
        }
        self.entries += 1;
        Ok(())
    }
}

#[cfg(unix)]
fn file_usage(
    path: &Path,
    optional: bool,
    scope: Option<u64>,
) -> Result<StorageUsageMeasurement, StorageObservationError> {
    use std::os::unix::fs::MetadataExt;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => {
            return absent_usage(path);
        }
        Err(error) => return Err(observation_io_error(error)),
    };
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(StorageObservationError::UnsafePath);
    }
    Ok(StorageUsageMeasurement {
        present: true,
        logical_bytes: Some(metadata.len()),
        allocated_bytes: Some(
            metadata
                .blocks()
                .checked_mul(512)
                .ok_or(StorageObservationError::InvalidCapacity)?,
        ),
        completeness: ObservationCompleteness::Complete,
        series: metadata_series(&metadata, scope),
        entries_observed: 1,
        issue: None,
    })
}

#[cfg(unix)]
fn absent_usage(path: &Path) -> Result<StorageUsageMeasurement, StorageObservationError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let metadata = std::fs::symlink_metadata(parent).map_err(observation_io_error)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(StorageObservationError::UnsafePath);
    }
    Ok(StorageUsageMeasurement {
        present: false,
        logical_bytes: Some(0),
        allocated_bytes: Some(0),
        completeness: ObservationCompleteness::Complete,
        series: None,
        entries_observed: 0,
        issue: None,
    })
}

#[cfg(not(unix))]
fn file_usage(
    _path: &Path,
    _optional: bool,
    _scope: Option<u64>,
) -> Result<StorageUsageMeasurement, StorageObservationError> {
    Err(StorageObservationError::Unsupported)
}

#[cfg(unix)]
fn metadata_series(metadata: &std::fs::Metadata, scope: Option<u64>) -> Option<StorageSeries> {
    use std::os::unix::fs::MetadataExt;
    let birth = u64::try_from(
        metadata
            .created()
            .ok()?
            .duration_since(SystemTime::UNIX_EPOCH)
            .ok()?
            .as_nanos(),
    )
    .ok()?;
    Some(StorageSeries::new(
        scope?,
        metadata.dev(),
        metadata.ino(),
        birth,
    ))
}

#[cfg(not(unix))]
fn directory_usage(
    _path: &Path,
    _scope: Option<u64>,
    _budget: &mut UsageBudget,
) -> Result<StorageUsageMeasurement, StorageObservationError> {
    Err(StorageObservationError::Unsupported)
}

#[cfg(unix)]
fn directory_usage(
    path: &Path,
    scope: Option<u64>,
    budget: &mut UsageBudget,
) -> Result<StorageUsageMeasurement, StorageObservationError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    let before = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return absent_usage(path),
        Err(error) => return Err(observation_io_error(error)),
    };
    if !before.is_dir() || before.file_type().is_symlink() {
        return Err(StorageObservationError::UnsafePath);
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(
            (rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK)
                .bits() as i32,
        )
        .open(path)
        .map_err(observation_io_error)?;
    let held = file.metadata().map_err(observation_io_error)?;
    if before.dev() != held.dev() || before.ino() != held.ino() {
        return Err(StorageObservationError::ChangedDuringProbe);
    }
    let initial_entries = budget.entries;
    let mut totals = UsageTotals::default();
    let mut issue = walk_metadata(&file, 0, held.dev(), budget, &mut totals).err();
    if issue.is_none() {
        match std::fs::symlink_metadata(path) {
            Ok(after)
                if !after.file_type().is_symlink()
                    && after.dev() == held.dev()
                    && after.ino() == held.ino() => {}
            _ => issue = Some(StorageObservationError::ChangedDuringProbe),
        }
    }
    if issue.is_none() {
        issue = budget.check().err();
    }
    Ok(StorageUsageMeasurement {
        present: true,
        logical_bytes: issue.is_none().then_some(totals.logical),
        allocated_bytes: issue.is_none().then_some(totals.allocated),
        completeness: if issue.is_none() {
            ObservationCompleteness::Complete
        } else {
            ObservationCompleteness::Partial
        },
        series: metadata_series(&held, scope),
        entries_observed: budget.entries - initial_entries,
        issue,
    })
}

#[cfg(unix)]
#[derive(Default)]
struct UsageTotals {
    logical: u64,
    allocated: u64,
    seen: std::collections::HashSet<(u64, u64)>,
}

#[cfg(unix)]
fn checked_unsigned<T: TryInto<u64>>(value: T) -> Result<u64, StorageObservationError> {
    value
        .try_into()
        .map_err(|_| StorageObservationError::InvalidCapacity)
}

/// Each traversal stays anchored to an open directory. A renamed or replaced
/// child cannot redirect later reads through a symlink or escape into another mount.
#[cfg(unix)]
fn walk_metadata(
    directory: &std::fs::File,
    depth: u32,
    root_device: u64,
    budget: &mut UsageBudget,
    totals: &mut UsageTotals,
) -> Result<(), StorageObservationError> {
    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags, openat, statat};
    use std::os::unix::fs::MetadataExt;
    budget.check()?;
    let before = directory.metadata().map_err(observation_io_error)?;
    if before.dev() != root_device {
        return Err(StorageObservationError::Unsupported);
    }
    if !totals.seen.insert((before.dev(), before.ino())) {
        return Ok(());
    }
    totals.allocated = totals
        .allocated
        .checked_add(
            before
                .blocks()
                .checked_mul(512)
                .ok_or(StorageObservationError::InvalidCapacity)?,
        )
        .ok_or(StorageObservationError::InvalidCapacity)?;
    let mut entries =
        Dir::read_from(directory).map_err(|error| observation_io_error(error.into()))?;
    while let Some(entry) = entries.read() {
        budget.check()?;
        let entry = entry.map_err(|error| observation_io_error(error.into()))?;
        let name = entry.file_name();
        if matches!(name.to_bytes(), b"." | b"..") {
            continue;
        }
        budget.take_entry()?;
        let metadata = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|error| observation_io_error(error.into()))?;
        let device = checked_unsigned(metadata.st_dev)?;
        let inode = checked_unsigned(metadata.st_ino)?;
        if device != root_device {
            return Err(StorageObservationError::Unsupported);
        }
        match FileType::from_raw_mode(metadata.st_mode) {
            FileType::Directory => {
                if depth >= budget.max_depth {
                    return Err(StorageObservationError::BudgetExceeded);
                }
                let child = openat(
                    directory,
                    name,
                    OFlags::RDONLY
                        | OFlags::DIRECTORY
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC
                        | OFlags::NONBLOCK,
                    Mode::empty(),
                )
                .map_err(|error| observation_io_error(error.into()))?;
                let child = std::fs::File::from(child);
                let held = child.metadata().map_err(observation_io_error)?;
                if held.dev() != device || held.ino() != inode {
                    return Err(StorageObservationError::ChangedDuringProbe);
                }
                walk_metadata(&child, depth + 1, root_device, budget, totals)?;
            }
            FileType::RegularFile => {
                if totals.seen.insert((device, inode)) {
                    totals.logical = totals
                        .logical
                        .checked_add(checked_unsigned(metadata.st_size)?)
                        .ok_or(StorageObservationError::InvalidCapacity)?;
                    totals.allocated = totals
                        .allocated
                        .checked_add(
                            checked_unsigned(metadata.st_blocks)?
                                .checked_mul(512)
                                .ok_or(StorageObservationError::InvalidCapacity)?,
                        )
                        .ok_or(StorageObservationError::InvalidCapacity)?;
                }
            }
            _ => return Err(StorageObservationError::UnsafePath),
        }
    }
    let after = directory.metadata().map_err(observation_io_error)?;
    if before.modified().ok() != after.modified().ok() {
        return Err(StorageObservationError::ChangedDuringProbe);
    }
    budget.check()
}

#[derive(Debug, Clone, Copy)]
struct RawCapacity {
    device: u64,
    total_blocks: u64,
    available_blocks: u64,
    fragment_bytes: u64,
}

trait CapacityFilesystem {
    fn capacity(&self, path: &Path, optional: bool)
    -> Result<RawCapacity, StorageObservationError>;
}

struct OsCapacityFilesystem;
#[cfg(unix)]
impl CapacityFilesystem for OsCapacityFilesystem {
    fn capacity(
        &self,
        path: &Path,
        optional: bool,
    ) -> Result<RawCapacity, StorageObservationError> {
        use std::os::unix::fs::MetadataExt;
        let fallback;
        let (actual, before) = match std::fs::symlink_metadata(path) {
            Ok(metadata) => (path, metadata),
            Err(error) if optional && error.kind() == std::io::ErrorKind::NotFound => {
                fallback = path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                (
                    fallback,
                    std::fs::symlink_metadata(fallback).map_err(observation_io_error)?,
                )
            }
            Err(error) => return Err(observation_io_error(error)),
        };
        if before.file_type().is_symlink() || !(before.is_file() || before.is_dir()) {
            return Err(StorageObservationError::UnsafePath);
        }
        // Opening and closing a live SQLite file here would cancel the process's
        // POSIX advisory locks, including locks held by its SQLite connection.
        // Probe the actual path without obtaining a database file descriptor.
        let stat =
            rustix::fs::statvfs(actual).map_err(|error| observation_io_error(error.into()))?;
        let after = std::fs::symlink_metadata(actual).map_err(observation_io_error)?;
        if after.file_type().is_symlink()
            || before.dev() != after.dev()
            || before.ino() != after.ino()
        {
            return Err(StorageObservationError::ChangedDuringProbe);
        }
        Ok(RawCapacity {
            device: before.dev(),
            total_blocks: stat.f_blocks,
            available_blocks: stat.f_bavail,
            fragment_bytes: stat.f_frsize,
        })
    }
}

#[cfg(not(unix))]
impl CapacityFilesystem for OsCapacityFilesystem {
    fn capacity(
        &self,
        _path: &Path,
        _optional: bool,
    ) -> Result<RawCapacity, StorageObservationError> {
        Err(StorageObservationError::Unsupported)
    }
}

#[cfg(unix)]
fn observation_io_error(error: std::io::Error) -> StorageObservationError {
    if error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) {
        return StorageObservationError::UnsafePath;
    }
    match error.kind() {
        std::io::ErrorKind::NotFound => StorageObservationError::MissingPath,
        std::io::ErrorKind::PermissionDenied => StorageObservationError::PermissionDenied,
        _ => StorageObservationError::Unavailable,
    }
}

fn collect_capacity(
    paths: &StoragePaths,
    filesystem: &impl CapacityFilesystem,
    deadline: Duration,
) -> StorageCapacityObservation {
    let started = Instant::now();
    let observed_at = SystemTime::now();
    let mut volumes = Vec::new();
    let mut locations = Vec::with_capacity(paths.entries.len());
    for entry in &paths.entries {
        let volume = if started.elapsed() > deadline {
            Err(StorageObservationError::TimedOut)
        } else {
            filesystem
                .capacity(&entry.path, entry.optional)
                .and_then(|raw| record_capacity(&mut volumes, raw, observed_at))
        };
        locations.push(StorageLocationCapacity {
            location: entry.location,
            volume,
        });
    }
    let elapsed = started.elapsed();
    if elapsed > deadline {
        volumes.clear();
        for location in &mut locations {
            location.volume = Err(StorageObservationError::TimedOut);
        }
    }
    StorageCapacityObservation {
        observed_at,
        elapsed,
        volumes,
        locations,
    }
}

fn record_capacity(
    volumes: &mut Vec<StorageVolumeCapacity>,
    raw: RawCapacity,
    observed_at: SystemTime,
) -> Result<u64, StorageObservationError> {
    let invalid = StorageObservationError::InvalidCapacity;
    if raw.fragment_bytes == 0 {
        return Err(invalid);
    }
    let total = raw
        .total_blocks
        .checked_mul(raw.fragment_bytes)
        .ok_or(invalid)?;
    let available = raw
        .available_blocks
        .checked_mul(raw.fragment_bytes)
        .ok_or(invalid)?;
    let sample = CapacitySample::new(total, available, observed_at).map_err(|_| invalid)?;
    if let Some(existing) = volumes
        .iter_mut()
        .find(|volume| volume.volume_id == raw.device)
    {
        if existing.capacity.total_bytes() != total {
            return Err(StorageObservationError::ChangedDuringProbe);
        }
        existing.capacity = CapacitySample::new(
            total,
            available.min(existing.capacity.available_bytes()),
            observed_at,
        )
        .map_err(|_| invalid)?;
    } else {
        volumes.push(StorageVolumeCapacity {
            volume_id: raw.device,
            capacity: sample,
        });
    }
    Ok(raw.device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fleet_application::storage_observation::{StorageCapacityPort, StorageObservationError};
    use fleet_application::storage_observation::{StorageComponent, StorageUsagePort};
    use fleet_domain::storage_pressure::ObservationCompleteness;
    use fleet_domain::storage_pressure::{CapacityBlockReason, StorageDecision, StoragePolicy};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeFilesystem {
        samples: BTreeMap<PathBuf, Result<RawCapacity, StorageObservationError>>,
        seen: Mutex<Vec<PathBuf>>,
    }

    impl CapacityFilesystem for FakeFilesystem {
        fn capacity(
            &self,
            path: &Path,
            _optional: bool,
        ) -> Result<RawCapacity, StorageObservationError> {
            self.seen.lock().unwrap().push(path.to_path_buf());
            self.samples
                .get(path)
                .cloned()
                .unwrap_or(Err(StorageObservationError::MissingPath))
        }
    }

    fn raw(device: u64, available: u64) -> RawCapacity {
        RawCapacity {
            device,
            total_blocks: 1_000,
            available_blocks: available,
            fragment_bytes: 4_096,
        }
    }

    struct TestObserver {
        paths: StoragePaths,
        filesystem: FakeFilesystem,
    }
    impl StorageCapacityPort for TestObserver {
        fn observe_capacity(&self) -> StorageCapacityObservation {
            collect_capacity(&self.paths, &self.filesystem, CAPACITY_DEADLINE)
        }
    }

    fn fake(
        db: Result<RawCapacity, StorageObservationError>,
        artifact: Result<RawCapacity, StorageObservationError>,
    ) -> TestObserver {
        let fs = FakeFilesystem {
            samples: BTreeMap::from([
                (PathBuf::from("/data/db"), db),
                (PathBuf::from("/objects"), artifact),
            ]),
            ..Default::default()
        };
        TestObserver {
            paths: StoragePaths::controller("/data/db".into(), "/objects".into()),
            filesystem: fs,
        }
    }

    #[test]
    fn configured_paths_and_different_volumes_are_observed_in_bytes() {
        let observer = fake(Ok(raw(10, 200)), Ok(raw(20, 300)));
        let result = observer.observe_capacity();
        assert_eq!(result.volumes.len(), 2);
        assert_eq!(result.volumes[0].capacity.available_bytes(), 200 * 4_096);
        assert_eq!(result.volumes[1].capacity.available_bytes(), 300 * 4_096);
        assert_eq!(
            *observer.filesystem.seen.lock().unwrap(),
            vec![PathBuf::from("/data/db"), PathBuf::from("/objects")]
        );
    }

    #[test]
    fn same_volume_is_deduplicated_with_the_more_conservative_reading() {
        let result = fake(Ok(raw(10, 200)), Ok(raw(10, 100))).observe_capacity();
        assert_eq!(result.volumes.len(), 1);
        assert_eq!(result.volumes[0].capacity.available_bytes(), 100 * 4_096);
        assert_eq!(result.locations[0].volume, result.locations[1].volume);
    }

    #[test]
    fn unavailable_location_is_explicit_and_cannot_admit_using_another_volume() {
        let result = fake(
            Ok(raw(10, 900)),
            Err(StorageObservationError::PermissionDenied),
        )
        .observe_capacity();
        assert_eq!(
            result.locations[1].volume,
            Err(StorageObservationError::PermissionDenied)
        );
        let policy = StoragePolicy::new(1, 2, Duration::from_secs(1)).unwrap();
        assert_eq!(
            result.assess(policy, result.observed_at),
            StorageDecision::Blocked(CapacityBlockReason::Unavailable)
        );
    }

    #[test]
    fn invalid_block_unit_and_multiplication_overflow_are_errors() {
        for bad in [
            RawCapacity {
                fragment_bytes: 0,
                ..raw(10, 1)
            },
            RawCapacity {
                total_blocks: u64::MAX,
                ..raw(10, 1)
            },
            RawCapacity {
                available_blocks: 1_001,
                ..raw(10, 1)
            },
        ] {
            let result = fake(Ok(bad), Ok(raw(20, 200))).observe_capacity();
            assert_eq!(
                result.locations[0].volume,
                Err(StorageObservationError::InvalidCapacity)
            );
        }
    }

    #[test]
    fn inconsistent_total_for_a_single_volume_is_not_silently_combined() {
        let result = fake(
            Ok(raw(10, 200)),
            Ok(RawCapacity {
                total_blocks: 2_000,
                ..raw(10, 300)
            }),
        )
        .observe_capacity();
        assert_eq!(
            result.locations[1].volume,
            Err(StorageObservationError::ChangedDuringProbe)
        );
    }

    #[test]
    fn timed_out_probe_never_exposes_a_completed_capacity() {
        struct Slow;
        impl CapacityFilesystem for Slow {
            fn capacity(
                &self,
                _path: &Path,
                _optional: bool,
            ) -> Result<RawCapacity, StorageObservationError> {
                std::thread::sleep(Duration::from_millis(3));
                Ok(raw(10, 900))
            }
        }
        let result = collect_capacity(
            &StoragePaths::controller("db".into(), "objects".into()),
            &Slow,
            Duration::from_millis(1),
        );
        assert!(result.volumes.is_empty());
        assert!(
            result
                .locations
                .iter()
                .all(|location| location.volume == Err(StorageObservationError::TimedOut))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_required_path_does_not_fall_back_to_the_root_or_parent() {
        let dir = tempfile::tempdir().unwrap();
        let paths = StoragePaths::controller(dir.path().join("absent"), dir.path().to_path_buf());
        let result = FilesystemStorageObserver::new(paths).observe_capacity();
        assert_eq!(
            result.locations[0].volume,
            Err(StorageObservationError::MissingPath)
        );
        assert!(result.locations[1].volume.is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn actual_private_files_use_their_own_filesystem_without_reading_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("database");
        std::fs::write(&db, b"not a database and never parsed").unwrap();
        let artifacts = dir.path().join("objects");
        std::fs::create_dir(&artifacts).unwrap();
        let observer =
            FilesystemStorageObserver::new(StoragePaths::controller(db.clone(), artifacts));
        let observed = observer.observe_capacity();
        assert!(
            observed
                .locations
                .iter()
                .all(|location| location.volume.is_ok())
        );
        let expected = rustix::fs::statvfs(&db).unwrap();
        assert_eq!(observed.volumes.len(), 1);
        assert_eq!(
            observed.volumes[0].capacity.total_bytes(),
            expected.f_blocks * expected.f_frsize
        );
        assert_eq!(
            std::fs::read(db).unwrap(),
            b"not a database and never parsed"
        );
    }

    #[cfg(unix)]
    #[test]
    fn optional_agent_files_probe_their_existing_parents_but_symlinks_fail_closed() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("reports.sqlite3");
        let nonce = dir.path().join("task_nonces.log");
        let paths = StoragePaths::agent(journal.clone(), nonce.clone());
        assert!(
            FilesystemStorageObserver::new(paths.clone())
                .observe_capacity()
                .locations
                .iter()
                .all(|l| l.volume.is_ok())
        );
        assert!(!journal.exists() && !nonce.exists());
        std::os::unix::fs::symlink(dir.path(), &nonce).unwrap();
        let result = FilesystemStorageObserver::new(paths).observe_capacity();
        assert_eq!(
            result.locations[1].volume,
            Err(StorageObservationError::UnsafePath)
        );
    }

    #[test]
    fn controller_usage_separates_known_files_and_optional_absence() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db");
        std::fs::write(&db, b"database fixture").unwrap();
        std::fs::write(dir.path().join("db-wal"), b"wal").unwrap();
        let artifacts = dir.path().join("artifacts");
        std::fs::create_dir(&artifacts).unwrap();
        std::fs::write(artifacts.join("one"), b"artifact").unwrap();
        let result =
            FilesystemStorageObserver::new(StoragePaths::controller(db, artifacts)).observe_usage();
        assert_eq!(result.components.len(), 4);
        let values: Vec<_> = result
            .components
            .iter()
            .map(|c| (c.component, c.measurement.as_ref().unwrap()))
            .collect();
        assert_eq!(values[0].1.logical_bytes, Some(16));
        assert_eq!(values[1].1.logical_bytes, Some(3));
        assert_eq!(values[2].0, StorageComponent::ControllerShm);
        assert!(!values[2].1.present);
        assert_eq!(values[2].1.logical_bytes, Some(0));
        assert!(values[2].1.series.is_none());
        assert_eq!(values[3].1.logical_bytes, Some(8));
        assert!(
            values
                .iter()
                .all(|(_, v)| v.completeness == ObservationCompleteness::Complete)
        );
    }

    #[cfg(unix)]
    #[test]
    fn uncreated_artifact_root_observes_its_existing_parent_without_creating_it() {
        let dir = tempfile::tempdir().unwrap();
        let database = dir.path().join("database");
        let artifacts = dir.path().join("artifacts");
        std::fs::write(&database, b"metadata fixture").unwrap();
        let observer = FilesystemStorageObserver::new(StoragePaths::controller(
            database.clone(),
            artifacts.clone(),
        ));
        let capacity = observer.observe_capacity();
        assert!(
            capacity
                .locations
                .iter()
                .all(|location| location.volume.is_ok())
        );
        assert_eq!(capacity.volumes.len(), 1);
        let usage = observer.observe_usage();
        let artifact = usage
            .components
            .iter()
            .find(|entry| entry.component == StorageComponent::Artifacts)
            .unwrap()
            .measurement
            .as_ref()
            .unwrap();
        assert!(!artifact.present);
        assert_eq!(artifact.logical_bytes, Some(0));
        assert_eq!(artifact.allocated_bytes, Some(0));
        assert_eq!(artifact.series, None);
        assert!(!artifacts.exists());
        let missing_parent = FilesystemStorageObserver::new(StoragePaths::controller(
            database,
            dir.path().join("missing").join("artifacts"),
        ))
        .observe_capacity();
        assert_eq!(
            missing_parent.locations[1].volume,
            Err(StorageObservationError::MissingPath)
        );
    }

    #[test]
    fn bounded_tree_never_reports_a_truncated_scan_as_zero_or_complete() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..5 {
            std::fs::write(dir.path().join(i.to_string()), b"fixture").unwrap();
        }
        let mut budget = UsageBudget::new(2, 4, Duration::from_secs(1));
        let usage = directory_usage(dir.path(), Some(1), &mut budget).unwrap();
        assert_eq!(usage.completeness, ObservationCompleteness::Partial);
        assert_eq!(usage.entries_observed, 2);
        assert_eq!(usage.logical_bytes, None);
        assert_eq!(usage.allocated_bytes, None);
        assert_eq!(usage.issue, Some(StorageObservationError::BudgetExceeded));
    }

    #[cfg(unix)]
    #[test]
    fn metadata_scan_never_follows_an_artifact_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let external = tempfile::tempdir().unwrap();
        std::fs::write(external.path().join("secret"), b"must not enter totals").unwrap();
        std::os::unix::fs::symlink(external.path(), dir.path().join("escape")).unwrap();
        let mut budget = UsageBudget::new(1_024, 4, Duration::from_secs(1));
        let usage = directory_usage(dir.path(), Some(1), &mut budget).unwrap();
        assert_eq!(usage.completeness, ObservationCompleteness::Partial);
        assert_eq!(usage.logical_bytes, None);
        assert_eq!(usage.issue, Some(StorageObservationError::UnsafePath));
    }

    #[test]
    fn directory_depth_and_elapsed_deadlines_are_explicit_partial_states() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("a/b")).unwrap();
        let mut budget = UsageBudget::new(1_024, 1, Duration::from_secs(1));
        let usage = directory_usage(dir.path(), Some(1), &mut budget).unwrap();
        assert_eq!(usage.issue, Some(StorageObservationError::BudgetExceeded));
        let mut budget = UsageBudget::new(1_024, 4, Duration::ZERO);
        let usage = directory_usage(dir.path(), Some(1), &mut budget).unwrap();
        assert_eq!(usage.completeness, ObservationCompleteness::Partial);
        assert_eq!(usage.issue, Some(StorageObservationError::TimedOut));
    }

    #[cfg(unix)]
    #[test]
    fn hardlinked_artifact_blocks_and_lengths_are_not_counted_twice() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("one"), b"fixture").unwrap();
        std::fs::hard_link(dir.path().join("one"), dir.path().join("two")).unwrap();
        let mut budget = UsageBudget::new(1_024, 4, Duration::from_secs(1));
        let usage = directory_usage(dir.path(), Some(1), &mut budget).unwrap();
        assert_eq!(usage.logical_bytes, Some(7));
        assert_eq!(usage.completeness, ObservationCompleteness::Complete);
    }

    #[test]
    fn agent_usage_tracks_nonce_and_optional_rollback_without_creating_them() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join("reports.sqlite3");
        let nonce = dir.path().join("task_nonces.log");
        std::fs::write(&journal, b"journal").unwrap();
        std::fs::write(&nonce, b"opaque fixture digest\n").unwrap();
        let result =
            FilesystemStorageObserver::new(StoragePaths::agent(journal.clone(), nonce.clone()))
                .observe_usage();
        assert_eq!(result.components.len(), 3);
        assert_eq!(
            result.components[0]
                .measurement
                .as_ref()
                .unwrap()
                .logical_bytes,
            Some(7)
        );
        assert!(!result.components[1].measurement.as_ref().unwrap().present);
        assert_eq!(
            result.components[2]
                .measurement
                .as_ref()
                .unwrap()
                .logical_bytes,
            Some(22)
        );
        assert!(!dir.path().join("reports.sqlite3-journal").exists());
        assert_eq!(std::fs::read(nonce).unwrap(), b"opaque fixture digest\n");
    }

    #[cfg(unix)]
    #[test]
    fn file_identity_survives_length_change_and_resets_on_replacement_or_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        std::fs::write(&path, b"one").unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let first = file_usage(&path, false, Some(1)).unwrap();
        std::fs::write(&path, b"a larger value").unwrap();
        let changed = file_usage(&path, false, Some(1)).unwrap();
        assert_eq!(first.series, changed.series);
        assert_eq!(changed.logical_bytes, Some(14));
        let replacement = dir.path().join("replacement");
        std::fs::write(&replacement, b"new").unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        let replaced = file_usage(&path, false, Some(1)).unwrap();
        let restarted = file_usage(&path, false, Some(2)).unwrap();
        if held.metadata().unwrap().created().is_ok() {
            assert!(first.series.is_some());
            assert_ne!(first.series, replaced.series);
            assert_ne!(replaced.series, restarted.series);
        } else {
            assert!(
                first.series.is_none() && changed.series.is_none() && replaced.series.is_none()
            );
        }
        assert!(file_usage(&path, false, None).unwrap().series.is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_database_path_keeps_its_real_wal_suffix() {
        use std::os::unix::ffi::OsStringExt;
        let dir = tempfile::tempdir().unwrap();
        let database = dir
            .path()
            .join(std::ffi::OsString::from_vec(vec![b'd', b'b', 0xff]));
        let wal = dir.path().join(std::ffi::OsString::from_vec(vec![
            b'd', b'b', 0xff, b'-', b'w', b'a', b'l',
        ]));
        std::fs::write(&database, b"db").unwrap();
        std::fs::write(wal, b"three").unwrap();
        let artifacts = dir.path().join("objects");
        std::fs::create_dir(&artifacts).unwrap();
        let result = FilesystemStorageObserver::new(StoragePaths::controller(database, artifacts))
            .observe_usage();
        assert_eq!(
            result.components[1]
                .measurement
                .as_ref()
                .unwrap()
                .logical_bytes,
            Some(5)
        );
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_suffix_is_preserved_even_when_the_host_filesystem_rejects_that_name() {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        let path = PathBuf::from(std::ffi::OsString::from_vec(vec![b'd', b'b', 0xff]));
        assert_eq!(
            with_suffix(&path, "-wal").as_os_str().as_bytes(),
            &[b'd', b'b', 0xff, b'-', b'w', b'a', b'l']
        );
    }

    #[cfg(unix)]
    #[test]
    fn signed_platform_metadata_and_missing_required_usage_never_become_zero() {
        assert_eq!(
            checked_unsigned(-1_i64),
            Err(StorageObservationError::InvalidCapacity)
        );
        assert_eq!(checked_unsigned(u64::MAX), Ok(u64::MAX));
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            file_usage(&dir.path().join("absent"), false, Some(1)),
            Err(StorageObservationError::MissingPath)
        );
    }
}
