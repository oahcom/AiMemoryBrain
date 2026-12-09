use memory_storage_sqlite::platform_fence::{
    FilesystemKind, PlatformFence, PlatformFenceError, PlatformFenceState, PlatformProbe,
    PlatformTarget,
};

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_SEQUENCE: AtomicU64 = AtomicU64::new(0);

struct InjectedProbe {
    target: PlatformTarget,
    filesystem: FilesystemKind,
    lock_available: bool,
}

impl InjectedProbe {
    fn new(target: PlatformTarget, filesystem: FilesystemKind) -> Self {
        Self {
            target,
            filesystem,
            lock_available: true,
        }
    }

    fn without_lock(mut self) -> Self {
        self.lock_available = false;
        self
    }
}

impl PlatformProbe for InjectedProbe {
    fn target(&self) -> PlatformTarget {
        self.target
    }

    fn filesystem_kind(&self, _directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
        Ok(self.filesystem)
    }

    fn probe_lock(&self, _directory: &Path) -> Result<(), PlatformFenceError> {
        if self.lock_available {
            Ok(())
        } else {
            Err(PlatformFenceError::FileLockUnavailable(
                "injected lock failure".to_owned(),
            ))
        }
    }
}

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);

        let path = std::env::temp_dir().join(format!(
            "aimba-platform-fence-test-{}-{sequence}",
            std::process::id()
        ));

        fs::create_dir_all(&path).expect("create test directory");

        Self(path)
    }

    fn under(parent: &Path) -> Option<Self> {
        let sequence = TEST_SEQUENCE.fetch_add(1, Ordering::Relaxed);

        let path = parent.join(format!(
            "aimba-platform-fence-test-{}-{sequence}",
            std::process::id()
        ));

        match fs::create_dir(&path) {
            Ok(()) => Some(Self(path)),
            Err(_) => None,
        }
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_recovery_fenced(fence: &PlatformFence) {
    assert!(
        matches!(fence.state(), PlatformFenceState::RecoveryFenced { .. }),
        "expected RecoveryFenced, got {:?}",
        fence.state()
    );

    assert!(
        matches!(
            fence.ensure_operational(),
            Err(PlatformFenceError::RecoveryFenced(_))
        ),
        "recovery-fenced storage must reject operational access"
    );

    assert!(
        matches!(
            fence.guard_persistence(),
            Err(PlatformFenceError::RecoveryFenced(_))
        ),
        "recovery-fenced storage must reject persistence"
    );
}

#[test]
fn unsupported_platforms_are_recovery_fenced_before_db_creation() {
    let directory = TestDirectory::new();

    let database = directory.path().join("must-not-be-created.sqlite");

    let targets = [
        PlatformTarget::MacOs,
        PlatformTarget::Bsd,
        PlatformTarget::Other,
    ];

    for target in targets {
        let probe = InjectedProbe::new(target, FilesystemKind::Ext4);

        let fence = PlatformFence::initialize(&probe, directory.path());

        assert_recovery_fenced(&fence);

        assert_eq!(fence.target(), target);

        assert_eq!(fence.filesystem(), FilesystemKind::Unknown);

        assert!(matches!(
            fence.guard_db_open(&database),
            Err(PlatformFenceError::RecoveryFenced(_))
        ));

        assert!(
            !database.exists(),
            "database was created for unsupported platform {target:?}"
        );
    }
}

#[test]
fn unsupported_platforms_do_not_reach_filesystem_or_lock_probes() {
    use std::sync::atomic::AtomicUsize;

    struct CountingProbe {
        filesystem_calls: AtomicUsize,
        lock_calls: AtomicUsize,
    }

    impl PlatformProbe for CountingProbe {
        fn target(&self) -> PlatformTarget {
            PlatformTarget::Other
        }

        fn filesystem_kind(&self, _directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
            self.filesystem_calls.fetch_add(1, Ordering::SeqCst);
            Ok(FilesystemKind::Ext4)
        }

        fn probe_lock(&self, _directory: &Path) -> Result<(), PlatformFenceError> {
            self.lock_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let directory = TestDirectory::new();

    let probe = CountingProbe {
        filesystem_calls: AtomicUsize::new(0),
        lock_calls: AtomicUsize::new(0),
    };

    let fence = PlatformFence::initialize(&probe, directory.path());

    assert_recovery_fenced(&fence);

    assert_eq!(
        probe.filesystem_calls.load(Ordering::SeqCst),
        0,
        "unsupported platforms must not execute filesystem probes"
    );

    assert_eq!(
        probe.lock_calls.load(Ordering::SeqCst),
        0,
        "unsupported platforms must not execute lock probes"
    );
}

#[test]
fn non_local_filesystems_are_recovery_fenced() {
    let directory = TestDirectory::new();

    let filesystems = [
        FilesystemKind::Nfs,
        FilesystemKind::Cifs,
        FilesystemKind::Smb,
        FilesystemKind::Fuse,
        FilesystemKind::Tmpfs,
        FilesystemKind::Overlay,
        FilesystemKind::NineP,
        FilesystemKind::Fat32,
        FilesystemKind::ExFat,
        FilesystemKind::Other,
        FilesystemKind::Unknown,
    ];

    for filesystem in filesystems {
        let probe = InjectedProbe::new(PlatformTarget::Linux, filesystem);

        let fence = PlatformFence::initialize(&probe, directory.path());

        assert_recovery_fenced(&fence);

        assert_eq!(
            fence.filesystem(),
            filesystem,
            "filesystem classification was not preserved"
        );
    }
}

#[test]
fn non_local_filesystems_do_not_reach_lock_probe() {
    use std::sync::atomic::AtomicUsize;

    struct CountingProbe {
        lock_calls: AtomicUsize,
    }

    impl PlatformProbe for CountingProbe {
        fn target(&self) -> PlatformTarget {
            PlatformTarget::Linux
        }

        fn filesystem_kind(&self, _directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
            Ok(FilesystemKind::Tmpfs)
        }

        fn probe_lock(&self, _directory: &Path) -> Result<(), PlatformFenceError> {
            self.lock_calls.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    let directory = TestDirectory::new();

    let probe = CountingProbe {
        lock_calls: AtomicUsize::new(0),
    };

    let fence = PlatformFence::initialize(&probe, directory.path());

    assert_recovery_fenced(&fence);

    assert_eq!(
        probe.lock_calls.load(Ordering::SeqCst),
        0,
        "a rejected filesystem must not reach the lock probe"
    );
}

#[test]
fn linux_local_filesystem_and_lock_probe_are_required() {
    let directory = TestDirectory::new();

    let local_filesystems = [
        FilesystemKind::Ext2,
        FilesystemKind::Ext3,
        FilesystemKind::Ext4,
        FilesystemKind::Xfs,
        FilesystemKind::Btrfs,
        FilesystemKind::F2fs,
        FilesystemKind::Jfs,
        FilesystemKind::Zfs,
    ];

    for filesystem in local_filesystems {
        let probe = InjectedProbe::new(PlatformTarget::Linux, filesystem);

        let fence = PlatformFence::initialize(&probe, directory.path());

        assert!(
            fence.ensure_operational().is_ok(),
            "approved Linux filesystem {filesystem:?} should pass"
        );

        assert_eq!(fence.state(), &PlatformFenceState::Operational);
    }

    let probe = InjectedProbe::new(PlatformTarget::Linux, FilesystemKind::Ext4).without_lock();

    let fence = PlatformFence::initialize(&probe, directory.path());

    assert_recovery_fenced(&fence);
}

#[test]
fn windows_ntfs_policy_allows_only_ntfs_with_lock_support() {
    let directory = TestDirectory::new();

    let probe = InjectedProbe::new(PlatformTarget::Windows, FilesystemKind::Ntfs);

    let fence = PlatformFence::initialize(&probe, directory.path());

    assert_eq!(fence.state(), &PlatformFenceState::Operational);

    assert!(fence.ensure_operational().is_ok());

    let non_ntfs = [
        FilesystemKind::Fat32,
        FilesystemKind::ExFat,
        FilesystemKind::Smb,
        FilesystemKind::Nfs,
        FilesystemKind::Cifs,
        FilesystemKind::Fuse,
        FilesystemKind::Unknown,
    ];

    for filesystem in non_ntfs {
        let probe = InjectedProbe::new(PlatformTarget::Windows, filesystem);

        let fence = PlatformFence::initialize(&probe, directory.path());

        assert_recovery_fenced(&fence);

        assert_eq!(fence.filesystem(), filesystem);
    }

    let probe = InjectedProbe::new(PlatformTarget::Windows, FilesystemKind::Ntfs).without_lock();

    let fence = PlatformFence::initialize(&probe, directory.path());

    assert_recovery_fenced(&fence);
}

#[cfg(target_os = "linux")]
#[test]
fn real_linux_tmp_directory_is_classified_and_fenced_when_tmpfs() {
    use memory_storage_sqlite::platform_fence::NativePlatformProbe;

    let directory = Path::new("/tmp");

    let probe = NativePlatformProbe;

    let filesystem = probe
        .filesystem_kind(directory)
        .expect("statfs must classify /tmp");

    let fence = PlatformFence::initialize(&probe, directory);

    assert_eq!(
        fence.filesystem(),
        filesystem,
        "the fence must preserve the native filesystem classification"
    );

    if !matches!(
        filesystem,
        FilesystemKind::Ext2
            | FilesystemKind::Ext3
            | FilesystemKind::Ext4
            | FilesystemKind::Xfs
            | FilesystemKind::Btrfs
            | FilesystemKind::F2fs
            | FilesystemKind::Jfs
            | FilesystemKind::Zfs
    ) {
        assert_recovery_fenced(&fence);
    }
}

#[cfg(target_os = "linux")]
#[test]
fn real_linux_disk_directory_passes_when_supported_and_lockable() {
    use memory_storage_sqlite::platform_fence::NativePlatformProbe;

    let mut candidates = Vec::new();

    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".cache"));
    }

    candidates.extend([
        PathBuf::from("/home/ubuntu/.cache"),
        PathBuf::from("/var/cache"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/"),
    ]);

    let probe = NativePlatformProbe;

    let mut test_directory = None;

    for candidate in candidates {
        if !candidate.is_dir() {
            continue;
        }

        let filesystem = match probe.filesystem_kind(&candidate) {
            Ok(filesystem) => filesystem,
            Err(_) => continue,
        };

        let approved = matches!(
            filesystem,
            FilesystemKind::Ext2
                | FilesystemKind::Ext3
                | FilesystemKind::Ext4
                | FilesystemKind::Xfs
                | FilesystemKind::Btrfs
                | FilesystemKind::F2fs
                | FilesystemKind::Jfs
                | FilesystemKind::Zfs
        );

        if !approved {
            continue;
        }

        if let Some(directory) = TestDirectory::under(&candidate) {
            test_directory = Some(directory);
            break;
        }
    }

    let Some(directory) = test_directory else {
        eprintln!("skipping native disk probe: no writable approved local filesystem directory");
        return;
    };

    let fence = PlatformFence::initialize(&probe, directory.path());

    assert!(
        fence.ensure_operational().is_ok(),
        "native local-disk filesystem and OFD locking should pass: {:?}",
        fence.state()
    );

    assert_eq!(fence.state(), &PlatformFenceState::Operational);
}

#[cfg(target_os = "linux")]
#[test]
fn real_linux_lock_probe_does_not_leave_probe_files() {
    use memory_storage_sqlite::platform_fence::NativePlatformProbe;

    let mut candidates = Vec::new();

    if let Some(home) = std::env::var_os("HOME") {
        candidates.push(PathBuf::from(home).join(".cache"));
    }

    candidates.extend([
        PathBuf::from("/home/ubuntu/.cache"),
        PathBuf::from("/var/cache"),
        PathBuf::from("/var/tmp"),
        PathBuf::from("/"),
    ]);

    let probe = NativePlatformProbe;

    let mut directory = None;

    for candidate in candidates {
        if !candidate.is_dir() {
            continue;
        }

        let filesystem = match probe.filesystem_kind(&candidate) {
            Ok(filesystem) => filesystem,
            Err(_) => continue,
        };

        let approved = matches!(
            filesystem,
            FilesystemKind::Ext2
                | FilesystemKind::Ext3
                | FilesystemKind::Ext4
                | FilesystemKind::Xfs
                | FilesystemKind::Btrfs
                | FilesystemKind::F2fs
                | FilesystemKind::Jfs
                | FilesystemKind::Zfs
        );

        if !approved {
            continue;
        }

        if let Some(created) = TestDirectory::under(&candidate) {
            directory = Some(created);
            break;
        }
    }

    let Some(directory) = directory else {
        eprintln!("skipping real OFD probe: no writable approved local disk directory");
        return;
    };

    let before = fs::read_dir(directory.path())
        .expect("read directory before native OFD probe")
        .count();

    // Deliberately invoke the native probe directly.
    // PlatformFence::initialize would reject tmpfs before reaching probe_lock.
    probe
        .probe_lock(directory.path())
        .expect("native F_OFD_SETLK/F_OFD_GETLK probe must succeed");

    let after = fs::read_dir(directory.path())
        .expect("read directory after native OFD probe")
        .count();

    assert_eq!(
        before, after,
        "native OFD lock probing must clean up its temporary file"
    );
}
