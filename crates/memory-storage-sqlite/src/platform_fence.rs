use std::error::Error;
use std::fmt;
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::path::PathBuf;

#[cfg(any(target_os = "linux", target_os = "windows"))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(any(target_os = "linux", target_os = "windows"))]
static PROBE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlatformTarget {
    Linux,
    Windows,
    MacOs,
    Bsd,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilesystemKind {
    Ext2,
    Ext3,
    Ext4,
    Xfs,
    Btrfs,
    F2fs,
    Jfs,
    Zfs,
    Ntfs,
    Fat32,
    ExFat,
    Nfs,
    Cifs,
    Smb,
    Fuse,
    Tmpfs,
    Overlay,
    NineP,
    Other,
    Unknown,
}

impl FilesystemKind {
    fn is_allowed_for(self, target: PlatformTarget) -> bool {
        match target {
            PlatformTarget::Linux => matches!(
                self,
                Self::Ext2
                    | Self::Ext3
                    | Self::Ext4
                    | Self::Xfs
                    | Self::Btrfs
                    | Self::F2fs
                    | Self::Jfs
                    | Self::Zfs
            ),
            PlatformTarget::Windows => self == Self::Ntfs,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformFenceState {
    Operational,
    RecoveryFenced { reason: String },
}

impl PlatformFenceState {
    pub fn is_operational(&self) -> bool {
        matches!(self, Self::Operational)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlatformFenceError {
    UnsupportedPlatform(PlatformTarget),
    NonLocalFilesystem(FilesystemKind),
    FileLockUnavailable(String),
    ProbeFailed(String),
    RecoveryFenced(String),
}

impl fmt::Display for PlatformFenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedPlatform(target) => {
                write!(f, "unsupported storage platform: {target:?}")
            }
            Self::NonLocalFilesystem(kind) => {
                write!(f, "non-local or unapproved filesystem: {kind:?}")
            }
            Self::FileLockUnavailable(reason) => {
                write!(f, "required filesystem lock unavailable: {reason}")
            }
            Self::ProbeFailed(reason) => {
                write!(f, "platform probe failed: {reason}")
            }
            Self::RecoveryFenced(reason) => {
                write!(f, "storage is recovery-fenced: {reason}")
            }
        }
    }
}

impl Error for PlatformFenceError {}

pub trait PlatformProbe: Send + Sync {
    fn target(&self) -> PlatformTarget;

    fn filesystem_kind(&self, directory: &Path) -> Result<FilesystemKind, PlatformFenceError>;

    fn probe_lock(&self, directory: &Path) -> Result<(), PlatformFenceError>;
}

pub struct PlatformFence {
    state: PlatformFenceState,
    target: PlatformTarget,
    filesystem: FilesystemKind,
}

impl fmt::Debug for PlatformFence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PlatformFence")
            .field("state", &self.state)
            .field("target", &self.target)
            .field("filesystem", &self.filesystem)
            .finish()
    }
}

impl PlatformFence {
    pub fn initialize<P: PlatformProbe>(probe: &P, directory: impl AsRef<Path>) -> Self {
        let directory = directory.as_ref();
        let target = probe.target();

        let mut fence = Self {
            state: PlatformFenceState::RecoveryFenced {
                reason: "platform fence has not completed initialization".to_owned(),
            },
            target,
            filesystem: FilesystemKind::Unknown,
        };

        // Unsupported platforms must be rejected before filesystem probing,
        // lock probing, database creation, or persistence operations.
        if !matches!(target, PlatformTarget::Linux | PlatformTarget::Windows) {
            fence.set_error(PlatformFenceError::UnsupportedPlatform(target));
            return fence;
        }

        let filesystem = match probe.filesystem_kind(directory) {
            Ok(kind) => kind,
            Err(error) => {
                fence.set_error(error);
                return fence;
            }
        };

        fence.filesystem = filesystem;

        if !filesystem.is_allowed_for(target) {
            fence.set_error(PlatformFenceError::NonLocalFilesystem(filesystem));
            return fence;
        }

        if let Err(error) = probe.probe_lock(directory) {
            fence.set_error(error);
            return fence;
        }

        fence.state = PlatformFenceState::Operational;
        fence
    }

    pub fn for_directory(directory: impl AsRef<Path>) -> Self {
        Self::initialize(&NativePlatformProbe, directory)
    }

    fn set_error(&mut self, error: PlatformFenceError) {
        self.state = PlatformFenceState::RecoveryFenced {
            reason: error.to_string(),
        };
    }

    pub fn state(&self) -> &PlatformFenceState {
        &self.state
    }

    pub fn target(&self) -> PlatformTarget {
        self.target
    }

    pub fn filesystem(&self) -> FilesystemKind {
        self.filesystem
    }

    pub fn ensure_operational(&self) -> Result<(), PlatformFenceError> {
        match &self.state {
            PlatformFenceState::Operational => Ok(()),
            PlatformFenceState::RecoveryFenced { reason } => {
                Err(PlatformFenceError::RecoveryFenced(reason.clone()))
            }
        }
    }

    pub fn guard_db_open(&self, database_path: impl AsRef<Path>) -> Result<(), PlatformFenceError> {
        self.ensure_operational()?;

        let path = database_path.as_ref();
        if path.as_os_str().is_empty() {
            return Err(PlatformFenceError::RecoveryFenced(
                "database path must not be empty".to_owned(),
            ));
        }

        // Reject symlinks on the target database file and its SQLite sidecars
        // (WAL/SHM/journal) as well as any existing parent directory symlink to
        // prevent mount-point or symlink escape out of the fenced volume.
        let mut candidates = vec![path.to_path_buf()];
        for suffix in ["-wal", "-shm", "-journal"] {
            let mut os = path.as_os_str().to_os_string();
            os.push(suffix);
            candidates.push(PathBuf::from(os));
        }
        for candidate in candidates {
            match std::fs::symlink_metadata(&candidate) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(PlatformFenceError::RecoveryFenced(format!(
                        "symlink database path rejected: {}",
                        candidate.display()
                    )));
                }
                Ok(_) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => {
                    return Err(PlatformFenceError::RecoveryFenced(format!(
                        "failed to inspect database path {}: {err}",
                        candidate.display()
                    )));
                }
            }
        }

        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            if let Ok(meta) = std::fs::symlink_metadata(parent) {
                if meta.file_type().is_symlink() {
                    return Err(PlatformFenceError::RecoveryFenced(format!(
                        "symlink parent directory rejected: {}",
                        parent.display()
                    )));
                }
            }
        }

        Ok(())
    }

    pub fn guard_persistence(&self) -> Result<(), PlatformFenceError> {
        self.ensure_operational()
    }
}

pub struct NativePlatformProbe;

impl PlatformProbe for NativePlatformProbe {
    fn target(&self) -> PlatformTarget {
        native_target()
    }

    fn filesystem_kind(&self, directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
        native_filesystem_kind(directory)
    }

    fn probe_lock(&self, directory: &Path) -> Result<(), PlatformFenceError> {
        native_lock_probe(directory)
    }
}

#[cfg(target_os = "linux")]
fn native_target() -> PlatformTarget {
    PlatformTarget::Linux
}

#[cfg(target_os = "windows")]
fn native_target() -> PlatformTarget {
    PlatformTarget::Windows
}

#[cfg(target_os = "macos")]
fn native_target() -> PlatformTarget {
    PlatformTarget::MacOs
}

#[cfg(any(
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
fn native_target() -> PlatformTarget {
    PlatformTarget::Bsd
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "windows",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
fn native_target() -> PlatformTarget {
    PlatformTarget::Other
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;

    use std::ffi::CString;
    use std::fs::{self, File, OpenOptions};
    use std::os::raw::{c_char, c_int, c_long, c_short, c_ulong};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::AsRawFd;

    const F_OFD_GETLK: c_int = 36;
    const F_OFD_SETLK: c_int = 37;

    const F_WRLCK: c_short = 1;
    const F_UNLCK: c_short = 2;
    const SEEK_SET: c_short = 0;

    const EXT_MAGIC: u64 = 0xEF53;
    const XFS_MAGIC: u64 = 0x5846_5342;
    const BTRFS_MAGIC: u64 = 0x9123_68E3;
    const F2FS_MAGIC: u64 = 0xF2F5_2010;
    const JFS_MAGIC: u64 = 0x3153_464A;
    const ZFS_MAGIC: u64 = 0x2FC1_2FC1;
    const NFS_MAGIC: u64 = 0x6969;
    const CIFS_MAGIC: u64 = 0xFF53_4D42;
    const SMB_MAGIC: u64 = 0xFE53_4D42;
    const FUSE_MAGIC: u64 = 0x6573_5546;
    const TMPFS_MAGIC: u64 = 0x0102_1994;
    const OVERLAY_MAGIC: u64 = 0x794C_7630;
    const NINEP_MAGIC: u64 = 0x0102_1997;

    // Linux struct flock. Fields are part of the kernel ABI even when
    // individual members are not directly inspected by Rust code.
    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxFlock {
        l_type: c_short,
        l_whence: c_short,
        l_start: i64,
        l_len: i64,
        l_pid: c_int,
    }

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxFsid {
        val: [c_int; 2],
    }

    // Linux struct statfs. The complete layout must be retained because
    // statfs writes the entire ABI structure.
    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatfs {
        f_type: c_long,
        f_bsize: c_long,
        f_blocks: c_ulong,
        f_bfree: c_ulong,
        f_bavail: c_ulong,
        f_files: c_ulong,
        f_ffree: c_ulong,
        f_fsid: LinuxFsid,
        f_namelen: c_long,
        f_frsize: c_long,
        f_flags: c_long,
        f_spare: [c_long; 4],
    }

    // Rust 2021 extern block syntax.
    extern "C" {
        fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;

        fn statfs(path: *const c_char, buffer: *mut LinuxStatfs) -> c_int;
    }

    fn filesystem_from_magic(magic: u64) -> FilesystemKind {
        match magic {
            EXT_MAGIC => FilesystemKind::Ext4,
            XFS_MAGIC => FilesystemKind::Xfs,
            BTRFS_MAGIC => FilesystemKind::Btrfs,
            F2FS_MAGIC => FilesystemKind::F2fs,
            JFS_MAGIC => FilesystemKind::Jfs,
            ZFS_MAGIC => FilesystemKind::Zfs,
            NFS_MAGIC => FilesystemKind::Nfs,
            CIFS_MAGIC => FilesystemKind::Cifs,
            SMB_MAGIC => FilesystemKind::Smb,
            FUSE_MAGIC => FilesystemKind::Fuse,
            TMPFS_MAGIC => FilesystemKind::Tmpfs,
            OVERLAY_MAGIC => FilesystemKind::Overlay,
            NINEP_MAGIC => FilesystemKind::NineP,
            _ => FilesystemKind::Unknown,
        }
    }

    pub(super) fn filesystem_kind(directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
        let path = CString::new(directory.as_os_str().as_bytes()).map_err(|error| {
            PlatformFenceError::ProbeFailed(format!("invalid filesystem path: {error}"))
        })?;

        let mut info = std::mem::MaybeUninit::<LinuxStatfs>::uninit();

        // SAFETY:
        // - path is a valid NUL-terminated CString.
        // - info points to sufficiently sized, correctly aligned storage.
        // - statfs initializes the output structure on success.
        let result = unsafe { statfs(path.as_ptr(), info.as_mut_ptr()) };

        if result != 0 {
            return Err(PlatformFenceError::ProbeFailed(
                std::io::Error::last_os_error().to_string(),
            ));
        }

        // SAFETY: statfs returned success and initialized the output.
        let info = unsafe { info.assume_init() };

        Ok(filesystem_from_magic(info.f_type as u64))
    }

    fn create_probe_file(directory: &Path) -> Result<(PathBuf, File), PlatformFenceError> {
        for _ in 0..16 {
            let sequence = PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed);

            let path = directory.join(format!(
                ".aimba-ofd-probe-{}-{sequence}",
                std::process::id()
            ));

            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    continue;
                }
                Err(error) => {
                    return Err(PlatformFenceError::FileLockUnavailable(error.to_string()));
                }
            }
        }

        Err(PlatformFenceError::FileLockUnavailable(
            "could not allocate a unique OFD probe file".to_owned(),
        ))
    }

    fn set_lock(fd: c_int, lock: &mut LinuxFlock) -> c_int {
        // SAFETY:
        // fcntl receives a valid file descriptor and a pointer to a
        // correctly laid out Linux struct flock.
        unsafe { fcntl(fd, F_OFD_SETLK, lock as *mut LinuxFlock) }
    }

    fn get_lock(fd: c_int, lock: &mut LinuxFlock) -> c_int {
        // SAFETY:
        // fcntl receives a valid file descriptor and a pointer to a
        // correctly laid out Linux struct flock.
        unsafe { fcntl(fd, F_OFD_GETLK, lock as *mut LinuxFlock) }
    }

    fn remove_probe_file(path: &Path) -> Result<(), PlatformFenceError> {
        fs::remove_file(path).map_err(|error| {
            PlatformFenceError::FileLockUnavailable(format!(
                "could not remove temporary lock probe: {error}"
            ))
        })
    }

    fn perform_lock_probe(path: &Path, file: &File) -> Result<(), PlatformFenceError> {
        let fd = file.as_raw_fd();

        let mut lock = LinuxFlock {
            l_type: F_WRLCK,
            l_whence: SEEK_SET,
            l_start: 0,
            l_len: 1,
            l_pid: 0,
        };

        if set_lock(fd, &mut lock) != 0 {
            return Err(PlatformFenceError::FileLockUnavailable(
                std::io::Error::last_os_error().to_string(),
            ));
        }

        // OFD locks belong to an open file description. GETLK against
        // the same open file description does not report its own lock.
        // Therefore use a second independent open file description.
        let second_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .map_err(|error| {
                PlatformFenceError::FileLockUnavailable(format!(
                    "could not open independent OFD probe handle: {error}"
                ))
            })?;

        let second_fd = second_file.as_raw_fd();

        let mut query = LinuxFlock {
            l_type: F_WRLCK,
            l_whence: SEEK_SET,
            l_start: 0,
            l_len: 1,
            l_pid: 0,
        };

        let query_result = get_lock(second_fd, &mut query);

        let query_error = if query_result != 0 {
            Some(std::io::Error::last_os_error().to_string())
        } else if query.l_type != F_WRLCK {
            Some(format!(
                "F_OFD_GETLK did not detect the independent OFD write lock: l_type={}",
                query.l_type
            ))
        } else {
            None
        };

        drop(second_file);

        let mut unlock = LinuxFlock {
            l_type: F_UNLCK,
            l_whence: SEEK_SET,
            l_start: 0,
            l_len: 1,
            l_pid: 0,
        };

        let unlock_result = set_lock(fd, &mut unlock);

        let unlock_error = if unlock_result != 0 {
            Some(std::io::Error::last_os_error().to_string())
        } else {
            None
        };

        if let Some(error) = query_error {
            return Err(PlatformFenceError::FileLockUnavailable(error));
        }

        if let Some(error) = unlock_error {
            return Err(PlatformFenceError::FileLockUnavailable(format!(
                "F_OFD_SETLK unlock failed: {error}"
            )));
        }

        Ok(())
    }

    pub(super) fn probe_lock(directory: &Path) -> Result<(), PlatformFenceError> {
        let (path, file) = create_probe_file(directory)?;

        let probe_result = perform_lock_probe(&path, &file);

        // Close the handle before unlinking. This also ensures that a
        // failed probe cannot leave a live lock behind.
        drop(file);

        let cleanup_result = remove_probe_file(&path);

        match (probe_result, cleanup_result) {
            (Ok(()), Ok(())) => Ok(()),

            (Err(probe_error), Ok(())) => Err(probe_error),

            (Ok(()), Err(cleanup_error)) => Err(cleanup_error),

            (Err(probe_error), Err(cleanup_error)) => Err(PlatformFenceError::FileLockUnavailable(
                format!("{probe_error}; additionally, cleanup failed: {cleanup_error}"),
            )),
        }
    }
}

#[cfg(target_os = "linux")]
fn native_filesystem_kind(directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
    linux::filesystem_kind(directory)
}

#[cfg(not(target_os = "linux"))]
fn native_filesystem_kind(directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
    #[cfg(target_os = "windows")]
    {
        windows::filesystem_kind(directory)
    }

    #[cfg(not(target_os = "windows"))]
    {
        let _ = directory;
        Ok(FilesystemKind::Unknown)
    }
}

#[cfg(target_os = "linux")]
fn native_lock_probe(directory: &Path) -> Result<(), PlatformFenceError> {
    linux::probe_lock(directory)
}

#[cfg(target_os = "windows")]
mod windows {
    use super::*;

    use std::ffi::c_void;
    use std::fs::{self, File, OpenOptions};
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::AsRawHandle;

    const LOCKFILE_EXCLUSIVE_LOCK: u32 = 0x0000_0002;
    const DRIVE_REMOTE: u32 = 4;

    type Handle = *mut c_void;

    // OVERLAPPED is a Windows ABI structure. Fields that are maintained
    // by the operating system are intentionally not read by Rust.
    #[allow(dead_code)]
    #[repr(C)]
    struct Overlapped {
        internal: usize,
        internal_high: usize,
        offset: u32,
        offset_high: u32,
        event: Handle,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LockFileEx(
            file: Handle,
            flags: u32,
            reserved: u32,
            low: u32,
            high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;

        fn UnlockFileEx(
            file: Handle,
            reserved: u32,
            low: u32,
            high: u32,
            overlapped: *mut Overlapped,
        ) -> i32;

        fn GetVolumePathNameW(
            file_name: *const u16,
            volume_path_name: *mut u16,
            buffer_length: u32,
        ) -> i32;

        fn GetVolumeInformationW(
            root_path_name: *const u16,
            volume_name_buffer: *mut u16,
            volume_name_size: u32,
            volume_serial_number: *mut u32,
            maximum_component_length: *mut u32,
            file_system_flags: *mut u32,
            file_system_name_buffer: *mut u16,
            file_system_name_size: u32,
        ) -> i32;

        fn GetDriveTypeW(root_path_name: *const u16) -> u32;
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn volume_root(directory: &Path) -> Result<Vec<u16>, PlatformFenceError> {
        let input = wide_path(directory);
        let mut output = vec![0u16; 1024];

        // SAFETY:
        // - input is NUL terminated.
        // - output is writable and has the advertised capacity.
        let result =
            unsafe { GetVolumePathNameW(input.as_ptr(), output.as_mut_ptr(), output.len() as u32) };

        if result == 0 {
            return Err(PlatformFenceError::ProbeFailed(
                std::io::Error::last_os_error().to_string(),
            ));
        }

        if !output.contains(&0) {
            return Err(PlatformFenceError::ProbeFailed(
                "GetVolumePathNameW returned an unterminated path".to_owned(),
            ));
        }

        Ok(output)
    }

    pub(super) fn filesystem_kind(directory: &Path) -> Result<FilesystemKind, PlatformFenceError> {
        let root = volume_root(directory)?;

        // SAFETY: root is a NUL-terminated UTF-16 string.
        let drive_type = unsafe { GetDriveTypeW(root.as_ptr()) };

        if drive_type == DRIVE_REMOTE {
            return Ok(FilesystemKind::Smb);
        }

        let mut filesystem_name = vec![0u16; 256];

        // SAFETY:
        // - root is NUL terminated.
        // - filesystem_name is writable and has the advertised capacity.
        // - optional output parameters are valid null pointers.
        let result = unsafe {
            GetVolumeInformationW(
                root.as_ptr(),
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                filesystem_name.as_mut_ptr(),
                filesystem_name.len() as u32,
            )
        };

        if result == 0 {
            return Err(PlatformFenceError::ProbeFailed(
                std::io::Error::last_os_error().to_string(),
            ));
        }

        let end = filesystem_name
            .iter()
            .position(|character| *character == 0)
            .unwrap_or(filesystem_name.len());

        let name = String::from_utf16_lossy(&filesystem_name[..end]);

        if end == filesystem_name.len() {
            return Err(PlatformFenceError::ProbeFailed(
                "GetVolumeInformationW returned an unterminated filesystem name".to_owned(),
            ));
        }

        Ok(if name.eq_ignore_ascii_case("NTFS") {
            FilesystemKind::Ntfs
        } else if name.eq_ignore_ascii_case("FAT32") || name.eq_ignore_ascii_case("FAT") {
            FilesystemKind::Fat32
        } else if name.eq_ignore_ascii_case("exFAT") {
            FilesystemKind::ExFat
        } else {
            FilesystemKind::Unknown
        })
    }

    fn create_probe_file(directory: &Path) -> Result<(PathBuf, File), PlatformFenceError> {
        for _ in 0..16 {
            let sequence = PROBE_SEQUENCE.fetch_add(1, Ordering::Relaxed);

            let path = directory.join(format!(
                ".aimba-lock-probe-{}-{sequence}",
                std::process::id()
            ));

            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    continue;
                }
                Err(error) => {
                    return Err(PlatformFenceError::FileLockUnavailable(error.to_string()));
                }
            }
        }

        Err(PlatformFenceError::FileLockUnavailable(
            "could not allocate a unique Windows lock probe file".to_owned(),
        ))
    }

    fn perform_lock_probe(file: &File) -> Result<(), PlatformFenceError> {
        let mut overlapped = Overlapped {
            internal: 0,
            internal_high: 0,
            offset: 0,
            offset_high: 0,
            event: std::ptr::null_mut(),
        };

        let handle = file.as_raw_handle();

        // SAFETY:
        // - handle belongs to the live File.
        // - overlapped is correctly aligned and initialized.
        // - the requested byte range is one byte starting at offset zero.
        let locked =
            unsafe { LockFileEx(handle, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &mut overlapped) };

        if locked == 0 {
            return Err(PlatformFenceError::FileLockUnavailable(
                std::io::Error::last_os_error().to_string(),
            ));
        }

        // SAFETY: the same live handle and OVERLAPPED structure are used
        // to release the byte range acquired above.
        let unlocked = unsafe { UnlockFileEx(handle, 0, 1, 0, &mut overlapped) };

        if unlocked == 0 {
            return Err(PlatformFenceError::FileLockUnavailable(format!(
                "UnlockFileEx failed: {}",
                std::io::Error::last_os_error()
            )));
        }

        Ok(())
    }

    pub(super) fn probe_lock(directory: &Path) -> Result<(), PlatformFenceError> {
        let (path, file) = create_probe_file(directory)?;

        let probe_result = perform_lock_probe(&file);

        drop(file);

        let cleanup_result = fs::remove_file(&path).map_err(|error| {
            PlatformFenceError::FileLockUnavailable(format!(
                "could not remove temporary lock probe: {error}"
            ))
        });

        match (probe_result, cleanup_result) {
            (Ok(()), Ok(())) => Ok(()),

            (Err(probe_error), Ok(())) => Err(probe_error),

            (Ok(()), Err(cleanup_error)) => Err(cleanup_error),

            (Err(probe_error), Err(cleanup_error)) => Err(PlatformFenceError::FileLockUnavailable(
                format!("{probe_error}; additionally, cleanup failed: {cleanup_error}"),
            )),
        }
    }
}

#[cfg(target_os = "windows")]
fn native_lock_probe(directory: &Path) -> Result<(), PlatformFenceError> {
    windows::probe_lock(directory)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
fn native_lock_probe(_directory: &Path) -> Result<(), PlatformFenceError> {
    Err(PlatformFenceError::UnsupportedPlatform(native_target()))
}
