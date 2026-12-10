use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsolationError {
    MissingPlatformIsolation(&'static str),
    MissingExplicitSetting(&'static str),
    IsolationDisabled(&'static str),
    InvalidConfiguration(&'static str),
    UnsupportedIsolation(&'static str),
    InvalidProcMountOptions(String),
    MissingHidepid,
    InsufficientHidepid(u32),
    InvalidSeccompPolicy(String),
    MissingSeccompSyscall(String),
    InvalidSeccompAction(String),
    InvalidLandlockRule(String),
    LandlockFdEscapeAllowed,
    InvalidAppContainerSid,
    DuplicateAppContainerSid,
    MissingHandle(&'static str),
    UnauthorizedHandle(u64),
    DuplicateHandle(u64),
    InvalidHandleList,
    HandleInheritanceDisabled,
    CreateSuspendedRequired,
    MissingDaclRestriction,
    ProcessDuplicateHandleAllowed,
    InvalidJobObject,
    InvalidPid,
    PidfdOpenFailed(i32),
    SystemCallFailed { operation: &'static str, errno: i32 },
    IdentityMismatch,
    InvalidIdentity,
    InvalidPath,
}

impl fmt::Display for IsolationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingPlatformIsolation(v) => {
                write!(f, "missing platform isolation requirement: {v}")
            }
            Self::MissingExplicitSetting(v) => {
                write!(f, "required setting is not explicitly configured: {v}")
            }
            Self::IsolationDisabled(v) => {
                write!(f, "required isolation mechanism is disabled: {v}")
            }
            Self::InvalidConfiguration(v) => {
                write!(f, "invalid isolation configuration: {v}")
            }
            Self::UnsupportedIsolation(v) => {
                write!(f, "unsupported isolation mechanism: {v}")
            }
            Self::InvalidProcMountOptions(v) => {
                write!(f, "invalid proc mount options: {v}")
            }
            Self::MissingHidepid => write!(f, "proc mount requires explicit hidepid=2"),
            Self::InsufficientHidepid(v) => {
                write!(f, "proc hidepid level {v} is insufficient")
            }
            Self::InvalidSeccompPolicy(v) => {
                write!(f, "invalid seccomp policy: {v}")
            }
            Self::MissingSeccompSyscall(v) => {
                write!(f, "seccomp policy does not restrict syscall: {v}")
            }
            Self::InvalidSeccompAction(v) => {
                write!(f, "invalid seccomp action for syscall: {v}")
            }
            Self::InvalidLandlockRule(v) => {
                write!(f, "invalid Landlock rule: {v}")
            }
            Self::LandlockFdEscapeAllowed => {
                write!(f, "Landlock policy permits /proc/self/fd escape")
            }
            Self::InvalidAppContainerSid => {
                write!(f, "invalid or empty AppContainer SID")
            }
            Self::DuplicateAppContainerSid => {
                write!(f, "AppContainer SID is not unique")
            }
            Self::MissingHandle(v) => write!(f, "missing explicitly authorized handle: {v}"),
            Self::UnauthorizedHandle(v) => {
                write!(f, "unauthorized inherited handle: {v}")
            }
            Self::DuplicateHandle(v) => write!(f, "duplicate handle: {v}"),
            Self::InvalidHandleList => write!(f, "invalid handle inheritance list"),
            Self::HandleInheritanceDisabled => {
                write!(f, "bInheritHandles must be TRUE")
            }
            Self::CreateSuspendedRequired => {
                write!(f, "CREATE_SUSPENDED is required")
            }
            Self::MissingDaclRestriction => {
                write!(f, "PROCESS_DUP_HANDLE must be removed before resume")
            }
            Self::ProcessDuplicateHandleAllowed => {
                write!(f, "PROCESS_DUP_HANDLE remains accessible")
            }
            Self::InvalidJobObject => write!(f, "invalid Job Object configuration"),
            Self::InvalidPid => write!(f, "invalid process identifier"),
            Self::PidfdOpenFailed(errno) => {
                write!(f, "pidfd_open failed with errno {errno}")
            }
            Self::SystemCallFailed { operation, errno } => {
                write!(f, "{operation} failed with errno {errno}")
            }
            Self::IdentityMismatch => {
                write!(f, "pre-registered worker identity does not match")
            }
            Self::InvalidIdentity => write!(f, "invalid worker identity"),
            Self::InvalidPath => write!(f, "invalid isolation path"),
        }
    }
}

impl std::error::Error for IsolationError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IsolationPlatform {
    Linux,
    Windows,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchIsolationSpec {
    pub platform: IsolationPlatform,
    pub worker_id: String,
    pub linux: Option<LinuxIsolationSpec>,
    pub windows: Option<WindowsIsolationSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIsolationPlan {
    pub platform: IsolationPlatform,
    pub worker_id: String,
    pub linux: Option<VerifiedLinuxPlan>,
    pub windows: Option<VerifiedWindowsPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinuxIsolationSpec {
    pub pidfd: PidfdSpec,
    pub dumpable: bool,
    pub proc_mount: ProcMountOptions,
    pub mount_namespace: MountNamespaceSpec,
    pub seccomp: SeccompPolicy,
    pub landlock: LandlockPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLinuxPlan {
    pub pidfd: PidfdSpec,
    pub set_dumpable_zero: bool,
    pub proc_mount: ProcMountOptions,
    pub mount_namespace: MountNamespaceSpec,
    pub seccomp: SeccompPolicy,
    pub landlock: LandlockPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PidfdSpec {
    pub enabled: bool,
    pub pid: u32,
    pub pre_registered_pid: u32,
    pub pre_registered_worker_id: String,
    pub worker_id: String,
    pub require_pidfd_identity_verification: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcMountOptions {
    pub hidepid: u32,
    pub options: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountNamespaceSpec {
    pub enabled: bool,
    pub clone_newns: bool,
    pub private_mount_propagation: bool,
    pub remount_proc: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompAction {
    KillProcess,
    Errno(u16),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompRule {
    pub syscall: String,
    pub action: SeccompAction,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeccompPolicy {
    pub enabled: bool,
    pub no_new_privs: bool,
    pub default_action: SeccompAction,
    pub rules: Vec<SeccompRule>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LandlockAccess {
    ReadFile,
    WriteFile,
    ReadDirectory,
    RemoveDirectory,
    RemoveFile,
    MakeCharacter,
    MakeDirectory,
    MakeRegular,
    MakeSocket,
    MakeFifo,
    MakeBlock,
    MakeSymbolicLink,
    Refer,
    Truncate,
    IoctlDev,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockRule {
    pub path: PathBuf,
    pub allowed_access: BTreeSet<LandlockAccess>,
    pub explicitly_denied: bool,
    pub beneath_proc_self_fd: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LandlockPolicy {
    pub enabled: bool,
    pub handled_access: BTreeSet<LandlockAccess>,
    pub rules: Vec<LandlockRule>,
    pub require_fd_escape_block: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsIsolationSpec {
    pub creation_flags: u32,
    pub app_container: AppContainerSpec,
    pub dacl: DaclSpec,
    pub job_object: JobObjectSpec,
    pub handle_inheritance: HandleInheritanceSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedWindowsPlan {
    pub creation_flags: u32,
    pub app_container: AppContainerSpec,
    pub dacl: DaclSpec,
    pub job_object: JobObjectSpec,
    pub handle_inheritance: HandleInheritanceSpec,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppContainerSpec {
    pub enabled: bool,
    pub sid: String,
    pub unique_per_worker: bool,
    pub registered_sids: BTreeSet<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaclSpec {
    pub enabled: bool,
    pub applied_before_resume: bool,
    pub process_duplicate_handle_allowed: bool,
    pub removed_access_mask: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobObjectSpec {
    pub enabled: bool,
    pub active_process_limit: u32,
    pub kill_on_job_close: bool,
    pub breakaway_allowed: bool,
    pub process_memory_limit_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InheritedHandle {
    pub name: String,
    pub value: u64,
    pub authorized: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleInheritanceSpec {
    pub enabled: bool,
    pub b_inherit_handles: bool,
    pub proc_thread_attribute_handle_list: bool,
    pub handles: Vec<InheritedHandle>,
}

pub const CREATE_SUSPENDED: u32 = 0x00000004;

pub const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x00000008;
pub const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x00000100;
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x00002000;
pub const DEFAULT_WORKER_PROCESS_MEMORY_LIMIT_BYTES: usize = 512 * 1024 * 1024;

pub const PROCESS_DUP_HANDLE: u32 = 0x00000040;

pub const STDIN_HANDLE: &str = "stdin";
pub const STDOUT_HANDLE: &str = "stdout";
pub const STDERR_HANDLE: &str = "stderr";

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x80000000;
pub const SECCOMP_RET_ERRNO: u32 = 0x00050000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff0000;

pub const ENOSYS: u16 = 38;

pub const REQUIRED_BLOCKED_SYSCALLS: &[&str] = &[
    "sendmsg",
    "recvmsg",
    "fork",
    "vfork",
    "clone",
    "dup",
    "dup2",
    "dup3",
    "pidfd_getfd",
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "open_by_handle_at",
    "execve",
    "execveat",
];

/// Fail-closed host platform isolation support gate.
///
/// Platforms other than Linux and Windows cannot enforce the required kernel
/// isolation primitives and must reject worker launch.
pub fn ensure_host_isolation_supported() -> Result<(), IsolationError> {
    #[cfg(any(target_os = "linux", target_os = "windows"))]
    {
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(IsolationError::UnsupportedIsolation(
            "host OS does not support required worker isolation primitives",
        ))
    }
}

fn validate_worker_id(worker_id: &str) -> Result<(), IsolationError> {
    if worker_id.trim().is_empty()
        || worker_id.len() > 256
        || worker_id.chars().any(char::is_control)
    {
        return Err(IsolationError::InvalidIdentity);
    }

    Ok(())
}

pub fn validate_launch_isolation_spec(
    spec: &LaunchIsolationSpec,
) -> Result<VerifiedIsolationPlan, IsolationError> {
    validate_worker_id(&spec.worker_id)?;

    match spec.platform {
        IsolationPlatform::Linux => {
            if spec.windows.is_some() {
                return Err(IsolationError::InvalidConfiguration(
                    "Windows configuration supplied for Linux",
                ));
            }

            let linux = spec
                .linux
                .as_ref()
                .ok_or(IsolationError::MissingPlatformIsolation("Linux"))?;

            let verified = validate_linux_spec(linux, &spec.worker_id)?;

            Ok(VerifiedIsolationPlan {
                platform: IsolationPlatform::Linux,
                worker_id: spec.worker_id.clone(),
                linux: Some(verified),
                windows: None,
            })
        }
        IsolationPlatform::Windows => {
            if spec.linux.is_some() {
                return Err(IsolationError::InvalidConfiguration(
                    "Linux configuration supplied for Windows",
                ));
            }

            let windows = spec
                .windows
                .as_ref()
                .ok_or(IsolationError::MissingPlatformIsolation("Windows"))?;

            let verified = validate_windows_spec(windows)?;

            Ok(VerifiedIsolationPlan {
                platform: IsolationPlatform::Windows,
                worker_id: spec.worker_id.clone(),
                linux: None,
                windows: Some(verified),
            })
        }
    }
}

fn validate_linux_spec(
    spec: &LinuxIsolationSpec,
    worker_id: &str,
) -> Result<VerifiedLinuxPlan, IsolationError> {
    validate_pidfd_spec(&spec.pidfd, worker_id)?;

    if !spec.dumpable {
        return Err(IsolationError::IsolationDisabled("PR_SET_DUMPABLE=0"));
    }

    let proc_mount = validate_proc_mount_options(&spec.proc_mount)?;

    if !spec.mount_namespace.enabled {
        return Err(IsolationError::IsolationDisabled(
            "independent mount namespace",
        ));
    }

    if !spec.mount_namespace.clone_newns {
        return Err(IsolationError::MissingExplicitSetting("CLONE_NEWNS"));
    }

    if !spec.mount_namespace.private_mount_propagation {
        return Err(IsolationError::MissingExplicitSetting(
            "private mount propagation",
        ));
    }

    if !spec.mount_namespace.remount_proc {
        return Err(IsolationError::MissingExplicitSetting("proc remount"));
    }

    validate_seccomp_policy(&spec.seccomp)?;
    validate_landlock_policy(&spec.landlock)?;

    Ok(VerifiedLinuxPlan {
        pidfd: spec.pidfd.clone(),
        set_dumpable_zero: true,
        proc_mount,
        mount_namespace: spec.mount_namespace.clone(),
        seccomp: spec.seccomp.clone(),
        landlock: spec.landlock.clone(),
    })
}

fn validate_pidfd_spec(spec: &PidfdSpec, worker_id: &str) -> Result<(), IsolationError> {
    if !spec.enabled {
        return Err(IsolationError::IsolationDisabled("pidfd_open"));
    }

    if spec.pid == 0 || spec.pre_registered_pid == 0 {
        return Err(IsolationError::InvalidPid);
    }

    if spec.pid != spec.pre_registered_pid {
        return Err(IsolationError::IdentityMismatch);
    }

    if spec.worker_id != worker_id || spec.pre_registered_worker_id != worker_id {
        return Err(IsolationError::IdentityMismatch);
    }

    if !spec.require_pidfd_identity_verification {
        return Err(IsolationError::MissingExplicitSetting(
            "pidfd identity verification",
        ));
    }

    Ok(())
}

pub fn parse_proc_mount_options(options: &str) -> Result<ProcMountOptions, IsolationError> {
    let mut parsed = BTreeSet::new();
    let mut hidepid = None;

    if options.trim().is_empty() {
        return Err(IsolationError::MissingHidepid);
    }

    for raw in options.split(',') {
        let option = raw.trim();

        if option.is_empty() {
            return Err(IsolationError::InvalidProcMountOptions(options.to_owned()));
        }

        if let Some(value) = option.strip_prefix("hidepid=") {
            if hidepid.is_some() {
                return Err(IsolationError::InvalidProcMountOptions(
                    "duplicate hidepid option".to_owned(),
                ));
            }

            let level = match value {
                "2" | "invisible" => 2,
                "0" | "1" => {
                    return Err(IsolationError::InsufficientHidepid(
                        value.parse::<u32>().unwrap_or(0),
                    ));
                }
                _ => {
                    return Err(IsolationError::InvalidProcMountOptions(option.to_owned()));
                }
            };

            hidepid = Some(level);
        }

        if !parsed.insert(option.to_owned()) {
            return Err(IsolationError::InvalidProcMountOptions(format!(
                "duplicate option: {option}"
            )));
        }
    }

    let hidepid = hidepid.ok_or(IsolationError::MissingHidepid)?;

    if hidepid != 2 {
        return Err(IsolationError::InsufficientHidepid(hidepid));
    }

    Ok(ProcMountOptions {
        hidepid,
        options: parsed,
    })
}

fn validate_proc_mount_options(
    options: &ProcMountOptions,
) -> Result<ProcMountOptions, IsolationError> {
    if options.hidepid != 2 {
        return Err(IsolationError::InsufficientHidepid(options.hidepid));
    }

    if !options
        .options
        .iter()
        .any(|v| v == "hidepid=2" || v == "hidepid=invisible")
    {
        return Err(IsolationError::MissingHidepid);
    }

    for option in &options.options {
        if option.trim().is_empty() || option.contains(',') {
            return Err(IsolationError::InvalidProcMountOptions(option.clone()));
        }
    }

    Ok(options.clone())
}

pub fn generate_required_seccomp_policy() -> SeccompPolicy {
    let mut rules = Vec::with_capacity(REQUIRED_BLOCKED_SYSCALLS.len() + 1);

    rules.push(SeccompRule {
        syscall: "clone3".to_owned(),
        action: SeccompAction::Errno(ENOSYS),
    });

    rules.extend(REQUIRED_BLOCKED_SYSCALLS.iter().map(|syscall| SeccompRule {
        syscall: (*syscall).to_owned(),
        action: SeccompAction::KillProcess,
    }));

    SeccompPolicy {
        enabled: true,
        no_new_privs: true,
        default_action: SeccompAction::KillProcess,
        rules,
    }
}

pub fn validate_seccomp_policy(policy: &SeccompPolicy) -> Result<(), IsolationError> {
    if !policy.enabled {
        return Err(IsolationError::IsolationDisabled("seccomp"));
    }

    if !policy.no_new_privs {
        return Err(IsolationError::MissingExplicitSetting(
            "PR_SET_NO_NEW_PRIVS",
        ));
    }

    if policy.default_action == SeccompAction::Errno(0)
        || policy.default_action == SeccompAction::Errno(ENOSYS)
        || policy.default_action == SeccompAction::Errno(1)
    {
        return Err(IsolationError::InvalidSeccompPolicy(
            "default action must not permit syscalls".to_owned(),
        ));
    }

    let mut seen = BTreeSet::new();

    for rule in &policy.rules {
        if rule.syscall.trim().is_empty() {
            return Err(IsolationError::InvalidSeccompPolicy(
                "empty syscall name".to_owned(),
            ));
        }

        if !seen.insert(rule.syscall.as_str()) {
            return Err(IsolationError::InvalidSeccompPolicy(format!(
                "duplicate syscall rule: {}",
                rule.syscall
            )));
        }

        match rule.action {
            SeccompAction::KillProcess => {}
            SeccompAction::Errno(errno) if errno != 0 => {}
            SeccompAction::Errno(_) => {
                return Err(IsolationError::InvalidSeccompAction(rule.syscall.clone()));
            }
        }
    }

    for syscall in REQUIRED_BLOCKED_SYSCALLS {
        let rule = policy
            .rules
            .iter()
            .find(|rule| rule.syscall == *syscall)
            .ok_or_else(|| IsolationError::MissingSeccompSyscall((*syscall).to_owned()))?;

        if !matches!(
            rule.action,
            SeccompAction::KillProcess | SeccompAction::Errno(_)
        ) {
            return Err(IsolationError::InvalidSeccompAction((*syscall).to_owned()));
        }
    }

    let clone3 = policy
        .rules
        .iter()
        .find(|rule| rule.syscall == "clone3")
        .ok_or_else(|| IsolationError::MissingSeccompSyscall("clone3".to_owned()))?;

    if clone3.action != SeccompAction::Errno(ENOSYS) {
        return Err(IsolationError::InvalidSeccompAction(
            "clone3 must return ENOSYS".to_owned(),
        ));
    }

    Ok(())
}

pub fn generate_landlock_policy() -> LandlockPolicy {
    let handled_access = [
        LandlockAccess::ReadFile,
        LandlockAccess::WriteFile,
        LandlockAccess::ReadDirectory,
        LandlockAccess::RemoveDirectory,
        LandlockAccess::RemoveFile,
        LandlockAccess::MakeCharacter,
        LandlockAccess::MakeDirectory,
        LandlockAccess::MakeRegular,
        LandlockAccess::MakeSocket,
        LandlockAccess::MakeFifo,
        LandlockAccess::MakeBlock,
        LandlockAccess::MakeSymbolicLink,
        LandlockAccess::Refer,
        LandlockAccess::Truncate,
        LandlockAccess::IoctlDev,
    ]
    .into_iter()
    .collect();

    LandlockPolicy {
        enabled: true,
        handled_access,
        rules: vec![LandlockRule {
            path: PathBuf::from("/proc/self/fd"),
            allowed_access: BTreeSet::new(),
            explicitly_denied: true,
            beneath_proc_self_fd: true,
        }],
        require_fd_escape_block: true,
    }
}

pub fn validate_landlock_policy(policy: &LandlockPolicy) -> Result<(), IsolationError> {
    if !policy.enabled {
        return Err(IsolationError::IsolationDisabled("Landlock"));
    }

    if !policy.require_fd_escape_block {
        return Err(IsolationError::LandlockFdEscapeAllowed);
    }

    if policy.handled_access.is_empty() {
        return Err(IsolationError::InvalidLandlockRule(
            "no handled access rights".to_owned(),
        ));
    }

    let required_path = Path::new("/proc/self/fd");

    let rule = policy
        .rules
        .iter()
        .find(|rule| rule.path == required_path && rule.beneath_proc_self_fd)
        .ok_or(IsolationError::LandlockFdEscapeAllowed)?;

    if !rule.explicitly_denied || !rule.allowed_access.is_empty() {
        return Err(IsolationError::LandlockFdEscapeAllowed);
    }

    for rule in &policy.rules {
        if !rule.path.is_absolute() {
            return Err(IsolationError::InvalidLandlockRule(
                rule.path.display().to_string(),
            ));
        }

        if rule.path.as_os_str().is_empty() {
            return Err(IsolationError::InvalidPath);
        }

        if rule.beneath_proc_self_fd && (!rule.explicitly_denied || !rule.allowed_access.is_empty())
        {
            return Err(IsolationError::LandlockFdEscapeAllowed);
        }
    }

    Ok(())
}

pub fn validate_windows_spec(
    spec: &WindowsIsolationSpec,
) -> Result<VerifiedWindowsPlan, IsolationError> {
    if spec.creation_flags & CREATE_SUSPENDED == 0 {
        return Err(IsolationError::CreateSuspendedRequired);
    }

    validate_app_container(&spec.app_container)?;
    validate_dacl(&spec.dacl)?;
    validate_job_object(&spec.job_object)?;
    validate_handle_inheritance(&spec.handle_inheritance)?;

    Ok(VerifiedWindowsPlan {
        creation_flags: spec.creation_flags,
        app_container: spec.app_container.clone(),
        dacl: spec.dacl.clone(),
        job_object: spec.job_object.clone(),
        handle_inheritance: spec.handle_inheritance.clone(),
    })
}

fn validate_app_container(spec: &AppContainerSpec) -> Result<(), IsolationError> {
    if !spec.enabled {
        return Err(IsolationError::IsolationDisabled("AppContainer"));
    }

    if !spec.unique_per_worker {
        return Err(IsolationError::MissingExplicitSetting(
            "unique per-worker AppContainer SID",
        ));
    }

    if !is_valid_app_container_sid(&spec.sid) {
        return Err(IsolationError::InvalidAppContainerSid);
    }

    if spec.registered_sids.contains(&spec.sid) {
        return Err(IsolationError::DuplicateAppContainerSid);
    }

    Ok(())
}

pub fn is_valid_app_container_sid(sid: &str) -> bool {
    if sid.is_empty() || sid.len() > 184 {
        return false;
    }

    let Some(body) = sid.strip_prefix("S-1-15-2-") else {
        return false;
    };

    let components: Vec<&str> = body.split('-').collect();

    if components.len() != 7 {
        return false;
    }

    components.iter().all(|component| {
        !component.is_empty()
            && component.bytes().all(|byte| byte.is_ascii_digit())
            && component.parse::<u32>().is_ok()
    })
}

fn validate_dacl(spec: &DaclSpec) -> Result<(), IsolationError> {
    if !spec.enabled {
        return Err(IsolationError::IsolationDisabled("process DACL"));
    }

    if !spec.applied_before_resume {
        return Err(IsolationError::MissingDaclRestriction);
    }

    if spec.process_duplicate_handle_allowed {
        return Err(IsolationError::ProcessDuplicateHandleAllowed);
    }

    if spec.removed_access_mask & PROCESS_DUP_HANDLE == 0 {
        return Err(IsolationError::MissingDaclRestriction);
    }

    Ok(())
}

pub fn apply_dacl_restriction(spec: &mut DaclSpec) -> Result<(), IsolationError> {
    if !spec.enabled {
        return Err(IsolationError::IsolationDisabled("process DACL"));
    }

    spec.removed_access_mask |= PROCESS_DUP_HANDLE;
    spec.process_duplicate_handle_allowed = false;
    spec.applied_before_resume = true;

    validate_dacl(spec)
}

fn validate_job_object(spec: &JobObjectSpec) -> Result<(), IsolationError> {
    if !spec.enabled {
        return Err(IsolationError::IsolationDisabled("Job Object"));
    }

    if spec.active_process_limit != 1 {
        return Err(IsolationError::InvalidJobObject);
    }

    if spec.breakaway_allowed {
        return Err(IsolationError::InvalidJobObject);
    }

    if !spec.kill_on_job_close {
        return Err(IsolationError::InvalidJobObject);
    }

    if spec.process_memory_limit_bytes == 0 {
        return Err(IsolationError::InvalidJobObject);
    }

    Ok(())
}

pub fn job_object_limit_flags() -> u32 {
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
}

fn validate_handle_inheritance(spec: &HandleInheritanceSpec) -> Result<(), IsolationError> {
    if !spec.enabled {
        return Err(IsolationError::IsolationDisabled("handle inheritance"));
    }

    if !spec.b_inherit_handles {
        return Err(IsolationError::HandleInheritanceDisabled);
    }

    if !spec.proc_thread_attribute_handle_list {
        return Err(IsolationError::MissingExplicitSetting(
            "PROC_THREAD_ATTRIBUTE_HANDLE_LIST",
        ));
    }

    if spec.handles.is_empty() {
        return Err(IsolationError::InvalidHandleList);
    }

    let mut values = BTreeSet::new();
    let mut names = BTreeSet::new();

    for handle in &spec.handles {
        if handle.value == 0 {
            return Err(IsolationError::InvalidHandleList);
        }

        if !handle.authorized {
            return Err(IsolationError::UnauthorizedHandle(handle.value));
        }

        if !values.insert(handle.value) {
            return Err(IsolationError::DuplicateHandle(handle.value));
        }

        if !names.insert(handle.name.as_str()) {
            return Err(IsolationError::InvalidHandleList);
        }
    }

    for required in [STDIN_HANDLE, STDOUT_HANDLE, STDERR_HANDLE] {
        if !spec
            .handles
            .iter()
            .any(|handle| handle.name == required && handle.authorized)
        {
            return Err(IsolationError::MissingHandle(required));
        }
    }

    if spec.handles.iter().any(|handle| {
        !matches!(
            handle.name.as_str(),
            STDIN_HANDLE | STDOUT_HANDLE | STDERR_HANDLE
        )
    }) {
        return Err(IsolationError::InvalidHandleList);
    }

    if spec.handles.len() != 3 {
        return Err(IsolationError::InvalidHandleList);
    }

    Ok(())
}

pub fn construct_windows_creation_flags(existing: u32) -> u32 {
    existing | CREATE_SUSPENDED
}

pub fn construct_handle_inheritance(
    stdin: u64,
    stdout: u64,
    stderr: u64,
) -> Result<HandleInheritanceSpec, IsolationError> {
    let handles = vec![
        InheritedHandle {
            name: STDIN_HANDLE.to_owned(),
            value: stdin,
            authorized: true,
        },
        InheritedHandle {
            name: STDOUT_HANDLE.to_owned(),
            value: stdout,
            authorized: true,
        },
        InheritedHandle {
            name: STDERR_HANDLE.to_owned(),
            value: stderr,
            authorized: true,
        },
    ];

    let spec = HandleInheritanceSpec {
        enabled: true,
        b_inherit_handles: true,
        proc_thread_attribute_handle_list: true,
        handles,
    };

    validate_handle_inheritance(&spec)?;

    Ok(spec)
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::ffi::{c_int, c_long};
    use std::os::fd::{FromRawFd, OwnedFd};

    const PR_SET_DUMPABLE: c_int = 4;
    const PR_SET_NO_NEW_PRIVS: c_int = 38;
    const CLONE_NEWNS: c_int = 0x00020000;
    const MS_REC: usize = 16384;
    const MS_PRIVATE: usize = 1 << 18;

    const SYS_PIDFD_OPEN: c_long = 434;

    extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
        fn prctl(option: c_int, ...) -> c_int;
        fn unshare(flags: c_int) -> c_int;
        fn mount(
            source: *const std::ffi::c_char,
            target: *const std::ffi::c_char,
            filesystemtype: *const std::ffi::c_char,
            mountflags: usize,
            data: *const std::ffi::c_void,
        ) -> c_int;
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    pub fn pidfd_open(pid: u32) -> Result<OwnedFd, IsolationError> {
        if pid == 0 {
            return Err(IsolationError::InvalidPid);
        }

        let result = unsafe { syscall(SYS_PIDFD_OPEN, pid as c_long, 0 as c_long) };

        if result < 0 {
            return Err(IsolationError::PidfdOpenFailed(last_errno()));
        }

        let fd = c_int::try_from(result).map_err(|_| {
            IsolationError::InvalidConfiguration("pidfd_open returned an out-of-range descriptor")
        })?;

        if fd < 0 {
            return Err(IsolationError::InvalidConfiguration(
                "pidfd_open returned an invalid descriptor",
            ));
        }

        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    pub fn open_registered_pidfd(
        spec: &PidfdSpec,
        worker_id: &str,
    ) -> Result<OwnedFd, IsolationError> {
        validate_pidfd_spec(spec, worker_id)?;

        let fd = pidfd_open(spec.pid)?;

        Ok(fd)
    }

    pub fn set_dumpable_zero() -> Result<(), IsolationError> {
        let result = unsafe { prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) };

        if result != 0 {
            return Err(IsolationError::SystemCallFailed {
                operation: "prctl(PR_SET_DUMPABLE)",
                errno: last_errno(),
            });
        }

        Ok(())
    }

    pub fn set_no_new_privs() -> Result<(), IsolationError> {
        let result = unsafe { prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };

        if result != 0 {
            return Err(IsolationError::SystemCallFailed {
                operation: "prctl(PR_SET_NO_NEW_PRIVS)",
                errno: last_errno(),
            });
        }

        Ok(())
    }

    pub fn create_private_mount_namespace() -> Result<(), IsolationError> {
        let result = unsafe { unshare(CLONE_NEWNS) };

        if result != 0 {
            return Err(IsolationError::SystemCallFailed {
                operation: "unshare(CLONE_NEWNS)",
                errno: last_errno(),
            });
        }

        let root = std::ffi::CString::new("/").map_err(|_| IsolationError::InvalidPath)?;

        let result = unsafe {
            mount(
                std::ptr::null(),
                root.as_ptr(),
                std::ptr::null(),
                MS_REC | MS_PRIVATE,
                std::ptr::null(),
            )
        };

        if result != 0 {
            return Err(IsolationError::SystemCallFailed {
                operation: "mount(MS_REC|MS_PRIVATE)",
                errno: last_errno(),
            });
        }

        Ok(())
    }
}

#[cfg(target_os = "linux")]
pub use linux::{
    create_private_mount_namespace, open_registered_pidfd, pidfd_open, set_dumpable_zero,
    set_no_new_privs,
};

#[cfg(target_os = "windows")]
mod windows {
    use super::*;
    use std::ffi::{c_void, CString};
    use std::os::raw::c_int;

    type Bool = c_int;
    type Handle = *mut c_void;
    type Dword = u32;

    const ERROR_SUCCESS: Dword = 0;
    const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x00020002;

    #[repr(C)]
    struct StartupInfoExW {
        startup_info: StartupInfoW,
        attribute_list: *mut c_void,
    }

    #[repr(C)]
    struct StartupInfoW {
        cb: Dword,
        reserved: *mut u16,
        desktop: *mut u16,
        title: *mut u16,
        x: Dword,
        y: Dword,
        x_size: Dword,
        y_size: Dword,
        x_count_chars: Dword,
        y_count_chars: Dword,
        fill_attribute: Dword,
        flags: Dword,
        show_window: u16,
        reserved2_size: u16,
        reserved2: *mut u8,
        std_input: Handle,
        std_output: Handle,
        std_error: Handle,
    }

    extern "system" {
        fn InitializeProcThreadAttributeList(
            attribute_list: *mut c_void,
            attribute_count: Dword,
            flags: Dword,
            size: *mut usize,
        ) -> Bool;

        fn UpdateProcThreadAttribute(
            attribute_list: *mut c_void,
            flags: Dword,
            attribute: usize,
            value: *mut c_void,
            size: usize,
            previous_value: *mut c_void,
            return_size: *mut usize,
        ) -> Bool;

        fn DeleteProcThreadAttributeList(attribute_list: *mut c_void);

        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;

        fn SetInformationJobObject(
            job: Handle,
            information_class: c_int,
            information: *mut c_void,
            information_length: Dword,
        ) -> Bool;

        fn AssignProcessToJobObject(job: Handle, process: Handle) -> Bool;

        fn ResumeThread(thread: Handle) -> Dword;

        fn CloseHandle(handle: Handle) -> Bool;
    }

    /// RAII wrapper for a Windows Job Object handle. Always calls `CloseHandle`
    /// on drop so failure paths cannot leak handles.
    pub struct OwnedJobHandle(Handle);

    impl OwnedJobHandle {
        pub fn as_raw(&self) -> Handle {
            self.0
        }
    }

    impl Drop for OwnedJobHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let _ = CloseHandle(self.0);
                }
                self.0 = std::ptr::null_mut();
            }
        }
    }

    #[repr(C)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: Dword,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: Dword,
        affinity: usize,
        priority_class: Dword,
        scheduling_class: Dword,
    }

    #[repr(C)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    struct ExtendedLimitInformation {
        basic_limit_information: BasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    pub struct NativeAttributeList {
        storage: Vec<u128>,
        handles: Vec<Handle>,
        initialized: bool,
    }

    impl NativeAttributeList {
        pub fn new() -> Result<Self, IsolationError> {
            let mut required_size = 0usize;

            unsafe {
                InitializeProcThreadAttributeList(std::ptr::null_mut(), 1, 0, &mut required_size);
            }

            if required_size == 0 {
                return Err(IsolationError::SystemCallFailed {
                    operation: "InitializeProcThreadAttributeList(size)",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
                });
            }

            let words = required_size.div_ceil(std::mem::size_of::<u128>());

            let mut result = Self {
                storage: vec![0u128; words],
                handles: Vec::new(),
                initialized: false,
            };

            let pointer = result.storage.as_mut_ptr().cast::<c_void>();

            if unsafe { InitializeProcThreadAttributeList(pointer, 1, 0, &mut required_size) } == 0
            {
                return Err(IsolationError::SystemCallFailed {
                    operation: "InitializeProcThreadAttributeList",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
                });
            }

            result.initialized = true;

            Ok(result)
        }

        pub fn set_handle_list(
            &mut self,
            spec: &HandleInheritanceSpec,
        ) -> Result<(), IsolationError> {
            validate_handle_inheritance(spec)?;

            self.handles = spec
                .handles
                .iter()
                .map(|handle| handle.value as usize as Handle)
                .collect();

            let pointer = self.storage.as_mut_ptr().cast::<c_void>();

            let result = unsafe {
                UpdateProcThreadAttribute(
                    pointer,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    self.handles.as_mut_ptr().cast::<c_void>(),
                    std::mem::size_of_val(self.handles.as_slice()),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };

            if result == 0 {
                return Err(IsolationError::SystemCallFailed {
                    operation: "UpdateProcThreadAttribute(HANDLE_LIST)",
                    errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
                });
            }

            Ok(())
        }

        pub fn as_mut_ptr(&mut self) -> *mut c_void {
            self.storage.as_mut_ptr().cast::<c_void>()
        }
    }

    impl Drop for NativeAttributeList {
        fn drop(&mut self) {
            if self.initialized {
                unsafe {
                    DeleteProcThreadAttributeList(self.as_mut_ptr());
                }
            }
        }
    }

    pub fn create_single_process_job_object(
        process_memory_limit_bytes: usize,
    ) -> Result<OwnedJobHandle, IsolationError> {
        if process_memory_limit_bytes == 0 {
            return Err(IsolationError::InvalidJobObject);
        }

        let raw_job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };

        if raw_job.is_null() {
            return Err(IsolationError::SystemCallFailed {
                operation: "CreateJobObjectW",
                errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
            });
        }
        let job = OwnedJobHandle(raw_job);

        let mut information = ExtendedLimitInformation {
            basic_limit_information: BasicLimitInformation {
                per_process_user_time_limit: 0,
                per_job_user_time_limit: 0,
                limit_flags: job_object_limit_flags(),
                minimum_working_set_size: 0,
                maximum_working_set_size: 0,
                active_process_limit: 1,
                affinity: 0,
                priority_class: 0,
                scheduling_class: 0,
            },
            io_info: IoCounters {
                read_operation_count: 0,
                write_operation_count: 0,
                other_operation_count: 0,
                read_transfer_count: 0,
                write_transfer_count: 0,
                other_transfer_count: 0,
            },
            process_memory_limit: process_memory_limit_bytes,
            job_memory_limit: 0,
            peak_process_memory_used: 0,
            peak_job_memory_used: 0,
        };

        if unsafe {
            SetInformationJobObject(
                job.as_raw(),
                9,
                (&mut information as *mut ExtendedLimitInformation).cast::<c_void>(),
                std::mem::size_of::<ExtendedLimitInformation>() as Dword,
            )
        } == 0
        {
            return Err(IsolationError::SystemCallFailed {
                operation: "SetInformationJobObject",
                errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
            });
        }

        Ok(job)
    }

    pub fn assign_process_to_job(job: Handle, process: Handle) -> Result<(), IsolationError> {
        if job.is_null() || process.is_null() {
            return Err(IsolationError::InvalidJobObject);
        }

        if unsafe { AssignProcessToJobObject(job, process) } == 0 {
            return Err(IsolationError::SystemCallFailed {
                operation: "AssignProcessToJobObject",
                errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
            });
        }

        Ok(())
    }

    pub fn resume_suspended_worker(
        thread: Handle,
        plan: &VerifiedWindowsPlan,
        job: &OwnedJobHandle,
        process: Handle,
    ) -> Result<(), IsolationError> {
        if thread.is_null() {
            return Err(IsolationError::InvalidConfiguration(
                "null worker thread handle",
            ));
        }

        validate_windows_spec(&WindowsIsolationSpec {
            creation_flags: plan.creation_flags,
            app_container: plan.app_container.clone(),
            dacl: plan.dacl.clone(),
            job_object: plan.job_object.clone(),
            handle_inheritance: plan.handle_inheritance.clone(),
        })?;

        assign_process_to_job(job, process)?;
        assign_process_to_job(job.as_raw(), process)?;

        let result = unsafe { ResumeThread(thread) };

        if result == u32::MAX {
            return Err(IsolationError::SystemCallFailed {
                operation: "ResumeThread",
                errno: std::io::Error::last_os_error().raw_os_error().unwrap_or(-1),
            });
        }

        Ok(())
    }

    pub fn validate_native_handles(spec: &HandleInheritanceSpec) -> Result<(), IsolationError> {
        validate_handle_inheritance(spec)?;

        for handle in &spec.handles {
            if handle.value > isize::MAX as u64 {
                return Err(IsolationError::InvalidHandleList);
            }
        }

        Ok(())
    }

    pub fn validate_sid_for_native_use(sid: &str) -> Result<CString, IsolationError> {
        if !is_valid_app_container_sid(sid) {
            return Err(IsolationError::InvalidAppContainerSid);
        }

        CString::new(sid).map_err(|_| IsolationError::InvalidAppContainerSid)
    }

    pub fn native_success(result: Dword) -> Result<(), IsolationError> {
        if result != ERROR_SUCCESS {
            return Err(IsolationError::SystemCallFailed {
                operation: "Windows API",
                errno: result as i32,
            });
        }

        Ok(())
    }

    pub fn suspended_creation_flags(existing: u32) -> u32 {
        construct_windows_creation_flags(existing)
    }

    pub fn startup_info_ex_size() -> u32 {
        std::mem::size_of::<StartupInfoExW>() as u32
    }

    pub fn startup_info_size() -> u32 {
        std::mem::size_of::<StartupInfoW>() as u32
    }
}

#[cfg(target_os = "windows")]
pub use windows::{
    assign_process_to_job, create_single_process_job_object, resume_suspended_worker,
    NativeAttributeList, OwnedJobHandle,
};

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn enforce_unsupported_platform_isolation() -> Result<(), IsolationError> {
    Err(IsolationError::UnsupportedIsolation(
        "worker isolation is not supported on this platform",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_mount_requires_hidepid_two() {
        assert!(parse_proc_mount_options("rw,nosuid,nodev,hidepid=2").is_ok());
        assert!(parse_proc_mount_options("rw,hidepid=invisible").is_ok());
        assert!(matches!(
            parse_proc_mount_options("rw,hidepid=1"),
            Err(IsolationError::InsufficientHidepid(1))
        ));
        assert!(matches!(
            parse_proc_mount_options("rw,nosuid"),
            Err(IsolationError::MissingHidepid)
        ));
    }

    #[test]
    fn generated_seccomp_policy_is_valid() {
        let policy = generate_required_seccomp_policy();
        assert!(validate_seccomp_policy(&policy).is_ok());
    }

    #[test]
    fn seccomp_rejects_missing_syscalls() {
        let mut policy = generate_required_seccomp_policy();
        policy.rules.retain(|rule| rule.syscall != "ptrace");

        assert!(matches!(
            validate_seccomp_policy(&policy),
            Err(IsolationError::MissingSeccompSyscall(_))
        ));
    }

    #[test]
    fn clone3_must_return_enosys() {
        let mut policy = generate_required_seccomp_policy();

        let rule = policy
            .rules
            .iter_mut()
            .find(|rule| rule.syscall == "clone3")
            .expect("clone3 rule");

        rule.action = SeccompAction::KillProcess;

        assert!(matches!(
            validate_seccomp_policy(&policy),
            Err(IsolationError::InvalidSeccompAction(_))
        ));
    }

    #[test]
    fn generated_landlock_policy_blocks_fd_escape() {
        let policy = generate_landlock_policy();
        assert!(validate_landlock_policy(&policy).is_ok());
    }

    #[test]
    fn landlock_rejects_fd_escape() {
        let mut policy = generate_landlock_policy();
        policy.rules[0].explicitly_denied = false;

        assert!(matches!(
            validate_landlock_policy(&policy),
            Err(IsolationError::LandlockFdEscapeAllowed)
        ));
    }

    #[test]
    fn app_container_sid_validation() {
        assert!(is_valid_app_container_sid(
            "S-1-15-2-123456789-123456789-123456789-123456789-123456789-123456789-123456789"
        ));

        assert!(!is_valid_app_container_sid(""));
        assert!(!is_valid_app_container_sid("S-1-5-21-123"));
        assert!(!is_valid_app_container_sid("S-1-15-2-invalid"));
    }

    #[test]
    fn dacl_restriction_is_applied_before_resume() {
        let mut dacl = DaclSpec {
            enabled: true,
            applied_before_resume: false,
            process_duplicate_handle_allowed: true,
            removed_access_mask: 0,
        };

        assert!(apply_dacl_restriction(&mut dacl).is_ok());
        assert!(validate_dacl(&dacl).is_ok());
        assert_eq!(
            dacl.removed_access_mask & PROCESS_DUP_HANDLE,
            PROCESS_DUP_HANDLE
        );
    }

    #[test]
    fn handle_list_requires_exact_standard_handles() {
        let spec = construct_handle_inheritance(1, 2, 3).unwrap();
        assert!(validate_handle_inheritance(&spec).is_ok());

        let mut invalid = spec;
        invalid.handles.pop();

        assert!(matches!(
            validate_handle_inheritance(&invalid),
            Err(IsolationError::MissingHandle(_)) | Err(IsolationError::InvalidHandleList)
        ));
    }

    #[test]
    fn handle_list_rejects_extra_handles() {
        let mut spec = construct_handle_inheritance(1, 2, 3).unwrap();

        spec.handles.push(InheritedHandle {
            name: "extra".to_owned(),
            value: 4,
            authorized: true,
        });

        assert!(matches!(
            validate_handle_inheritance(&spec),
            Err(IsolationError::InvalidHandleList)
        ));
    }

    #[test]
    fn windows_creation_flags_include_suspended() {
        assert_ne!(construct_windows_creation_flags(0) & CREATE_SUSPENDED, 0);
    }

    #[test]
    fn job_object_requires_one_process() {
        let valid = JobObjectSpec {
            enabled: true,
            active_process_limit: 1,
            kill_on_job_close: true,
            breakaway_allowed: false,
            process_memory_limit_bytes: DEFAULT_WORKER_PROCESS_MEMORY_LIMIT_BYTES,
        };

        assert!(validate_job_object(&valid).is_ok());

        let invalid = JobObjectSpec {
            active_process_limit: 2,
            ..valid
        };

        assert!(matches!(
            validate_job_object(&invalid),
            Err(IsolationError::InvalidJobObject)
        ));

        let zero_mem = JobObjectSpec {
            process_memory_limit_bytes: 0,
            ..valid
        };
        assert!(matches!(
            validate_job_object(&zero_mem),
            Err(IsolationError::InvalidJobObject)
        ));
        assert_eq!(
            job_object_limit_flags(),
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS
                | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        );
    }
}
