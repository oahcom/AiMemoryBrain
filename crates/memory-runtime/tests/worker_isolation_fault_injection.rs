use memory_runtime::worker_isolation::*;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn valid_linux_spec() -> LaunchIsolationSpec {
    LaunchIsolationSpec {
        platform: IsolationPlatform::Linux,
        worker_id: "worker-001".to_owned(),
        linux: Some(LinuxIsolationSpec {
            pidfd: PidfdSpec {
                enabled: true,
                pid: 1234,
                pre_registered_pid: 1234,
                pre_registered_worker_id: "worker-001".to_owned(),
                worker_id: "worker-001".to_owned(),
                require_pidfd_identity_verification: true,
            },
            dumpable: true,
            proc_mount: ProcMountOptions {
                hidepid: 2,
                options: [
                    "rw".to_owned(),
                    "nosuid".to_owned(),
                    "nodev".to_owned(),
                    "hidepid=2".to_owned(),
                ]
                .into_iter()
                .collect(),
            },
            mount_namespace: MountNamespaceSpec {
                enabled: true,
                clone_newns: true,
                private_mount_propagation: true,
                remount_proc: true,
            },
            seccomp: generate_required_seccomp_policy(),
            landlock: generate_landlock_policy(),
        }),
        windows: None,
    }
}

fn valid_windows_spec() -> LaunchIsolationSpec {
    LaunchIsolationSpec {
        platform: IsolationPlatform::Windows,
        worker_id: "worker-001".to_owned(),
        linux: None,
        windows: Some(WindowsIsolationSpec {
            creation_flags: CREATE_SUSPENDED,
            app_container: AppContainerSpec {
                enabled: true,
                sid:
                    "S-1-15-2-123456789-123456789-123456789-123456789-123456789-123456789-123456789"
                        .to_owned(),
                unique_per_worker: true,
                registered_sids: BTreeSet::new(),
            },
            dacl: DaclSpec {
                enabled: true,
                applied_before_resume: true,
                process_duplicate_handle_allowed: false,
                removed_access_mask: PROCESS_DUP_HANDLE,
            },
            job_object: JobObjectSpec {
                enabled: true,
                active_process_limit: 1,
                kill_on_job_close: true,
                breakaway_allowed: false,
                process_memory_limit_bytes: DEFAULT_WORKER_PROCESS_MEMORY_LIMIT_BYTES,
            },
            handle_inheritance: HandleInheritanceSpec {
                enabled: true,
                b_inherit_handles: true,
                proc_thread_attribute_handle_list: true,
                handles: vec![
                    InheritedHandle {
                        name: STDIN_HANDLE.to_owned(),
                        value: 10,
                        authorized: true,
                    },
                    InheritedHandle {
                        name: STDOUT_HANDLE.to_owned(),
                        value: 11,
                        authorized: true,
                    },
                    InheritedHandle {
                        name: STDERR_HANDLE.to_owned(),
                        value: 12,
                        authorized: true,
                    },
                ],
            },
        }),
    }
}

fn linux_mutate<F>(mutate: F) -> LaunchIsolationSpec
where
    F: FnOnce(&mut LinuxIsolationSpec),
{
    let mut spec = valid_linux_spec();
    mutate(spec.linux.as_mut().unwrap());
    spec
}

fn windows_mutate<F>(mutate: F) -> LaunchIsolationSpec
where
    F: FnOnce(&mut WindowsIsolationSpec),
{
    let mut spec = valid_windows_spec();
    mutate(spec.windows.as_mut().unwrap());
    spec
}

fn assert_rejected(spec: &LaunchIsolationSpec) {
    assert!(
        validate_launch_isolation_spec(spec).is_err(),
        "invalid isolation configuration was accepted"
    );
}

fn assert_linux_rejected<F>(mutate: F)
where
    F: FnOnce(&mut LinuxIsolationSpec),
{
    assert_rejected(&linux_mutate(mutate));
}

fn assert_windows_rejected<F>(mutate: F)
where
    F: FnOnce(&mut WindowsIsolationSpec),
{
    assert_rejected(&windows_mutate(mutate));
}

fn assert_proc_rejected(options: &str) {
    assert!(
        parse_proc_mount_options(options).is_err(),
        "invalid proc mount options were accepted: {options}"
    );
}

#[test]
fn valid_linux_plan_is_accepted() {
    let spec = valid_linux_spec();
    let plan = validate_launch_isolation_spec(&spec).unwrap();

    assert_eq!(plan.platform, IsolationPlatform::Linux);
    assert_eq!(plan.worker_id, "worker-001");
    assert!(plan.linux.is_some());
    assert!(plan.windows.is_none());
}

#[test]
fn valid_windows_plan_is_accepted() {
    let spec = valid_windows_spec();
    let plan = validate_launch_isolation_spec(&spec).unwrap();

    assert_eq!(plan.platform, IsolationPlatform::Windows);
    assert_eq!(plan.worker_id, "worker-001");
    assert!(plan.windows.is_some());
    assert!(plan.linux.is_none());
}

#[test]
fn cross_platform_configuration_conflicts_are_rejected() {
    let mut linux = valid_linux_spec();
    linux.windows = valid_windows_spec().windows;
    assert_rejected(&linux);

    let mut windows = valid_windows_spec();
    windows.linux = valid_linux_spec().linux;
    assert_rejected(&windows);
}

#[test]
fn missing_platform_configuration_is_rejected() {
    let mut linux = valid_linux_spec();
    linux.linux = None;
    assert_rejected(&linux);

    let mut windows = valid_windows_spec();
    windows.windows = None;
    assert_rejected(&windows);
}

#[test]
fn invalid_worker_ids_are_rejected() {
    let mut spec = valid_linux_spec();
    spec.worker_id.clear();
    assert_rejected(&spec);

    let mut spec = valid_linux_spec();
    spec.worker_id = "   \t  ".to_owned();
    assert_rejected(&spec);

    let mut spec = valid_linux_spec();
    spec.worker_id = "worker\n001".to_owned();
    assert_rejected(&spec);

    let mut spec = valid_linux_spec();
    spec.worker_id = "x".repeat(257);
    assert_rejected(&spec);
}

#[test]
fn linux_pidfd_disabled_is_rejected() {
    assert_linux_rejected(|linux| {
        linux.pidfd.enabled = false;
    });
}

#[test]
fn linux_pidfd_zero_pid_is_rejected() {
    assert_linux_rejected(|linux| {
        linux.pidfd.pid = 0;
    });

    assert_linux_rejected(|linux| {
        linux.pidfd.pre_registered_pid = 0;
    });
}

#[test]
fn linux_pidfd_pid_mismatch_is_rejected() {
    assert_linux_rejected(|linux| {
        linux.pidfd.pre_registered_pid += 1;
    });
}

#[test]
fn linux_pidfd_worker_identity_mismatch_is_rejected() {
    assert_linux_rejected(|linux| {
        linux.pidfd.worker_id = "another-worker".to_owned();
    });

    assert_linux_rejected(|linux| {
        linux.pidfd.pre_registered_worker_id = "another-worker".to_owned();
    });
}

#[test]
fn linux_pidfd_identity_verification_is_mandatory() {
    assert_linux_rejected(|linux| {
        linux.pidfd.require_pidfd_identity_verification = false;
    });
}

#[test]
fn linux_dumpable_must_be_disabled() {
    assert_linux_rejected(|linux| {
        linux.dumpable = false;
    });
}

#[test]
fn proc_mount_parser_rejects_empty_options() {
    assert_proc_rejected("");
    assert_proc_rejected("   ");
}

#[test]
fn proc_mount_parser_rejects_hidepid_zero() {
    assert_proc_rejected("rw,hidepid=0");
}

#[test]
fn proc_mount_parser_rejects_hidepid_one() {
    assert_proc_rejected("rw,hidepid=1");
}

#[test]
fn proc_mount_parser_rejects_missing_hidepid() {
    assert_proc_rejected("rw,nosuid,nodev");
}

#[test]
fn proc_mount_parser_rejects_duplicate_hidepid() {
    assert_proc_rejected("rw,hidepid=2,hidepid=2");
    assert_proc_rejected("rw,hidepid=2,hidepid=1");
}

#[test]
fn proc_mount_parser_rejects_invalid_options() {
    assert_proc_rejected("rw,hidepid=invalid");
    assert_proc_rejected("rw,hidepid=3");
    assert_proc_rejected("rw,,hidepid=2");
}

#[test]
fn proc_mount_parser_accepts_hidepid_two() {
    let parsed = parse_proc_mount_options("rw,nosuid,nodev,hidepid=2").unwrap();

    assert_eq!(parsed.hidepid, 2);
    assert!(parsed.options.contains("hidepid=2"));
}

#[test]
fn proc_mount_parser_accepts_invisible_alias() {
    let parsed = parse_proc_mount_options("rw,hidepid=invisible").unwrap();

    assert_eq!(parsed.hidepid, 2);
    assert!(parsed.options.contains("hidepid=invisible"));
}

#[test]
fn linux_mount_namespace_must_be_enabled() {
    assert_linux_rejected(|linux| {
        linux.mount_namespace.enabled = false;
    });
}

#[test]
fn linux_mount_namespace_requires_clone_newns() {
    assert_linux_rejected(|linux| {
        linux.mount_namespace.clone_newns = false;
    });
}

#[test]
fn linux_mount_namespace_requires_private_propagation() {
    assert_linux_rejected(|linux| {
        linux.mount_namespace.private_mount_propagation = false;
    });
}

#[test]
fn linux_mount_namespace_requires_proc_remount() {
    assert_linux_rejected(|linux| {
        linux.mount_namespace.remount_proc = false;
    });
}

#[test]
fn linux_seccomp_must_be_enabled() {
    assert_linux_rejected(|linux| {
        linux.seccomp.enabled = false;
    });
}

#[test]
fn linux_seccomp_requires_no_new_privs() {
    assert_linux_rejected(|linux| {
        linux.seccomp.no_new_privs = false;
    });
}

#[test]
fn linux_seccomp_rejects_each_missing_required_syscall() {
    let required = [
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

    for syscall in required {
        let mut spec = valid_linux_spec();
        let policy = &mut spec.linux.as_mut().unwrap().seccomp;

        policy.rules.retain(|rule| rule.syscall != syscall);

        assert_rejected(&spec);
    }
}

#[test]
fn linux_seccomp_clone3_must_return_enosys() {
    let mut spec = valid_linux_spec();
    let policy = &mut spec.linux.as_mut().unwrap().seccomp;

    let rule = policy
        .rules
        .iter_mut()
        .find(|rule| rule.syscall == "clone3")
        .unwrap();

    rule.action = SeccompAction::KillProcess;

    assert_rejected(&spec);
}

#[test]
fn linux_seccomp_rejects_permissive_default_errno_zero() {
    assert_linux_rejected(|linux| {
        linux.seccomp.default_action = SeccompAction::Errno(0);
    });
}

#[test]
fn linux_seccomp_rejects_permissive_default_errno_one() {
    assert_linux_rejected(|linux| {
        linux.seccomp.default_action = SeccompAction::Errno(1);
    });
}

#[test]
fn linux_seccomp_rejects_duplicate_rules() {
    assert_linux_rejected(|linux| {
        let duplicate = linux.seccomp.rules[0].clone();
        linux.seccomp.rules.push(duplicate);
    });
}

#[test]
fn linux_seccomp_rejects_errno_zero_rule() {
    assert_linux_rejected(|linux| {
        let rule = linux
            .seccomp
            .rules
            .iter_mut()
            .find(|rule| rule.syscall == "sendmsg")
            .unwrap();

        rule.action = SeccompAction::Errno(0);
    });
}

#[test]
fn linux_seccomp_rejects_empty_syscall_name() {
    assert_linux_rejected(|linux| {
        linux.seccomp.rules.push(SeccompRule {
            syscall: String::new(),
            action: SeccompAction::KillProcess,
        });
    });
}

#[test]
fn linux_seccomp_generated_policy_contains_all_required_rules() {
    let policy = generate_required_seccomp_policy();

    assert!(validate_seccomp_policy(&policy).is_ok());

    for syscall in [
        "sendmsg",
        "recvmsg",
        "fork",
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
    ] {
        assert!(
            policy.rules.iter().any(|rule| {
                rule.syscall == syscall
                    && matches!(
                        rule.action,
                        SeccompAction::KillProcess | SeccompAction::Errno(_)
                    )
            }),
            "missing restrictive rule for {syscall}"
        );
    }
}

#[test]
fn linux_landlock_must_be_enabled() {
    assert_linux_rejected(|linux| {
        linux.landlock.enabled = false;
    });
}

#[test]
fn linux_landlock_requires_fd_escape_block() {
    assert_linux_rejected(|linux| {
        linux.landlock.require_fd_escape_block = false;
    });
}

#[test]
fn linux_landlock_rejects_missing_proc_self_fd_rule() {
    assert_linux_rejected(|linux| {
        linux.landlock.rules.clear();
    });
}

#[test]
fn linux_landlock_rejects_non_denied_fd_rule() {
    assert_linux_rejected(|linux| {
        linux.landlock.rules[0].explicitly_denied = false;
    });
}

#[test]
fn linux_landlock_rejects_allowed_fd_access() {
    assert_linux_rejected(|linux| {
        linux.landlock.rules[0]
            .allowed_access
            .insert(LandlockAccess::ReadFile);
    });
}

#[test]
fn linux_landlock_rejects_relative_paths() {
    assert_linux_rejected(|linux| {
        linux.landlock.rules.push(LandlockRule {
            path: PathBuf::from("relative/path"),
            allowed_access: BTreeSet::new(),
            explicitly_denied: true,
            beneath_proc_self_fd: false,
        });
    });
}

#[test]
fn linux_landlock_rejects_empty_handled_access() {
    assert_linux_rejected(|linux| {
        linux.landlock.handled_access.clear();
    });
}

#[test]
fn windows_requires_create_suspended() {
    assert_windows_rejected(|windows| {
        windows.creation_flags &= !CREATE_SUSPENDED;
    });
}

#[test]
fn windows_app_container_must_be_enabled() {
    assert_windows_rejected(|windows| {
        windows.app_container.enabled = false;
    });
}

#[test]
fn windows_app_container_requires_per_worker_uniqueness() {
    assert_windows_rejected(|windows| {
        windows.app_container.unique_per_worker = false;
    });
}

#[test]
fn windows_app_container_rejects_invalid_sid() {
    assert_windows_rejected(|windows| {
        windows.app_container.sid.clear();
    });

    assert_windows_rejected(|windows| {
        windows.app_container.sid = "S-1-5-21-123".to_owned();
    });

    assert_windows_rejected(|windows| {
        windows.app_container.sid = "S-1-15-2-1-2-3-4-5-6-not-a-number".to_owned();
    });
}

#[test]
fn windows_app_container_rejects_duplicate_sid() {
    assert_windows_rejected(|windows| {
        windows
            .app_container
            .registered_sids
            .insert(windows.app_container.sid.clone());
    });
}

#[test]
fn windows_dacl_must_be_enabled() {
    assert_windows_rejected(|windows| {
        windows.dacl.enabled = false;
    });
}

#[test]
fn windows_dacl_must_be_applied_before_resume() {
    assert_windows_rejected(|windows| {
        windows.dacl.applied_before_resume = false;
    });
}

#[test]
fn windows_dacl_must_remove_process_duplicate_handle() {
    assert_windows_rejected(|windows| {
        windows.dacl.process_duplicate_handle_allowed = true;
    });

    assert_windows_rejected(|windows| {
        windows.dacl.removed_access_mask = 0;
    });
}

#[test]
fn windows_job_object_must_be_enabled() {
    assert_windows_rejected(|windows| {
        windows.job_object.enabled = false;
    });
}

#[test]
fn windows_job_object_requires_single_active_process() {
    assert_windows_rejected(|windows| {
        windows.job_object.active_process_limit = 0;
    });

    assert_windows_rejected(|windows| {
        windows.job_object.active_process_limit = 2;
    });
}

#[test]
fn windows_job_object_rejects_breakaway() {
    assert_windows_rejected(|windows| {
        windows.job_object.breakaway_allowed = true;
    });
}

#[test]
fn windows_job_object_requires_kill_on_close() {
    assert_windows_rejected(|windows| {
        windows.job_object.kill_on_job_close = false;
    });
}

#[test]
fn windows_handle_inheritance_must_be_enabled() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.enabled = false;
    });
}

#[test]
fn windows_requires_b_inherit_handles() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.b_inherit_handles = false;
    });
}

#[test]
fn windows_requires_proc_thread_attribute_handle_list() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.proc_thread_attribute_handle_list = false;
    });
}

#[test]
fn windows_rejects_missing_stdin() {
    assert_windows_rejected(|windows| {
        windows
            .handle_inheritance
            .handles
            .retain(|handle| handle.name != STDIN_HANDLE);
    });
}

#[test]
fn windows_rejects_missing_stdout() {
    assert_windows_rejected(|windows| {
        windows
            .handle_inheritance
            .handles
            .retain(|handle| handle.name != STDOUT_HANDLE);
    });
}

#[test]
fn windows_rejects_missing_stderr() {
    assert_windows_rejected(|windows| {
        windows
            .handle_inheritance
            .handles
            .retain(|handle| handle.name != STDERR_HANDLE);
    });
}

#[test]
fn windows_rejects_extra_unauthorized_handles() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.handles.push(InheritedHandle {
            name: "extra".to_owned(),
            value: 13,
            authorized: false,
        });
    });
}

#[test]
fn windows_rejects_extra_authorized_handles() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.handles.push(InheritedHandle {
            name: "extra".to_owned(),
            value: 13,
            authorized: true,
        });
    });
}

#[test]
fn windows_rejects_zero_handle_values() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.handles[0].value = 0;
    });
}

#[test]
fn windows_rejects_duplicate_handle_values() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.handles[1].value = windows.handle_inheritance.handles[0].value;
    });
}

#[test]
fn windows_rejects_unauthorized_standard_handles() {
    for name in [STDIN_HANDLE, STDOUT_HANDLE, STDERR_HANDLE] {
        let mut spec = valid_windows_spec();
        let handles = &mut spec.windows.as_mut().unwrap().handle_inheritance.handles;

        handles
            .iter_mut()
            .find(|handle| handle.name == name)
            .unwrap()
            .authorized = false;

        assert_rejected(&spec);
    }
}

#[test]
fn windows_rejects_duplicate_handle_names() {
    assert_windows_rejected(|windows| {
        windows.handle_inheritance.handles[1].name = STDIN_HANDLE.to_owned();
    });
}

#[test]
fn windows_handle_constructor_creates_exact_standard_list() {
    let handles = construct_handle_inheritance(10, 11, 12).unwrap();

    assert!(handles.enabled);
    assert!(handles.b_inherit_handles);
    assert!(handles.proc_thread_attribute_handle_list);
    assert_eq!(handles.handles.len(), 3);
    assert!(handles.handles.iter().all(|handle| handle.authorized));
}

#[test]
fn windows_creation_flag_constructor_sets_suspended() {
    assert_ne!(construct_windows_creation_flags(0) & CREATE_SUSPENDED, 0);

    assert_ne!(
        construct_windows_creation_flags(0x100) & CREATE_SUSPENDED,
        0
    );
}

#[test]
fn windows_job_object_limit_flag_is_active_process() {
    assert_eq!(
        job_object_limit_flags(),
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_PROCESS_MEMORY
    );
}

#[test]
fn generated_landlock_policy_passes_validation() {
    let policy = generate_landlock_policy();
    assert!(validate_landlock_policy(&policy).is_ok());
}

#[test]
fn generated_seccomp_policy_passes_validation() {
    let policy = generate_required_seccomp_policy();
    assert!(validate_seccomp_policy(&policy).is_ok());
}
