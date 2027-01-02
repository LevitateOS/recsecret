/// In-process sandbox for non-systemd systems (OpenRC), modeled after `recfirewall hold`.
/// Restricts sockets to `AF_UNIX` (no network), blocks dangerous kernel calls, and uses
/// `SECCOMP_FILTER_FLAG_TSYNC` so every thread in the process receives the filter.
/// Must be called after creating the listening control socket and before serving requests.
pub fn apply_openrc_sandbox() -> std::io::Result<()> {
    // Under systemd the unit file applies PrivateNetwork/ProtectSystem/etc.
    if std::path::Path::new("/run/systemd/system").exists() {
        return Ok(());
    }
    #[cfg(target_arch = "x86_64")]
    {
        apply_seccomp_x86_64()
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        Ok(())
    }
}

#[cfg(target_arch = "x86_64")]
fn apply_seccomp_x86_64() -> std::io::Result<()> {
    const X86_64: u32 = 0xc000_003e;
    const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
    const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1;
    const NAMESPACES: u32 = (libc::CLONE_NEWNS
        | libc::CLONE_NEWUTS
        | libc::CLONE_NEWIPC
        | libc::CLONE_NEWUSER
        | libc::CLONE_NEWPID
        | libc::CLONE_NEWNET
        | libc::CLONE_NEWCGROUP) as u32;
    const REFUSED: &[libc::c_long] = &[
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_ptrace,
        libc::SYS_mount,
        libc::SYS_umount2,
        libc::SYS_pivot_root,
        libc::SYS_chroot,
        libc::SYS_unshare,
        libc::SYS_setns,
        libc::SYS_reboot,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_userfaultfd,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_swapon,
        libc::SYS_swapoff,
    ];
    let step = |code: u32, k: u32, jt: u8, jf: u8| libc::sock_filter {
        code: code as u16,
        jt,
        jf,
        k,
    };
    let load = |at: u32| step(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, at, 0, 0);
    let is = |val: u32, yes: u8, no: u8| step(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, val, yes, no);
    let ret = |action: u32| step(libc::BPF_RET | libc::BPF_K, action, 0, 0);
    let refuse = |err: libc::c_int| ret(libc::SECCOMP_RET_ERRNO | err as u32);

    // SAFETY: touches no user memory.
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1 as libc::c_ulong, 0, 0, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }

    let mut rules = vec![
        // Check architecture == AUDIT_ARCH_X86_64.
        load(4),
        is(X86_64, 1, 0),
        refuse(libc::EPERM),
        // Reject x32 ABI syscalls.
        load(0),
        step(libc::BPF_JMP | libc::BPF_JGE | libc::BPF_K, 0x4000_0000, 0, 1),
        refuse(libc::EPERM),
        // Fall back from clone3 to clone so namespace flags are checked.
        is(libc::SYS_clone3 as u32, 0, 1),
        refuse(libc::ENOSYS),
        is(libc::SYS_clone as u32, 0, 4),
        load(16),
        step(libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K, NAMESPACES, 0, 1),
        refuse(libc::EPERM),
        ret(libc::SECCOMP_RET_ALLOW),
        // Allow only AF_UNIX sockets (no network).
        is(libc::SYS_socket as u32, 0, 4),
        load(16),
        is(libc::AF_UNIX as u32, 1, 0),
        refuse(libc::EAFNOSUPPORT),
        ret(libc::SECCOMP_RET_ALLOW),
        // Allow personality query, refuse changes.
        is(libc::SYS_personality as u32, 0, 4),
        load(16),
        is(0xffff_ffff, 1, 0),
        refuse(libc::EPERM),
        ret(libc::SECCOMP_RET_ALLOW),
    ];
    for &call in REFUSED {
        rules.extend([is(call as u32, 0, 1), refuse(libc::EPERM)]);
    }
    rules.push(ret(libc::SECCOMP_RET_ALLOW));

    let program = libc::sock_fprog {
        len: rules.len() as libc::c_ushort,
        filter: rules.as_mut_ptr(),
    };
    // SAFETY: `program` and `rules` remain live for the duration of the syscall.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            SECCOMP_SET_MODE_FILTER,
            SECCOMP_FILTER_FLAG_TSYNC,
            &raw const program,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
