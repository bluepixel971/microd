//! The syscall filter: a second line of defence behind the namespaces.
//!
//! It is a deny list, so it reduces the kernel attack surface but doesn't
//! define it. It closes routes that namespaces leave open: AF_VSOCK (which
//! reaches the hypervisor host), nested user namespaces, and typing into the
//! user's terminal with TIOCSTI.

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen as Len, SeccompCmpOp as Op, SeccompCondition as Cond, SeccompFilter,
    SeccompRule, TargetArch, sock_filter,
};
use std::collections::BTreeMap;

const EPERM_CALLS: &[libc::c_long] = &[
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_setns,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_userfaultfd,
    libc::SYS_keyctl,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_name_to_handle_at,
    libc::SYS_open_by_handle_at,
    libc::SYS_kexec_load,
    libc::SYS_kexec_file_load,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_quotactl,
];

/// "Not implemented" makes programs fall back: libc to `clone`, others to epoll.
/// clone3 hides its flags behind a pointer, and io_uring can open sockets
/// without this filter seeing them.
const ENOSYS_CALLS: &[libc::c_long] =
    &[libc::SYS_clone3, libc::SYS_io_uring_setup, libc::SYS_io_uring_enter, libc::SYS_io_uring_register];

const TIOCLINUX: u64 = 0x541C;

pub fn filters() -> Result<[Vec<u8>; 2], seccompiler::Error> {
    let newuser = libc::CLONE_NEWUSER as u64;
    let has_newuser = || -> Result<Vec<SeccompRule>, seccompiler::BackendError> {
        Ok(vec![SeccompRule::new(vec![Cond::new(0, Len::Qword, Op::MaskedEq(newuser), newuser)?])?])
    };
    // Allow only these socket families: match when it is none of them.
    let families = [libc::AF_UNIX, libc::AF_INET, libc::AF_INET6, libc::AF_NETLINK]
        .iter()
        .map(|f| Cond::new(0, Len::Dword, Op::Ne, *f as u64))
        .collect::<Result<Vec<_>, _>>()?;
    let ioctl = |req| -> Result<SeccompRule, seccompiler::BackendError> {
        SeccompRule::new(vec![Cond::new(1, Len::Dword, Op::Eq, req)?])
    };

    let mut eperm: BTreeMap<i64, Vec<SeccompRule>> = EPERM_CALLS.iter().map(|n| (*n, vec![])).collect();
    eperm.insert(libc::SYS_clone, has_newuser()?);
    eperm.insert(libc::SYS_unshare, has_newuser()?);
    eperm.insert(libc::SYS_socket, vec![SeccompRule::new(families)?]);
    eperm.insert(libc::SYS_ioctl, vec![ioctl(libc::TIOCSTI)?, ioctl(TIOCLINUX)?]);
    let enosys = ENOSYS_CALLS.iter().map(|n| (*n, vec![])).collect();

    Ok([compile(eperm, libc::EPERM)?, compile(enosys, libc::ENOSYS)?])
}

fn compile(rules: BTreeMap<i64, Vec<SeccompRule>>, errno: i32) -> Result<Vec<u8>, seccompiler::Error> {
    let filter =
        SeccompFilter::new(rules, SeccompAction::Allow, SeccompAction::Errno(errno as u32), TargetArch::x86_64)?;
    let program: BpfProgram = filter.try_into()?;

    // x32 calls carry the x86_64 architecture tag but have bit 30 set in the
    // number, so they would match none of the rules above. Refuse them first.
    let x32_guard = [
        sock_filter { code: 0x20, jt: 0, jf: 0, k: 0 }, // A = syscall number
        sock_filter { code: 0x35, jt: 0, jf: 1, k: 0x4000_0000 }, // if A < bit 30, skip 1
        sock_filter { code: 0x06, jt: 0, jf: 0, k: 0x0005_0000 | libc::ENOSYS as u32 },
    ];
    Ok(x32_guard
        .iter()
        .chain(&program)
        .flat_map(|i| {
            let mut b = [0u8; 8];
            b[..2].copy_from_slice(&i.code.to_ne_bytes());
            b[2] = i.jt;
            b[3] = i.jf;
            b[4..].copy_from_slice(&i.k.to_ne_bytes());
            b
        })
        .collect())
}
