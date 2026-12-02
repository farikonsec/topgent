//! The kernel guard: refuses loading code into the kernel when an agent run
//! asked for it (docs/plans/kernel-tamper-defence.md).
//!
//! Three BPF-LSM programs, one per way kernel code arrives:
//!
//! - `kernel_read_file` with `READING_MODULE`: `finit_module`, which is what
//!   `insmod` and `modprobe` call;
//! - `kernel_load_data` with `LOADING_MODULE`: `init_module`, a module from
//!   memory;
//! - `bpf` with `BPF_PROG_LOAD`: an eBPF program.
//!
//! Each walks the calling task's ancestors in the kernel, at most
//! [`GUARD_MAX_DEPTH`] steps, and looks each process id up in the agent map
//! the loader keeps current. Under an agent run it records the decision and,
//! unless the loader set watch mode, refuses with `EPERM`. Anything else is
//! allowed untouched, and so is anything it cannot read: an unreadable field
//! is never a reason to refuse.

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_uid_gid, generated::bpf_get_current_task},
    macros::{lsm, map},
    maps::{HashMap, RingBuf},
    programs::LsmContext,
};
use topgent_ebpf_common::{
    ABSENT, BPF_PROG_LOAD, GUARD_AGENTS_MAX, GUARD_EVENTS_BYTES, GUARD_MAX_DEPTH, LOADING_MODULE,
    READING_MODULE, TamperHook, TamperRecord,
};

use crate::{current_tgid, read_kernel, setting};

/// `EPERM` (include/uapi/asm-generic/errno-base.h), negated on return.
const EPERM: i32 = 1;

/// Agent process ids (`GUARD_AGENTS_MAP`), written by the loader.
#[map]
static GUARD_AGENTS: HashMap<u32, u8> = HashMap::with_max_entries(GUARD_AGENTS_MAX, 0);

/// Decisions for user space (`GUARD_EVENTS_MAP`).
#[map]
static GUARD_EVENTS: RingBuf = RingBuf::with_byte_size(GUARD_EVENTS_BYTES, 0);

/// 1 refuses, 0 only reports (`GUARD_ENFORCE`). Written by the loader.
#[unsafe(no_mangle)]
static GUARD_ENFORCE: u32 = 0;
/// `task_struct.real_parent`, from BTF.
#[unsafe(no_mangle)]
static TASK_REAL_PARENT_OFF: u32 = ABSENT;
/// `task_struct.tgid`, from BTF.
#[unsafe(no_mangle)]
static TASK_TGID_OFF: u32 = ABSENT;

/// A module from a file (`finit_module`).
#[lsm(hook = "kernel_read_file")]
pub fn guard_module_file(ctx: LsmContext) -> i32 {
    // SAFETY: argument 1 of `kernel_read_file` is `enum kernel_read_file_id`,
    // an int; the helper reads the context slot and cannot fault.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage - a BPF helper or map access, which only exists as unsafe; the kernel verifier checks it, and the SAFETY comment states why it holds
    let id = unsafe { ctx.arg::<u64>(1) } as u32;
    if id != READING_MODULE {
        return 0;
    }
    decide(TamperHook::ModuleFile)
}

/// A module from memory (`init_module`).
#[lsm(hook = "kernel_load_data")]
pub fn guard_module_data(ctx: LsmContext) -> i32 {
    // SAFETY: argument 0 of `kernel_load_data` is `enum kernel_load_data_id`.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage - a BPF helper or map access, which only exists as unsafe; the kernel verifier checks it, and the SAFETY comment states why it holds
    let id = unsafe { ctx.arg::<u64>(0) } as u32;
    if id != LOADING_MODULE {
        return 0;
    }
    decide(TamperHook::ModuleData)
}

/// An eBPF program (`bpf(BPF_PROG_LOAD)`).
#[lsm(hook = "bpf")]
pub fn guard_bpf(ctx: LsmContext) -> i32 {
    // SAFETY: argument 0 of the `bpf` hook is the command, an int.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage - a BPF helper or map access, which only exists as unsafe; the kernel verifier checks it, and the SAFETY comment states why it holds
    let cmd = unsafe { ctx.arg::<u64>(0) } as u32;
    if cmd != BPF_PROG_LOAD {
        return 0;
    }
    decide(TamperHook::BpfProgram)
}

/// Refuses (or, in watch mode, only reports) when an agent run is above the
/// caller; allows otherwise.
#[inline(always)]
fn decide(hook: TamperHook) -> i32 {
    let Some(agent) = agent_above() else {
        return 0;
    };
    let enforce = setting(&GUARD_ENFORCE) == 1;
    report(hook, agent, enforce);
    if enforce { -EPERM } else { 0 }
}

/// The agent run among the current task and its ancestors.
#[inline(always)]
fn agent_above() -> Option<u32> {
    let parent_off = setting(&TASK_REAL_PARENT_OFF);
    let tgid_off = setting(&TASK_TGID_OFF);
    if parent_off == ABSENT || tgid_off == ABSENT {
        return None;
    }
    // SAFETY: a helper taking no arguments; the pointer it returns is only
    // ever read through `bpf_probe_read_kernel`, which fails rather than
    // faults.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage - a BPF helper or map access, which only exists as unsafe; the kernel verifier checks it, and the SAFETY comment states why it holds
    let mut task = unsafe { bpf_get_current_task() };
    for _ in 0..GUARD_MAX_DEPTH {
        if task == 0 {
            return None;
        }
        let tgid = read_kernel::<i32>(task + u64::from(tgid_off))? as u32;
        // SAFETY: a map lookup; the value is only tested for presence.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage - a BPF helper or map access, which only exists as unsafe; the kernel verifier checks it, and the SAFETY comment states why it holds
        if unsafe { GUARD_AGENTS.get(&tgid) }.is_some() {
            return Some(tgid);
        }
        let parent = read_kernel::<u64>(task + u64::from(parent_off))?;
        if parent == task {
            return None;
        }
        task = parent;
    }
    None
}

/// Writes one decision to the ring buffer. A full buffer loses the record,
/// not the decision.
#[inline(always)]
fn report(hook: TamperHook, agent: u32, refused: bool) {
    let Some(mut entry) = GUARD_EVENTS.reserve::<TamperRecord>(0) else {
        return;
    };
    let mut record = TamperRecord::EMPTY;
    record.hook = hook as u32;
    record.refused = u32::from(refused);
    record.pid = current_tgid();
    record.agent = agent;
    record.uid = bpf_get_current_uid_gid() as u32;
    record.comm = bpf_get_current_comm().unwrap_or([0; 16]);
    entry.write(record);
    entry.submit(0);
}
