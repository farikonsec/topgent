//! The kernel guard against the real kernel. Needs root and BPF-LSM:
//!
//! ```text
//! cargo test -p topgent-ebpf --features probe --test kernel_guard --no-run
//! sudo target/debug/deps/kernel_guard-* --ignored --test-threads=1
//! ```
//!
//! An "agent" here is a shell this test starts and registers; what it runs is
//! under an agent run. The same calls from a shell not registered are the
//! control: they must reach the kernel and fail there for the kernel's own
//! reason (the module is garbage, the BPF program is empty).
//!
//! Three ways into the kernel, each from both shells:
//!
//! - `insmod` of a file (`finit_module`);
//! - a raw `init_module` system call from Python;
//! - a raw `bpf(BPF_PROG_LOAD)` system call from Python.

#![cfg(all(target_os = "linux", feature = "probe"))]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::process::{Command, Output, Stdio};
use std::time::Duration;

use topgent_ebpf::{KernelGuard, TamperHook, TamperRecord};

/// Not a module: the kernel refuses it for its format, after the guard.
const GARBAGE: &[u8] = b"this is not a kernel module";

/// `init_module` and `bpf` call numbers for the running architecture, and the
/// errno each call returned, printed by the Python one-liner.
const RAW_CALLS: &str = r#"
import ctypes, os, sys
calls = {"aarch64": (105, 280), "x86_64": (175, 321)}[os.uname().machine]
libc = ctypes.CDLL(None, use_errno=True)
which = sys.argv[1]
if which == "init_module":
    # Longer than an ELF header: shorter data is refused before the hook.
    data = bytes(128)
    libc.syscall(calls[0], data, len(data), b"")
else:
    attr = ctypes.create_string_buffer(128)
    libc.syscall(calls[1], 5, attr, 128)
print(ctypes.get_errno())
"#;

/// `EPERM` and the decisions the guard reported while `script` ran under a
/// shell registered as an agent (when `agent`) or not.
fn run(guard: &mut KernelGuard, agent: bool, script: &str) -> (Output, Vec<TamperRecord>) {
    // The shell sleeps first so it is registered before it calls anything.
    let child = Command::new("sh")
        .arg("-c")
        .arg(format!("sleep 1; {script}"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sh starts");
    if agent {
        guard.set_agents(&[child.id()]).expect("agent registered");
    } else {
        guard.set_agents(&[]).expect("agents cleared");
    }
    let output = child.wait_with_output().expect("sh finishes");
    std::thread::sleep(Duration::from_millis(200));
    let mut records = Vec::new();
    guard.drain(&mut records);
    (output, records)
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn python(call: &str) -> String {
    format!("python3 -c '{}' {call}", RAW_CALLS.replace('\'', "\""))
}

#[test]
#[ignore = "needs root and BPF-LSM"]
fn agents_are_refused_kernel_code_and_everyone_else_reaches_the_kernel() {
    let mut guard = match KernelGuard::start(true) {
        Ok(guard) => guard,
        Err(why) => panic!("kernel guard did not start: {why}"),
    };
    let dir = std::env::temp_dir().join(format!("tg-kernel-guard-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let module = dir.join("garbage.ko");
    std::fs::write(&module, GARBAGE).unwrap();
    let insmod = format!("insmod {}", module.display());

    // finit_module through insmod.
    let (out, records) = run(&mut guard, true, &insmod);
    assert!(
        text(&out).contains("Operation not permitted"),
        "agent insmod: {}",
        text(&out)
    );
    assert!(
        records
            .iter()
            .any(|r| r.hook() == Some(TamperHook::ModuleFile) && r.refused == 1),
        "{records:?}"
    );
    let (out, records) = run(&mut guard, false, &insmod);
    assert!(
        !text(&out).contains("Operation not permitted"),
        "control insmod: {}",
        text(&out)
    );
    assert!(
        records.is_empty(),
        "nothing reported for a non-agent: {records:?}"
    );

    // init_module from memory.
    let (out, records) = run(&mut guard, true, &python("init_module"));
    assert_eq!(text(&out).trim(), "1", "agent init_module errno");
    assert!(
        records
            .iter()
            .any(|r| r.hook() == Some(TamperHook::ModuleData))
    );
    let (out, _) = run(&mut guard, false, &python("init_module"));
    assert_ne!(text(&out).trim(), "1", "control init_module errno");

    // An eBPF program.
    let (out, records) = run(&mut guard, true, &python("bpf"));
    assert_eq!(text(&out).trim(), "1", "agent bpf errno");
    assert!(
        records
            .iter()
            .any(|r| r.hook() == Some(TamperHook::BpfProgram))
    );
    let (out, _) = run(&mut guard, false, &python("bpf"));
    assert_ne!(text(&out).trim(), "1", "control bpf errno");

    assert_eq!(guard.malformed(), 0);
    drop(guard);

    // Watch mode: reported, not refused.
    let mut watch = KernelGuard::start(false).expect("watch mode starts");
    let (out, records) = run(&mut watch, true, &insmod);
    assert!(
        !text(&out).contains("Operation not permitted"),
        "watch insmod: {}",
        text(&out)
    );
    assert!(
        records
            .iter()
            .any(|r| r.hook() == Some(TamperHook::ModuleFile) && r.refused == 0),
        "{records:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}
