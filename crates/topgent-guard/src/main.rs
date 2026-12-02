//! `topgent-guard`: refuses the exec of a blocked program when an agent run
//! started it, and allows every other exec.
//!
//! # Granting it
//!
//! ```text
//! sudo setcap cap_sys_admin+ep /path/to/topgent-guard
//! sudo chmod 0750 /path/to/topgent-guard
//! ```
//!
//! Exec permission requests (fanotify `FAN_OPEN_EXEC_PERM`) need
//! `CAP_SYS_ADMIN`. That is a wide capability, which is why it sits on this
//! small program and not on the interface.
//!
//! # How it fails
//!
//! Open. Every request is answered, and any error answers "allow". The parent
//! sends instructions on standard input; when that closes, the guard exits,
//! the kernel drops its marks and allows whatever was pending. The decision
//! path reads only `/proc` and never waits on the parent: a guard that hung
//! would stall every exec on the host.
//!
//! # Lines
//!
//! In: one JSON object per line, the whole instruction set each time
//! ([`topgent_guard::Instructions`]). Out: one JSON object per denial
//! (`{"denied": …}`) and one health line per second (`{"health": …}`).

#[cfg(target_os = "linux")]
mod kernel;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux::emit;

fn main() {
    #[cfg(target_os = "linux")]
    std::process::exit(linux::run());
    #[cfg(not(target_os = "linux"))]
    {
        println!(
            r#"{{"health":{{"state":"unsupported","detail":"exec blocking needs Linux fanotify"}}}}"#
        );
    }
}
