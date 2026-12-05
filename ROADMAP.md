# Roadmap

Current capability and planned work. Entries are marked complete only after verification against a real agent on a real host.

## Current capability

| | macOS | Windows | Linux |
|---|:---:|:---:|:---:|
| Command-line tool | ✓ | ✓ | ✓ |
| Desktop application | ✓ unsigned | ✓ unsigned | ✓ |
| Agent and asset inventory | ✓ | ✓ | ✓ |
| Declared, observed, and reachable access | ✓ | ✓ | ✓ |
| Risk factors, blast radius, event journal | ✓ | ✓ | ✓ |
| Network history and metadata rules | ✓ | ✓ | ✓ |
| Guarded termination | ✓ | ✓ | ✓ |
| CycloneDX AI-BOM and CI policy check | ✓ | ✓ | ✓ |
| Filesystem events | | ✓ | ✓ |
| Connection lifecycle and DNS | | partial | ✓ |
| Offensive tool incidents | ✓ | ✓ | ✓ |
| Exfiltration, C2 and behaviour-rule incidents | | | ✓ (eBPF) |
| Blocking before an action runs | | | ✓ (fanotify, BPF-LSM) |
| Kernel tamper detection | | | ✓ |

Builds target Apple silicon and Intel on macOS, x86-64 and ARM64 on Windows, and x86-64 and ARM64 on Linux. Additional architectures are added after verification on a host of that architecture.

## Next

- **Move packet parsing out of the privileged process.** `dumpcap` writes raw
  pcap and every dissector runs unprivileged somewhere else. Topgent's helper
  parses headers itself, so bytes off the wire are read while holding the raw
  socket. Mitigated today by safe Rust, a 256-byte bound and a fuzz target;
  the fix is for the helper to ship frames and the parent to parse them, which
  changes the handoff format.

- **Code-signing certificates.** The macOS application ships ad-hoc signed. Gatekeeper reports an unverified developer on first launch and the user approves it once in System Settings. A Developer ID certificate removes that step. The Windows application ships unpacked and unsigned. SmartScreen warns on first launch.

- **Additional verified agents.** Thirty-nine agent families are defined. Each requires a verified installation per platform. Unmarked cells in the README table indicate unverified platforms, not unsupported ones.

- **Package manager distribution.** Homebrew, `.deb`, and winget.

- **Exfiltration and C2 incidents on macOS and Windows.** These rules read program arguments, which only the Linux sensor records today.

## Requires a privileged sensor

Topgent runs unprivileged. The following are unavailable at that privilege level. Each is reported as a sensor boundary rather than inferred from adjacent data.

| Capability | Constraint |
|---|---|
| Pre-execution blocking on macOS and Windows | No interception point exists at this privilege level. Linux supports it through fanotify and BPF-LSM with the `topgent-guard` helper. |
| Completed-connection duration on Windows | The Security log records no teardown event. Only the kernel network provider records one. |
| Per-extension attribution in a shared editor process | No unprivileged sensor distinguishes concurrent extensions within one process. |

## Out of scope

Prompt capture, file-content collection, TLS decryption, cloud accounts, and fleet management are out of scope. Topgent reads data the operating system already exposes to an unprivileged process.

---

Open an issue for use cases not covered here.
