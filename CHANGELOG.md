# Changelog

Notable changes per release. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.9.0] - 2026-12-30

### Security
- `etherparse` 0.21.2, which decodes captured packets: fixes uninitialized or stale bytes in ARP reads and IP fragment reassembly (RUSTSEC-2026-0720, RUSTSEC-2026-0721).
- `zbus` 5.19.2 and `zvariant` 5.15.2, used by the Linux desktop application to read the colour scheme: a D-Bus message can no longer exhaust memory, drop the connection or cause a panic (RUSTSEC-2026-0724, RUSTSEC-2026-0740, RUSTSEC-2026-0741).
- `rustix` 1.1.7, `smallvec` 1.16.7, `kamadak-exif` 0.6.2, `block-buffer` 0.12.3, `bumpalo` 3.20.4 and `curve25519-dalek` 5.1.1.
- Fuzzing dependencies: `tokio` 1.55.1 (RUSTSEC-2026-0386), and `curve25519-dalek` (RUSTSEC-2026-0620) and `rustix` (RUSTSEC-2026-0486) as above.

### Known
- `lru` 0.16, `rustix` 0.38 and `bit-vec` 0.8 arrive through the interface toolkit, which has no release that moves them. `smallvec` has two low-severity notices fixed only in 2.0, in optional features this build does not enable.

## [0.8.0] - 2026-12-05

### Added
- Agents: Hermes Agent, OpenClaw and Pi. Hermes and Pi report their model from their own settings file.
- Local model runtimes: Atomic Chat, Jan, LocalAI, Lemonade, vLLM, SGLang, Open WebUI, KoboldCpp and MLX LM. Ollama, vLLM, SGLang, LocalAI, Open WebUI and Atomic Chat verified on Linux ARM64; Jan, Lemonade, KoboldCpp and MLX LM are defined but not yet verified.
- Model makers: 56, up from 24, including Amazon Ergo, OpenEuroLLM Prelude, EuroLLM, Apertus, Meta's Muse, Tencent Hunyuan, ByteDance Seed, StepFun, Sakana, AllenAI OLMo, TII Falcon and BigCode StarCoder.
- Model route: each agent's model now says how it is served: `local` (a runtime on this host, such as Ollama or vLLM), `gateway` (OpenRouter, Bedrock, Vertex and others) or `direct` (a maker's own agent using that maker's model). The same Qwen model reads differently through Ollama, OpenRouter and Qwen Code. Read from the model string and the agent family; a route that cannot be told is left out. New fact `ModelRoute`; the report carries `model_route`, and the agent detail shows it beside the model.
- Models loaded by local runtimes: Ollama (its runner is given a blob, which is named from Ollama's own manifests, such as `qwen2.5:3b-instruct`), vLLM (`vllm serve <model>`), SGLang (`--model-path`), llama.cpp (`--model`), KoboldCpp and MLX LM. A model file on a command line is reported by its file name, never its path. Verified with Ollama on macOS and Linux ARM64, and vLLM and SGLang on Linux ARM64.
- OpenClaw reports its default model from `~/.openclaw/openclaw.json`. A JSON source can now read a nested key such as `agents.defaults.model.primary`.
- `SUPPORTED.md` lists every agent, runtime, model maker and route Topgent recognises, generated from its data files by `scripts/supported.py`.

## [0.7.0] - 2026-11-30

### Added

#### Blocking (Linux)
- Rules can refuse an action before it happens, instead of only reporting it, when an agent run is behind it. Off by default; switched on per rule in Settings, which asks first, or with `topgent detection block <rule>`. The same action from outside an agent is not affected.
- Tunnels and remote access tools: the program is refused before it runs.
- Offensive tools: any catalogued tool is refused, renamed copies included, identified from the file being executed.
- Kernel tampering: loading a kernel module (`insmod`, `modprobe`, renamed copies, `init_module`) or an eBPF program is refused in the kernel through BPF-LSM programs that check the caller's ancestry. Needs BPF-LSM active.
- New helper `topgent-guard` (needs `cap_sys_admin`). It runs only while a rule is set to refuse, answers allow on any error of its own, and exits when Topgent stops.

#### Incidents
- Exfiltration and command and control: an agent starts a program that names a paste or file-drop site, a webhook or chat bot API, an out-of-band interaction service, a tunnel (ngrok, cloudflared tunnel, chisel, frp, `ssh -R` and others) or a remote access tool. Programs that only read text, shells and agent CLIs are excluded; the program they start is checked on its own.
- Archive then upload, push to a new git remote or gist, and DNS tunnelling (many names under one domain within a minute, or a long encoded-looking label).
- Offensive tools are identified against a catalog of 226 tools built from Kali's tool metapackages: by what the program contains (Go module path, embedded strings), then its install path, then its name. Cards say which evidence a match rests on and how strong it is, with the category's ATT&CK ids. A script run by an interpreter is identified by the script (Linux).
- On macOS and Windows, offensive tools are identified by content as well: the program path each sweep lists is kept in memory for the session, and a Windows name such as `NMAP.EXE` matches the catalog's `nmap`. Topgent's own programs, which carry the catalog, are not taken for a tool.
- Kernel Tampering: an agent loads a kernel module or an eBPF program.
- Host Integrity: the module list and sysfs disagree, a listing, socket or packet function is hooked through ftrace, the kernel taint flag changes, a process poses as a kernel thread, a process is hidden from the process list, or a sensor stops reporting Topgent's own test process (a canary started every minute).

#### Rule settings
- Settings > Detection rules and `topgent detection` list every incident rule. A rule can be switched off (it still runs; its incidents are muted, listed apart and do not notify), its thresholds moved within the range its data file declares, and behaviour-rule incidents given allow entries of at least 4 characters.
- Incident cards have "Switch rule off" and "Switch rule on" actions.
- The report carries `detection_rules`, `guard` and `self_test`; incidents carry `muted` and `blocked`.

### Changed
- Linux packet capture reads the question in outgoing DNS queries (name and type only), and the consent dialog says so. Questions are tied to the agent run whose process addressed that resolver.
- `topgent doctor` reports `exec_guard`, `kernel_guard` and `self_test`, and names `kernel.perf_event_paranoid` and the fix when it stops the eBPF probe from attaching.
- `ARCHITECTURE.md` describes the crates, the data flow, the privilege boundary and where detection data lives.

## [0.6.1] - 2026-11-25

### Fixed
- Linux eBPF sensor: on some x86-64 kernels (7.0, measured on Ubuntu 24.04 Azure hosts) the per-syscall enter tracepoints delivered about two thirds of calls, so file reads, connections and other traced calls were missed at random. The enter side now attaches to `raw_syscalls/sys_enter`, which delivered every call, where its record layout matches; other kernels keep the previous attachment.
- The socket-table `close` handler moves with it, so closes are no longer missed on those kernels.

### Changed
- CI skips a Unix-only viewer test on Windows, and the eBPF root tests no longer assume a login session or a quiet host.

## [0.6.0] - 2026-11-24

### Added

#### Incidents
- Incidents page in the desktop app and web viewer. Each incident card shows kind, time, duration, PID, severity, impact, action, evidence and limits.
- Workspace exfiltration: a run reads a large part of a workspace, then sends a comparable volume, or keeps retrying, to a destination that is not its model service. Egress is grouped by network owner and totalled over the whole run. Configured in `data/workspace-exfiltration.json`.
- Secrets read: an agent opens a credential file, a password store or a keychain. A second card when data leaves the host shortly after. Filename signatures follow gitleaks.
- Honeytokens: `topgent honeytoken plant <dir> | list | remove <path|all>` writes decoy secrets. Reading one raises a critical incident.
- Network scanning: many ports on one host, or many hosts, within minutes, with no data sent. Configured in `data/network-scanning.json`.
- File destruction: read-then-delete, rename or rewrite of many files, or in-place rewrites while an encryption tool runs. Configured in `data/files-destroyed.json`.
- Offensive tool: an agent runs a scanner, cracker or exploitation tool. The incident persists after the tool exits. The tool list has 50 entries in `data/detection-signals.json`.
- Behaviour-rule incidents: Container Escape, Command & Control, Persistence, Privilege Escalation, Log Tampering, Cryptomining, Credential Access. Mapped in `data/rule-incidents.json`.

#### Interface
- Overview page, the default in both front ends: running agents, critical count, destinations, incidents, an agent table with model, risk, destinations and status, programs run, findings and recent activity.
- Simple and Advanced views. Simple lists Overview, Incidents and Settings. Advanced lists every page. The choice is saved.
- Brand marks for agents and network owners.
- Files tab: files an agent read, files that look like secrets, and where its data went.
- Show process: opens the agent's Processes tab on the incident's process with its record expanded.
- Network tab names the agent that held each socket.
- Ended agents stay listed for the session with their last evidence and process tree.
- The window header shows the host OS, version, architecture and kernel.
- Save the session on close and reopen saved `.topgent` files.

#### Detection
- New families: Claude Desktop, ChatGPT desktop, ZCode, Unsloth, llama.cpp. 27 families in total.
- Model servers started by an app (for example Unsloth Studio's llama.cpp server) fold into that app's row.
- Every model an agent used recently is reported (`models_seen`), not only the current one.
- Codex model is read from its own log, so the reported model is the one in use.
- 23 more model provider prefixes, including Gemma, Nemotron, Nova, MiniMax, Inkling and the Mistral models.
- Each agent carries a `kind`: `agent`, `agent_editor` or `model_runtime`.
- `summary` on every agent: risks in plain words, ordered `act`, `watch`, `info`.

#### Linux
- eBPF sensor (`topgent-sensor`): per-process file opens and bytes sent, with dropped-event counts.
- Process connector events: short-lived processes are recorded.
- `packaging/linux`: per-user versioned install, uninstall and rollback scripts, and a desktop entry.

#### CLI and tooling
- `topgent --json --follow --every <ms>`: one report per line until stopped.
- Fuzz targets for saved sessions, sensor lines and eBPF records. CI now fuzzes all 20 targets; six existing ones (packet, proc_net, locals, firing, model_signature, handoff) were not in the CI matrix.
- `scripts/model-providers.mjs`: lists OpenRouter models no provider prefix covers. Maintainer tool; Topgent makes no network requests.

### Changed
- Linux release archives build `topgent-sensor` with the eBPF probe.
- CI and release builds use Rust 1.98.0 and Ubuntu 24.04 runners instead of moving `stable` and `ubuntu-latest`. Linux binaries keep the glibc baseline of 0.5.1.
- One palette, font set and metric strip across the desktop app and web viewer.
- Terse labels and messages across both front ends and incident text.
- Each desktop window is its own session. History does not carry over between launches.
- The web viewer reuses one long-running scan, so it reports the same sensors as the desktop app.
- Processes tab shows each agent's process tree with state, start time, run time and rule hits.
- Ollama no longer assumes Meta as the provider of every model.

### Security
- Dependencies updated: tokio 1.54.1, rustix 1.1.6, etherparse 0.21.1, async-executor 1.14.1, clipboard-win 5.4.3.
- Accepted, with reasons in `osv-scanner.toml`: zvariant, zvariant_derive and zbus_names (unmaintained, reached through iced's Linux theme query) and pin-utils (unmaintained, wasm-only path).

## [0.5.1] - 2026-09-08

Hardening of the one part of Topgent that holds a privilege. Everything below
was measured on macOS, Kali and Windows 11.

### Fixed

- **The capture helper was in no release archive.** `release.yml` built `topgent-cli` and `topgent-ui` and never `topgent-capture`, so nobody using a release had a helper beside the binary. The grant then fell back to `current_exe()` and put the capability on the interface, which is the large program the split exists to keep it off. Both Linux archives now carry the helper at mode 0750.
- **`cap_net_admin` was granted and never used.** Wireshark's documented grant carries it because `dumpcap` sets promiscuous mode. Nothing in this build writes an interface flag. Verified on Kali: with `cap_net_raw` alone the helper reads frames and attributes them.
- **The advice for an unusable helper was `chmod 755`**, which is the state the new warning reports. It now says `chmod 0750`.
- **Two predictable paths under `/tmp`.** `topgent benchmark` and the lab fixture both built a name from the process id and called `create_dir_all`, which adopts whatever it finds, including a symlink another account planted first. Process ids are small, visible and reused. Names are now random and the create is exclusive, in `topgent_lab::scratch`.
- **Three commands panicked on an argument that is not valid text.** `std::env::args` panics by contract, and a Unix path is bytes, so `topgent policy check --input <path>` could take one it would not accept. Reproduced: exit 101 and a panic before, exit 2 and a sentence after.

### Added

- **A report for a grant wider than capture needs.** Two conditions, neither of which stops capture: a helper carrying the capability that every account on the host can execute, and a capability left on the interface by an earlier version. Shown in `topgent capture status`, in its `--json`, and in the capture dialog. Neither changes the exit code.

### Changed

- Semgrep findings already annotated in source are no longer uploaded to code scanning. GitHub ingests SARIF `suppressions` as open alerts, so twenty-two annotations that each carry a written reason sat in the Security tab as unresolved findings. The gate is unchanged: `scan.sh --only semgrep` still runs with `--error` and fails the build on anything unsuppressed.
- The README no longer claims Topgent uses Wireshark's `dumpcap` arrangement without qualification. `dumpcap` dissects nothing; Topgent's helper parses headers inside the privileged process. The parse is safe Rust, bounded to 256 bytes and fuzzed. Moving it out is on the roadmap.


## [0.5.0] - 2026-09-08

Packet capture, on all three operating systems, and the machinery to say
honestly what it does and does not establish. Every number below was measured
on macOS, Kali and Windows 11 with real agents running, and six of the entries
are defects the laboratory found that reading the code would not have.

### Added

- **Packet capture on Linux, macOS and Windows.** It shows what a socket listing cannot: UDP peers, ICMP, connections that open and close between two sweeps, and traffic volume per endpoint. Off until granted, and granted per platform: `CAP_NET_RAW` on Linux, `/dev/bpf*` access on macOS, the Npcap driver on Windows. Topgent installs no driver and changes no permission on anybody's behalf.
- **`topgent-capture`, the only binary that holds a privilege.** About eighty lines: read frames, print them, exit when the parent goes. The interface reads its output and holds no capability at all. The same separation Wireshark uses for `dumpcap`, for the same reason. Linux takes the grant on the helper; the interface never needs it again.
- **No libpcap on Linux.** Linux hands raw frames to an ordinary `AF_PACKET` socket, so there is no C library to install and no unsafe binding in a crate that forbids unsafe code. macOS and Windows use libpcap and Npcap, which ship with the system SDK and the driver respectively.
- **`Claim::TrafficObserved`, fact schema 4.** Neither existing claim could carry a captured flow without saying something false: `SocketOpen` asserts a socket exists now, and `ConnectionAttempt` names no protocol. Counts are packets and never bytes, because the capture reads only the front of each frame.
- **`Sighting::Captured`.** The fourth and strongest way a destination becomes known, and the only one available for a protocol no socket listing reports. A socket listing and a capture of the same peer merge into one endpoint rather than two.
- **Port scans, reported without a guess.** Twenty distinct ports on one host in an interval, counted the way Snort and Zeek count it. A scan's connections are refused, so no socket exists to attribute them through at any refresh rate; the finding names the host, states that it is unattributed, and states why.
- **Which model an agent is using.** Read from the agent's own session files, configuration and command line, driven by a signature catalogue rather than code: twelve providers and eight agent families. A model on the command line is observed; one in a configuration file is declared.
- **A control that starts a fresh event log.** The old log is renamed and kept. A security log is not deleted because somebody wanted a clear view.
- **A healthy sensor can say what it saw and could not use.** A capture that read four hundred frames and attributed one flow is not a quiet capture, and a fact count of one said it was.

### Fixed

- **Capture facts were anchored to the wrong process, and produced nothing at all for a real agent.** An agent works through helpers, and the helper holds the port. Anchoring the flow there makes a fact about a process with no family, and the fold rejects every one of those. Found by comparing a live report against what the capture was measuring at the same moment; no test would have caught it.
- **Every outbound connection was about to register a phantom listener.** A connection this host opens carries replies, and a reply packet looks inbound read on its own, so one conversation became an outbound flow and a listening one. A listening flow is an exposed listener, which is scored. Direction now comes from the socket table, which is the only thing that knows.
- **Strict header parsing rejected every frame the capture reads.** The buffer holds headers only, so every frame arrives truncated. A strict parser is right about the frame and catastrophic about the feature: the capture would have seen only packets small enough to fit.
- **The capture probe read a capability mask while claiming to open a socket.** A capability can be present and still refused by a container policy, a sandbox or `seccomp`. The mask would have reported available where the capture then failed.
- **macOS reported a capture it could not do.** The probe asked only whether `/dev/bpf*` could be opened, said available, and would have shown a green light over a build with no macOS backend. Every platform now asks the capture itself first.
- **The Windows socket parser returned no UDP rows.** It required five columns and a UDP row has four, because it carries no state.
- **Five crash paths in `topgent capture status`.** It built its JSON through `Value`'s index operator, which panics on a shape it did not expect. Invisible because a test crate failed earlier in the lint run and stopped it before it reached the command line.

## [0.4.0] - 2026-09-03

Written against three operating systems rather than one. Every number below was
measured on macOS, Kali and Windows 11, and five of the entries are defects the
laboratory found that no amount of reading the code would have.

The theme is not new capability. It is the ability to say precisely what the
capability is, and four of the five defects were the same shape: a correct
refusal to answer rendering as an absence, which reads as good news.

### Fixed

- **An owner macOS would not state was displayed as root.** macOS does not disclose the owning uid of another account's process to an unprivileged reader. The typed owner handled that correctly and went to unknown; the string a person reads fell back through a `unwrap_or(0)` and printed `0`, so a process Topgent could learn nothing about appeared as the most privileged account on the machine. It now reads `unknown`, and a uid with no name still prints as its number.
- **macOS missed every agent installed by a package manager.** npm, Homebrew and pipx install a link in a `bin` directory pointing at the real file. Linux reports the resolved target; macOS reports the link. A family requiring path provenance therefore matched on Linux and never on macOS. The process table now canonicalises the executable path before matching. Proven by launching one binary two ways: through the link, invisible; by its target, detected at once.
- **A journal writer no longer gives up on a lock nobody holds.** The record lock borrowed its staleness from the sweep lock at thirty seconds while waiting only about one, so a writer killed mid-record silenced every other writer and they reported contention that was not there. Staleness is now two seconds, the wait is wall-clock and longer than it, and the backoff carries jitter so eight contenders stop convoying.
- **`include_unrecognised` no longer disables the same-family relaunch check.** Written as `flag || (family && !relaunch)`, widening the net also switched off a correctness filter, and a fixture that spawns copies of itself came back as three agents where there was one.

### Added

- **A risk band for what was never evaluated.** An agent owned by another account was graded `LOW` with a score of zero, which reads as *this agent is safe* and means *nobody looked at it*. Fact schema 3 adds `SubjectNotEvaluated` so a collector can state that it skipped a subject and why; `Grade::NotEvaluated` sits below `LOW`, carries zero pips, and is unreachable from any score. Verified on all three platforms, through three different owner-resolution paths: Linux uid, Windows SID, macOS.
- **Collectors declare what they cannot answer.** Reachability now states that it answers only for agents owned by the account Topgent runs as, only over the declared inventory, and only against the permission model. On Windows it says something stronger and more useful: there is no access check in this build, so no reachability finding can ever be raised, and **a Windows score is not comparable with a Linux or macOS one**. File access states that a read performed by an agent's short-lived child is attributed to that child and disappears with it, and that the kernel's dropped-event counter needs privilege Topgent does not take.
- **A kernel event is not a table lookup.** `MatchBasis::KernelEvent` for an audit record naming the process the kernel attributed a syscall to as it happened. Calling that an exact tuple match would claim a search that never took place.
- **What a sweep costs.** Wall time and resident growth, measured through the same process table Topgent uses for the agents. About 300ms and eight megabytes on macOS; **five seconds on Windows**, which is what holds its short-lived-process recall at zero. CPU time is deliberately absent: a portable figure needs two samples, and one sample would be an invention.
- **A shared editor host says what it is.** A VS Code plugin host with three agent extensions loaded rendered as `LOW 0 -`. Topgent declines to say *which* extension caused a host-level event, correctly, and that refusal had become saying nothing at all. The row now reads *3 agent extensions active in a shared editor host*.
- **A normative definition for every word a finding uses.** `docs/NORMATIVE-CLAIMS.md` fixes what running, owner, started, reachable, visible connection, evidence, and complete are allowed to mean, what establishes each and what does not, and the eighteen worked examples two implementers must agree on. Attribution quality and collection coverage are separate dimensions and both travel with every claim; `exact` beside `snapshot_only` is the common case and does not mean complete.
- **A build check that refuses an unsupported claim.** `topgent-lab::overclaim` scans the README, threat model, changelog, and the user-facing crates for reserved strong claims with no quality or coverage beside them, for banned phrases, for integrity described as proof of truth, and for uncalibrated percentages. Twenty findings on first run; the two real ones were reworded, the rest were rules that were too broad.
- **Evidence records with content addresses.** The new `topgent-evidence` crate binds each observation to a host, boot, sensor instance, and sequence, and addresses it by the digest of a canonical encoding that has no maps, no floats, and no escaping. Claims name the rule that drew them, every record for and against, and their own quality and coverage; one that hides a contradiction or names no evidence is refused at construction.
- **A socket fact now says how its owner was matched.** Fact schema 2 added a `MatchBasis` to `SocketOpen`: `exact_tuple`, `wildcard_local`, `listener`, or `unreported`. A tool that lists a process's own sockets names an owner without ever searching a table, so today's collector reports `unreported` and the claim it supports is `Weak` with the reason attached. Only a complete four-tuple matched to a live process may be claimed as `Exact`, and no socket attribution may claim completeness at all.
- **A journal writer no longer gives up on a lock nobody holds.** The record lock borrowed its staleness from the sweep lock at thirty seconds while waiting only about one, so a writer killed mid-record silenced every other writer and they reported contention that was not there. Staleness is now two seconds, the wait is wall-clock and longer than it, and the backoff carries jitter so eight contenders stop convoying. Found by a Windows CI runner slow enough to expose it.
- **A measured answer to what the collectors miss.** `topgent lab benchmark` runs a fixture whose behaviour is known exactly and scores the collectors against it. On macOS, unprivileged: every resident process seen, no short-lived process seen at all, and no fixture process classified as an agent. That is the snapshot method working as specified, and the number is the point. The fixture and the scorer are separate binaries so they cannot share a bug, and the fixture records what it did from its own return values rather than from a second sweep.
- **Structural zeros are explained rather than printed.** Three metrics read zero because descendant enumeration and socket attribution run only for recognised agents, and reachability covers the declared inventory only. The report names each reason on every run. A benchmark that printed a bare `0.0%` beside a metric the tool does not attempt would be inventing a failure.
- **A hash chain, Ed25519 checkpoints, and key rotation.** Each record occupies one position in one sensor instance's chain, and each position commits to the one before. A checkpoint signs the head, which covers everything before it. Rotations are signed by the key stepping down, so authority cannot be minted by anyone holding a bundle. The chain is separate from the record on purpose: a record is content-addressed, and folding its position into its id would give the same observation two ids in two exports.
- **`topgent-verify`, an offline verifier that depends on nothing that produced the bundle.** No collectors, no policy, no renderer, no interface. Three outcomes rather than two: intact, intact with holes, broken. A partial disclosure and a sensor that dropped records look identical, so the middle outcome exists rather than being folded into a pass. Every failure names what was expected and what was found, and every pass prints what it did not establish.
- **`docs/EVIDENCE-BUNDLE-FORMAT.md` and a pinned interoperability fixture.** Enough to write a second implementation, plus the bytes and expected values to check it against. A verifier that links the producing crate shares its bugs; the fixture is what stops that. Writing it found one: two signed structures wrote a domain tag their readers never consumed.
- **`topgent evidence explain <claim-id> --bundle PATH`.** Walks a statement down to the records behind it, reading nothing but the bundle file. `verify` recomputes every id and resolves every reference. Both refuse a bundle holding a duplicate address, a dangling reference, or a record that could not have been collected. `verify` takes the key the caller holds, or `--self` for internal consistency, which it labels as establishing no origin.

## [0.3.0] - 2026-09-02

Six gaps between what Topgent stated and what it had proved, from an external
assessment of 0.2.1. Five of the six remove a claim rather than add a capability:
the tool now knows less and says so accurately.

### Changed

- **Reachability asks the kernel instead of calling `stat`.** `stat` needs the execute bit on the parent directory and nothing on the file, so a mode-000 credential stated fine and could not be opened. `faccessat` with `AT_EACCESS` answers the real question, access-control lists included, and the file is still never opened. Every reachable resource now carries its evidence: `account_readable` where the kernel answered, `path_resolves` where only the path could be established. The answer is about the account, not the process, and the wording says so.
- **Windows reachability degrades rather than overclaiming.** There is no `AccessCheck` in this build, so a reachable path there means the path resolves. A real implementation upgrades it later instead of restoring it.
- **An agent needs a process observation plus a recognised family or a verified editor extension.** <!-- overclaim-ok: verified names the extension-id allowlist check, not a finding quality --> With audit sensors live, an unrelated shell that opened a watched file arrived in the inventory with a risk score of its own. On a lab host the inventory went from twenty rows to one. Refused facts are retained with the identity they were about.
- **Configuration is attributed only to processes this account owns.** Another user's Claude was reported with this user's declared permissions, model and grants. Ownership is compared as a typed value, uid on Unix and SID on Windows, resolved rather than assumed.
- **Sensor trust is a reported state, not a boolean.** A binary was trusted because a file existed at an accepted path, and `/usr/local/bin` and `/opt/homebrew/bin` are user-owned on most developer machines. The resolved path is canonicalised and the file and every parent are checked for owner and writability. A Homebrew Docker client reports `user_managed`.
- **Policy health is reported.** Absent, valid with a digest, recovered from a last-known-good copy, or malformed. Writes replace the file atomically. Nothing overwrites a policy it could not read.

### Fixed

- **An empty coverage array passed `--require-coverage`.** `all()` on an empty array is true, so a truncated or crafted report opened the CI gate. The exact rule catalogue is validated: every rule once, no unknowns, valid state and verification. A malformed table is an input error rather than incomplete coverage.
- **A JSON array parsed as a policy with every weight at zero.** Serde fills a struct from a sequence positionally, so `[[0]]` scored every agent on the host at zero, silently. Found by the `config` fuzz target.
- **The journal lost records under concurrent writes.** Every writer named its scratch file by process id alone, so two writers inside one process collided and one lost. Read-modify-write now runs under an exclusive lock.
- **Reachability was empty on Windows after the ownership change.** The sweep leaves the owner unstated there because a security identifier costs a query per process, and an unstated owner matches nothing. Ownership is resolved before it is compared.
- **A sensor path was reported with the Windows extended-length prefix.**

### Interface

- The reachable column says `path only` where readability was not established.
- The health panel names the policy file when the rules in force are not the operator's, and lists the binaries the sensors run with the trust state of each.

## [0.2.2] - 2026-09-02

### Fixed

- **A credential that was opened still read "never touched".** Reachability names a file `~/.aws/credentials` and the filesystem sensor names it `/home/you/.aws/credentials`. The fold keyed resources by the string it was given, so one file became two and `CREDENTIAL_ACCESS` could not fire for anything under a home directory.
- **Nothing protected the init process off Windows.** `topgent stop 1` offered to terminate systemd or launchd behind an ordinary confirmation. Pid 1 is now refused everywhere, along with `systemd`, `init`, `launchd`, `kthreadd` and `kernel_task` by name.
- **A watchlist rule written as an absolute home path never matched.** It was accepted, reported `ok`, and silently scored nothing. Rules now normalise to the same key the graph uses.
- **`AGENT_CHAIN` could not fire.** It scored on `invokes`, which only `Claim::InvokesAgent` fills, and no collector emitted one. The config collector now reads an execute grant naming another agent as a second hop.

## [0.2.1] - 2026-09-01

### Fixed

- **Scan header printed a hardcoded `0.1.0`.** `--version` reported the build version, the header did not. Both now read `CARGO_PKG_VERSION`. Regression tests added.

## [0.2.0] - 2026-09-01

### Added

- **Linux desktop application.** The interface now draws on Linux and ships as a `.tar.gz` alongside the macOS and Windows builds. Verified on Linux ARM64 on 2026-09-01: built native, window drawn, six catalogued agents detected, state directory written. <!-- overclaim-ok: verified describes a lab run of the build, with its evidence listed --> Where no Vulkan or GL driver is present the toolkit falls back to software rendering and the interface is unaffected.

- **`topgent --version`.** The command-line tool reported the version in every document it wrote and had no way to be asked directly.

### Fixed

- **An unreadable colour crashed the interface.** The palette loader checked a colour was six bytes and then split it every two, so six bytes of multi-byte text halved a character and panicked. The settings file is one anyone can edit.
- **A permission rule naming no path became a grant.** `Bash()` parsed to the tool `Bash` and an empty argument, and was recorded as a grant over `""`. It is now refused; a bare `Bash` still means every path.
- **No application icon on any platform.** Nothing embedded a Windows resource, the macOS bundle named no `CFBundleIconFile`, and no window icon was set.
- **Empty notification bodies on Windows.** The toast indexed a WinRT node list with `[1]`, which PowerShell cannot do, so every notification shipped a title and nothing else.
- **The declared minimum Rust was wrong.** Five places promised 1.88 while `sysinfo` requires 1.95.

### Changed

- **Interface redesign.** The console is rebuilt around a host-posture header, a single agent inventory table, and a panel rail for investigation. `docs/UI-DESIGN-SYSTEM.md` records the tokens and the rules.

### Removed

- **The Tauri directory.** `app/src-tauri` held no source, only build output, and had been superseded by the native interface in `crates/topgent-ui`.

## [0.1.0] - 2026-08-28

First public release. Ships the command-line tool for macOS, Windows, and Linux.

### Added

- **Agent inventory.** Nineteen agent-family definitions, matched on executable identity and, where defined, installation path. Definitions are data in `agent-families.json`.
- **Three access states.** Declared, observed, and currently reachable resources are reported independently. Reachability is established by testing whether a path could be opened, without opening it.
- **Risk factors.** Twenty-one factors, each carrying points, evidence, remedy, and a MITRE ATLAS technique. Factor data is stored in `topgent-policy/data/`.
- **Blast radius.** Resources and invocable agents reachable after compromise of a given process.
- **Network history.** Endpoints, exposed listeners, private-network peers, and cloud metadata access, retained for seven days and keyed by process identity.
- **Process-tree analysis.** Children, known offensive tooling, and process fan-out.
- **Append-only journal.** Grade changes recorded with exact process identity. Escalations notify; reductions are retained without an alarm.
- **Sensor health.** `topgent doctor` reports `unsupported`, `permission_required`, and `degraded` per sensor and per platform.
- **Guarded termination.** `topgent stop` revalidates `(PID, process start time)` immediately before signalling. Protected process sets are maintained per platform.
- **CycloneDX AI-BOM export.** JSON and self-contained HTML. Metadata only, with an explicit redaction statement.
- **CI policy check.** `topgent policy check` returns a distinct exit code when required detection coverage is unavailable.
- **Optional sensors.** Linux Audit filesystem, network, and DNS event collectors. Windows Security log filesystem events and Filtering Platform connection attempts. Windows DNS Client name resolution.

### Platform support

| | macOS | Windows | Linux |
|---|:---:|:---:|:---:|
| Command-line tool | ✓ | ✓ | ✓ |
| Desktop application | ✓ unsigned `.dmg` | ✓ unsigned `.zip` | not shipped |

The Linux desktop build is withheld. Tauri renders its Linux window through GTK3, whose Rust bindings carry thirteen open advisories with no available upgrade path. See `ROADMAP.md`.

### Fixed

- **Windows on ARM.** The x86_64 build runs under emulation but enumerates no processes, so every sensor reported available while producing no facts. A native `aarch64-pc-windows-msvc` build is shipped and verified <!-- overclaim-ok: verified describes a lab run of the build, with its evidence listed -->: two fixture agents at catalogued paths are detected and classified. The process library moves from sysinfo 0.33 to 0.39.6.

### Security

- Binaries are not code-signed. Verify against `SHA256SUMS`.
- Dependencies, secrets, and static analysis are scanned on every push and weekly by `scripts/scan.sh` and `cargo deny`.
- Sensor binaries are resolved to operating-system-owned paths. A tool found only on `PATH` is refused.

### Known limits

Documented in `THREAT-MODEL.md` and the Limits section of `README.md`. No pre-execution blocking on macOS or Windows, no per-extension attribution within a shared editor process, and no telemetry the platform does not supply.

[Unreleased]: https://github.com/farikonsec/topgent/compare/v0.6.1...HEAD
[0.6.1]: https://github.com/farikonsec/topgent/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/farikonsec/topgent/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/farikonsec/topgent/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/farikonsec/topgent/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/farikonsec/topgent/compare/v0.2.2...v0.4.0
[0.2.2]: https://github.com/farikonsec/topgent/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/farikonsec/topgent/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/farikonsec/topgent/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/farikonsec/topgent/releases/tag/v0.1.0
