# Architecture

How Topgent is put together, for readers changing the code. For what it does,
read `README.md`; for what it defends against, `THREAT-MODEL.md`.

## Data flow

```
 operating system
       │
 collectors ──────────────► facts ──► core fold ──► agent graph ──► risk score
 (topgent-collect,          (topgent-   (topgent-core, pure)            │
  topgent-sensor,            facts)                                     ▼
  topgent-capture,                                     report (topgent-report)
  topgent-ebpf)                                        behaviour rules, incidents,
                                                       journal, evidence, export
                                                                │
                                          ┌─────────────────────┼──────────────┐
                                          ▼                     ▼              ▼
                                     topgent-cli          topgent-ui      viewer/
```

1. **Collectors** read the operating system and emit facts. They are treated
   as untrusted: a collector may crash, lie or flood, and the core does not
   depend on it behaving.
2. **Facts** (`topgent-facts`) are the one vocabulary collectors and the core
   share. A fact is immutable, timestamped and names the collector and probe
   that produced it. The crate has no dependencies and no I/O.
3. **The fold** (`topgent-core`) turns a fact stream into an agent graph:
   agents, processes, files, connections and the links between them. Facts it
   cannot place go to `AgentGraph::rejected`. The core has no clock,
   filesystem or network access, so tests replay recorded fact streams and two
   installs given the same facts produce the same graph.
4. **The risk model** (`topgent-core::risk`) scores each agent as a sum of
   named factors. Weights and thresholds come from `topgent-policy`.
5. **The report** (`topgent-report`) runs one sweep and produces one JSON
   document. Every front end reads that document, so the CLI, the desktop app
   and the viewer show the same findings.
6. **Front ends** project the report. They add no detection logic.

## Crates

| Crate | Role |
|---|---|
| `topgent-facts` | Fact vocabulary. No dependencies, no I/O |
| `topgent-core` | Fold from facts to the agent graph; risk assessment. Pure |
| `topgent-policy` | Detection policy as data: factor weights, thresholds, sensitive paths, user watchlist rules |
| `topgent-collect` | Unprivileged collectors; agent family and model signatures |
| `topgent-sensor` | Linux process lifecycle helper (eBPF probe, else the process connector). Holds kernel privileges |
| `topgent-capture` | Packet header reader. Holds the capture capability |
| `topgent-guard` | Refuses blocked programs' execs (fanotify) and kernel-code loads (BPF-LSM) by agent runs. Holds `cap_sys_admin`; runs only while a rule is set to refuse |
| `topgent-toolid` | Identifies offensive tools against a catalog built from Kali's tool metapackages: content first, then path, then name |
| `topgent-ebpf`, `topgent-ebpf-probe`, `topgent-ebpf-common` | Linux eBPF loader, kernel programs (observe only), and the layout both sides share |
| `topgent-behaviour` | Runtime behaviour rules: parser and three-valued evaluator for the vendored rule catalogue |
| `topgent-report` | Sweep, report assembly, named incidents, response suggestions |
| `topgent-journal` | Append-only event log of what changed and what Topgent did |
| `topgent-enforce` | The one crate that changes system state (for example, stopping a process). Each operation is guarded and writes a fact |
| `topgent-evidence` | Evidence records, hash chain and bundles |
| `topgent-verify` | Offline bundle verifier. Depends only on `topgent-evidence` |
| `topgent-export` | CycloneDX AI-BOM and CI policy checks |
| `topgent-lab` | Acceptance gates and benchmarks for lab runs, plus the overclaim lint |
| `topgent-cli` | Command-line front end |
| `topgent-ui` | Desktop front end (iced) |

`viewer/` is a development web viewer over the same report JSON.

## Privilege boundary

The desktop app and the CLI run as the user. Three helpers hold elevated
privileges and do as little as possible with them:

- `topgent-sensor` reads process fork, exec and exit events from the kernel
  and writes one JSON line per event.
- `topgent-capture` reads packet headers, and the question of outgoing DNS
  queries, and hands them to the parent.
- `topgent-guard` answers the kernel's exec permission requests and runs the
  BPF-LSM programs that refuse kernel-code loads. It allows on any error of
  its own and exits when the parent's pipe closes.

All parsing of their output, and all decisions, happen in the unprivileged
parent.

## Detection content is data

Lists, signatures and incident definitions live in data files loaded at build
time with `include_str!`, so adding a service or a rule does not touch the
fold or the scoring code.

| Location | Contents |
|---|---|
| `crates/topgent-collect/data/` | Agent families, model signatures, sensitive file names |
| `crates/topgent-policy/data/` | Risk factors and their ATLAS mapping, detection signals, sensitive paths |
| `crates/topgent-behaviour/data/` | Vendored behaviour-rule catalogue and the fields Topgent supplies |
| `crates/topgent-report/data/` | Named incidents, network scanning, file destruction, workspace exfiltration, honeytokens, IP-to-ASN table |

Users override policy in `~/.config/topgent/policy.json`.

## Where to make a change

| To add | Edit |
|---|---|
| An agent family or model signature | `crates/topgent-collect/data/` |
| A risk factor or change a weight | `crates/topgent-policy/data/risk-factors.json` |
| A named incident built from behaviour rules | `crates/topgent-report/data/rule-incidents.json` |
| A new kind of observation | A `Claim` variant in `topgent-facts`, a collector that emits it, and its handling in the fold |
| A section of the report | A module in `topgent-report`, then each front end |

## Tests

- `cargo test --workspace` runs unit tests and recorded fact-stream replays on
  macOS, Linux and Windows in CI.
- eBPF tests need root and run in a dedicated CI job.
- `fuzz/` holds cargo-fuzz targets for each parser of untrusted input.
- `crates/topgent-lab/tests/overclaim.rs` rejects absolute claims in shipped
  prose, this file included.
