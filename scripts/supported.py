#!/usr/bin/env python3
"""Write SUPPORTED.md from the collector's data files.

The list of agents, runtimes, model makers and routes is whatever the data
files say, so the document is generated from them and never edited by hand.
Run from the repository root: python3 scripts/supported.py
"""
import collections
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "crates/topgent-collect/data"

PLATFORMS = {
    "macos-aarch64": "macOS arm64",
    "linux-aarch64": "Linux arm64",
    "linux-x86_64": "Linux x86-64",
    "windows-x86_64": "Windows x86-64",
    "windows-aarch64": "Windows arm64",
}
KINDS = [
    ("agent", "Agents (command line)"),
    ("agent_editor", "Agents (editors and desktop apps)"),
    ("model_runtime", "Local model runtimes"),
]
SOURCE = {
    "json": "settings file",
    "jsonl": "session transcript",
    "keyvalue": "config file",
    "argv": "command line",
    "marker": "app marker",
}


def main() -> None:
    families = json.loads((DATA / "agent-families.json").read_text())["families"]
    signatures = json.loads((DATA / "model-signatures.json").read_text())
    sources = {f["family"]: f["sources"] for f in signatures["families"]}
    routes = signatures["routes"]

    out = [
        "# What Topgent recognises",
        "",
        "Generated from `crates/topgent-collect/data` by `scripts/supported.py`. Do not edit by hand.",
        "",
        "**Verified** names the platforms where a real install was run and Topgent identified it. "
        "**Model from** says where Topgent reads the model the agent is using; a dash means the family "
        "is identified but its model is not read.",
        "",
    ]
    for kind, title in KINDS:
        rows = [f for f in families if f["kind"] == kind]
        out += [f"## {title} ({len(rows)})", "", "| Name | Verified | Model from |", "|---|---|---|"]
        for f in rows:
            verified = ", ".join(PLATFORMS.get(p, p) for p in f.get("verified_platforms", [])) or "not yet"
            kinds = []
            for s in sources.get(f["id"], []):
                label = SOURCE.get(s["kind"], s["kind"])
                if label not in kinds:
                    kinds.append(label)
            out.append(f"| {f['name']} | {verified} | {', '.join(kinds) or '-'} |")
        out.append("")

    makers = collections.defaultdict(list)
    for rule in signatures["providers"]:
        makers[rule["provider"]].append(rule["value"].rstrip("-"))
    out += [
        f"## Model makers ({len(makers)})",
        "",
        "A model name is attributed to its maker by its leading word, wherever it is served. "
        "`openrouter/qwen/qwen3-coder` and `qwen3-coder:30b` both belong to Alibaba.",
        "",
        "| Maker | Model names starting with |",
        "|---|---|",
    ]
    for maker, prefixes in sorted(makers.items()):
        out.append(f"| {maker} | {', '.join(f'`{p}`' for p in prefixes)} |")
    out.append("")

    def vias(rules):
        return sorted({r["via"] for r in rules})

    first = collections.defaultdict(list)
    names = {f["id"]: f["name"] for f in families}
    for f in routes["first_party"]:
        first[f["maker"]].append(names.get(f["family"], f["family"]))
    out += [
        "## Model routes",
        "",
        "How a model is served, when the model string or the agent says so. A route that cannot be told is left out.",
        "",
        f"- **Gateway** ({len(vias(routes['gateways']))}): {', '.join(vias(routes['gateways']))}.",
        f"- **Local**: {', '.join(vias(routes['local']))}, an Ollama `name:tag`, or any local runtime above.",
        "- **Direct**, a maker's own agent using that maker's model: "
        + "; ".join(f"{m} ({', '.join(a)})" for m, a in sorted(first.items()))
        + ".",
        "",
    ]
    (ROOT / "SUPPORTED.md").write_text("\n".join(out))


if __name__ == "__main__":
    main()
