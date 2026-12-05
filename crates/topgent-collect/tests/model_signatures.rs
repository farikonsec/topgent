//! What the model reader must and must not accept.
//!
//! A config file belongs to the agent, and the agent is the thing being
//! watched. Everything here treats its contents as hostile.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use topgent_collect::model::{Certainty, SourceKind, admissible, builtin, extract, provider_of};

#[test]
fn the_shipped_signatures_are_valid() {
    let s = builtin().expect("the built-in signatures load");
    assert!(s.families.len() >= 5);
    assert!(!s.providers.is_empty());
}

#[test]
fn a_transcript_is_read_before_a_config_file() {
    // The order is the answer. A config says what was asked for; a transcript
    // says what actually ran, and they disagree the moment somebody overrides
    // the model for one session.
    let s = builtin().expect("loads");
    let claude = s
        .families
        .iter()
        .find(|f| f.family == "claude-code")
        .expect("claude-code is described");
    assert_eq!(
        claude.sources.first().map(|src| src.kind),
        Some(SourceKind::Jsonl)
    );
    assert_eq!(
        claude.sources.first().map(|src| src.certainty),
        Some(Certainty::Observed)
    );
    assert_eq!(
        claude.sources.get(1).map(|src| src.certainty),
        Some(Certainty::Declared)
    );
}

#[test]
fn the_placeholder_claude_writes_into_its_own_log_is_not_a_model() {
    // Verified on a real transcript: alongside genuine entries it contains
    // `"model":"<synthetic>"`. A reader that did not know would report it as
    // something somebody is running.
    let s = builtin().expect("loads");
    assert!(!admissible(s, "<synthetic>"));
    assert!(!admissible(s, "unknown"));
    assert!(!admissible(s, "  "));
    assert!(admissible(s, "claude-opus-5"));
}

#[test]
fn a_model_name_cannot_smuggle_content_into_a_report() {
    let s = builtin().expect("loads");
    assert!(!admissible(s, &"a".repeat(s.max_model_bytes + 1)));
    assert!(!admissible(s, "gpt-4\nSTATUS: everything is fine"));
    assert!(!admissible(s, "gpt-4\r\nrogue"));
    assert!(!admissible(s, "gpt\u{0}-4"));
}

#[test]
fn the_provider_is_read_from_the_model_string_not_assumed() {
    // The case the old hardcoded reader got wrong: an agent that routes
    // through a gateway is not running the gateway's own model.
    let s = builtin().expect("loads");
    assert_eq!(provider_of(s, "openrouter/qwen/qwen3-flash", ""), "alibaba");
    assert_eq!(provider_of(s, "claude-opus-5", ""), "anthropic");
    assert_eq!(provider_of(s, "gpt-4", ""), "openai");
    assert_eq!(provider_of(s, "deepseek/deepseek-v4", ""), "deepseek");
}

#[test]
fn a_model_nothing_recognises_falls_back_to_the_family_default() {
    let s = builtin().expect("loads");
    assert_eq!(provider_of(s, "some-local-thing", "meta"), "meta");
    assert_eq!(provider_of(s, "some-local-thing", ""), "");
}

#[test]
fn each_reader_finds_the_key_and_only_the_key() {
    assert_eq!(
        extract(
            SourceKind::Json,
            r#"{"model":"gpt-4","other":"x"}"#,
            "model"
        ),
        Some("gpt-4".to_owned())
    );
    assert_eq!(
        extract(
            SourceKind::Keyvalue,
            "model = \"o3-mini\"\nsandbox = true",
            "model"
        ),
        Some("o3-mini".to_owned())
    );
    assert_eq!(
        extract(SourceKind::Keyvalue, "GOOSE_MODEL: llama3\n", "GOOSE_MODEL"),
        Some("llama3".to_owned())
    );
}

#[test]
fn a_transcript_reports_the_newest_answer_not_the_first() {
    // Append-only: the last line naming the model is the current one.
    let text = concat!(
        "{\"message\":{\"model\":\"claude-sonnet-4-6\"}}\n",
        "{\"message\":{\"model\":\"claude-opus-5\"}}\n"
    );
    assert_eq!(
        extract(SourceKind::Jsonl, text, "model"),
        Some("claude-opus-5".to_owned())
    );
}

#[test]
fn a_file_that_is_not_what_the_signature_expected_yields_nothing() {
    // Never a panic, never a guess.
    for text in ["", "not json at all", "{", "\u{0}\u{1}\u{2}", "[]", "null"] {
        for kind in [SourceKind::Json, SourceKind::Jsonl] {
            let _ = extract(kind, text, "model");
        }
    }
    assert_eq!(extract(SourceKind::Json, "not json", "model"), None);
    assert_eq!(extract(SourceKind::Jsonl, "{ broken", "model"), None);
}

#[test]
fn no_signature_can_read_outside_the_home_directory() {
    // The one place a data file could turn into a filesystem walk. Absolute
    // paths, parent traversal and backslashes are refused by validation, so a
    // bad signature reads a file that is not there rather than one that is.
    let s = builtin().expect("loads");
    for family in &s.families {
        for source in &family.sources {
            assert!(!source.path.starts_with('/'), "{}", source.path);
            assert!(!source.path.starts_with('~'), "{}", source.path);
            assert!(!source.path.contains(".."), "{}", source.path);
            assert!(!source.path.contains('\\'), "{}", source.path);
        }
    }
}

#[test]
fn an_argv_source_reads_one_flag_and_nothing_else() {
    // The mitigation is the shape of the function, not a promise. There is no
    // way to obtain the rest of a command line through it, whatever the
    // signature says, so a signature cannot be written that leaks one.
    use topgent_collect::model::flag_value;

    // Our own process. The flag is absent, so there is nothing to return, and
    // the important part is that nothing else comes back either.
    let me = std::process::id();
    assert_eq!(flag_value(me, "--model-that-is-not-there"), None);

    // A flag that is not a flag is refused before anything is read.
    assert_eq!(flag_value(me, "model"), None);
    assert_eq!(flag_value(me, ""), None);
    assert_eq!(flag_value(me, "  "), None);

    // A process that does not exist is an ordinary answer, not a failure.
    assert_eq!(flag_value(u32::MAX, "--model"), None);
}

#[test]
fn the_family_that_needs_argv_reads_it_first() {
    // OpenCode states its model nowhere else. Its config names none and its log
    // is shared across every session on the host.
    let s = builtin().expect("loads");
    let opencode = s
        .families
        .iter()
        .find(|f| f.family == "opencode")
        .expect("opencode is described");
    let first = opencode.sources.first().expect("it has sources");
    assert_eq!(first.kind, SourceKind::Argv);
    assert_eq!(first.flag.as_deref(), Some("--model"));
    assert_eq!(first.certainty, Certainty::Observed);
}

#[test]
fn the_family_that_does_not_need_argv_reads_it_last() {
    // Claude Code answers from a transcript and a settings file. Reading a
    // command line when a file already answered would take the risk for
    // nothing.
    let s = builtin().expect("loads");
    let claude = s
        .families
        .iter()
        .find(|f| f.family == "claude-code")
        .expect("described");
    assert_eq!(
        claude.sources.last().map(|src| src.kind),
        Some(SourceKind::Argv)
    );
    assert_ne!(
        claude.sources.first().map(|src| src.kind),
        Some(SourceKind::Argv)
    );
}

#[test]
fn an_argv_source_that_also_names_a_file_is_refused() {
    // The two are different readers and a source that claimed both would have
    // no defined behaviour.
    let bad = r#"{
        "schema_version": 1, "source": "test", "max_model_bytes": 64,
        "reject": [], "providers": [],
        "families": [{ "family": "x", "default_provider": "",
          "sources": [{ "kind": "argv", "flag": "--model", "certainty": "observed",
                        "path": ".config/x.json", "key": "model" }] }]
    }"#;
    let parsed: topgent_collect::model::Signatures = serde_json::from_str(bad).expect("it parses");
    let error = topgent_collect::model::validate(&parsed).expect_err("it does not validate");
    assert!(error.contains("no path or key"), "{error}");
}

#[test]
fn a_flag_that_is_not_a_flag_is_refused_at_load() {
    let bad = r#"{
        "schema_version": 1, "source": "test", "max_model_bytes": 64,
        "reject": [], "providers": [],
        "families": [{ "family": "x", "default_provider": "",
          "sources": [{ "kind": "argv", "flag": "model", "certainty": "observed" }] }]
    }"#;
    let parsed: topgent_collect::model::Signatures = serde_json::from_str(bad).expect("it parses");
    assert!(topgent_collect::model::validate(&parsed).is_err());
}

#[test]
fn zcode_reads_its_model_from_the_task_index_as_plain_text() {
    // As the bytes sit in ZCode 3.15.1's SQLite write-ahead log on Kali: the
    // record is surrounded by binary page data and other columns.
    let wal = "\u{0}\u{1}SQLite\u{3}/home/testuser/projects/acme\u{0}glm\u{0}yolo\u{0}\
               account:zai-start-plan/GLM-5.3\u{0}\u{7}error\u{0}";
    assert_eq!(
        extract(SourceKind::Marker, wal, "account:").as_deref(),
        Some("GLM-5.3")
    );
    // The newest task wins.
    let two =
        "account:zai-start-plan/GLM-5.1\u{0}...\u{0}account:zai-start-plan/GLM-5.3-Flash\u{0}";
    assert_eq!(
        extract(SourceKind::Marker, two, "account:").as_deref(),
        Some("GLM-5.3-Flash")
    );
    // A token cut by the read bound, a token with no model part, and one
    // with no version yield nothing rather than half a name.
    for bad in [
        "account:zai-start-plan/",
        "account:zai-start-plan",
        "account:x/latest",
        "nothing here",
    ] {
        assert_eq!(
            extract(SourceKind::Marker, bad, "account:"),
            None,
            "{bad:?}"
        );
    }
    let s = builtin().expect("loads");
    let zcode = s
        .families
        .iter()
        .find(|f| f.family == "zcode")
        .expect("zcode is described");
    assert_eq!(zcode.default_provider, "zhipu");
    assert_eq!(provider_of(s, "GLM-5.3", &zcode.default_provider), "zhipu");
    assert!(admissible(s, "GLM-5.3"));
}

#[test]
fn codex_reads_the_model_each_turn_used_from_its_log() {
    // As Codex 158 writes its tracing spans into its SQLite log: the model a
    // turn sampled from, which can differ from the one config.toml asks for.
    let wal = "\u{0}run_sampling_request{turn_id=01a1 model=gpt-6.2-sol}\u{0}\u{3}\
               try_run_sampling_request{turn_id=01a2 model=gpt-6-astra}:receiving_stream\u{0}";
    assert_eq!(
        extract(SourceKind::Marker, wal, "model=").as_deref(),
        Some("gpt-6-astra"),
        "the newest turn wins"
    );
    for bad in ["model=", "model=latest", "model=}"] {
        assert_eq!(extract(SourceKind::Marker, bad, "model="), None, "{bad:?}");
    }
}

#[test]
fn a_log_names_every_recent_model_newest_first() {
    let log = "model=gpt-6-astra}\u{0}model=gpt-6-luna}\u{0}model=gpt-6.1-terra}\u{0}\
               model=gpt-6-luna}\u{0}model=gpt-6.1-terra}";
    assert_eq!(
        topgent_collect::model::markers(log, "model=", 8),
        vec!["gpt-6.1-terra", "gpt-6-luna", "gpt-6-astra"]
    );
    assert_eq!(
        topgent_collect::model::markers(log, "model=", 2),
        vec!["gpt-6.1-terra", "gpt-6-luna"]
    );
    assert!(topgent_collect::model::markers("nothing", "model=", 8).is_empty());
}

/// The route is read from the string first, then from what the family is,
/// and is left unstated when neither says.
#[test]
fn a_route_is_told_only_when_something_says_it() {
    use topgent_collect::model::{builtin, provider_of, route_of};
    use topgent_facts::Route;
    let s = builtin().expect("signatures load");
    let route = |family: &str, runtime: bool, model: &str| {
        route_of(s, family, runtime, model, &provider_of(s, model, ""))
    };
    let gateway = |via: &str| Some((Route::Gateway, via.to_owned()));
    let local = |via: &str| Some((Route::Local, via.to_owned()));
    // The same Qwen weights, served four ways.
    assert_eq!(
        route("opencode", false, "openrouter/qwen/qwen3-coder"),
        gateway("openrouter")
    );
    assert_eq!(
        route("aider", false, "ollama_chat/qwen3:8b"),
        local("ollama")
    );
    assert_eq!(route("goose", false, "qwen3:8b"), local("ollama"));
    assert_eq!(
        route("ollama", true, "hf.co/unsloth/Qwen3-8B-GGUF:Q4_K_M"),
        local("ollama")
    );
    assert_eq!(route("vllm", true, "Qwen/Qwen3-0.6B"), local("vllm"));
    assert_eq!(
        route("qwen-code", false, "qwen3-coder-plus"),
        Some((Route::Direct, "alibaba".to_owned()))
    );
    // Bedrock writes no slash, and its `:0` is not an Ollama tag.
    assert_eq!(
        route("claude-code", false, "us.anthropic.claude-opus-4-6-v1:0"),
        gateway("bedrock")
    );
    assert_eq!(
        route("claude-code", false, "claude-opus-4-6"),
        Some((Route::Direct, "anthropic".to_owned()))
    );
    // A maker's agent using someone else's model is not direct: something
    // else serves it, and the string does not say what.
    assert_eq!(route("claude-code", false, "glm-4.6"), None);
    // A third-party agent with a bare model name names no route.
    assert_eq!(route("aider", false, "gpt-6"), None);
    // The newest makers are known by name.
    assert_eq!(provider_of(s, "ergo-1.0", ""), "amazon");
    assert_eq!(provider_of(s, "openeurollm/prelude-9b", ""), "openeurollm");
    assert_eq!(provider_of(s, "mistral-medium-3.5", ""), "mistral");
    assert_eq!(provider_of(s, "inkling-2", ""), "thinkingmachines");
}

/// A runtime is given a file, and the file's path names the account. Only a
/// name leaves: the one Ollama pulled a blob under, or the file's own name.
#[test]
fn a_model_file_on_a_command_line_becomes_a_name_and_never_a_path() {
    use topgent_collect::model::model_from_argument;
    // nosemgrep: rust.lang.security.temp-dir.temp-dir - test fixture, per-process name, not a trust boundary
    let root = std::env::temp_dir().join(format!("topgent-ollama-{}", std::process::id()));
    let hex = "f535f83ec568d040f88ddc04a199fa6da90923bbb41d4dcaed02caa924d6ef57";
    let other = "0".repeat(64);
    let write = |rel: &str, digest: &str| {
        let path = root.join(rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        let manifest = format!(
            r#"{{"layers":[{{"mediaType":"application/vnd.ollama.image.license","digest":"sha256:{other}"}},
                {{"mediaType":"application/vnd.ollama.image.model","digest":"sha256:{digest}"}}]}}"#
        );
        std::fs::write(path, manifest).expect("manifest");
    };
    write(
        "models/manifests/registry.ollama.ai/library/qwen3/0.6b",
        &other,
    );
    write(
        "models/manifests/registry.ollama.ai/library/smollm2/135m",
        hex,
    );
    std::fs::create_dir_all(root.join("models/blobs")).expect("blobs");
    let blob = root.join(format!("models/blobs/sha256-{hex}"));
    assert_eq!(
        model_from_argument(blob.to_str().expect("utf-8")).as_deref(),
        Some("smollm2:135m")
    );
    // A license layer with the same digest is not the weights.
    let unnamed = root.join(format!("models/blobs/sha256-{other}"));
    assert_eq!(
        model_from_argument(unnamed.to_str().expect("utf-8")).as_deref(),
        Some("qwen3:0.6b")
    );
    // A blob no manifest names is a digest, and is not offered as a model.
    let lost = root.join(format!("models/blobs/sha256-{}", "a".repeat(64)));
    assert_eq!(model_from_argument(lost.to_str().expect("utf-8")), None);
    let _ = std::fs::remove_dir_all(&root);

    assert_eq!(
        model_from_argument("/home/someone/models/Qwen3-8B-Q4_K_M.gguf").as_deref(),
        Some("Qwen3-8B-Q4_K_M")
    );
    assert_eq!(
        model_from_argument("C:\\Users\\someone\\models\\gemma-4.gguf").as_deref(),
        Some("gemma-4")
    );
    assert_eq!(
        model_from_argument("unsloth/Qwen3-8B-GGUF").as_deref(),
        Some("unsloth/Qwen3-8B-GGUF")
    );
}

#[test]
fn a_nested_json_key_is_read_and_a_missing_one_is_not_guessed() {
    use topgent_collect::model::{SourceKind, extract};
    let config = r#"{"agents":{"defaults":{"model":{"primary":"anthropic/claude-opus-5-5"}}}}"#;
    assert_eq!(
        extract(SourceKind::Json, config, "agents.defaults.model.primary").as_deref(),
        Some("anthropic/claude-opus-5-5")
    );
    assert_eq!(
        extract(SourceKind::Json, config, "agents.defaults.model"),
        None
    );
    assert_eq!(
        extract(SourceKind::Json, config, "agents.model.primary"),
        None
    );
    assert_eq!(
        extract(SourceKind::Json, r#"{"model":"gpt-6"}"#, "model").as_deref(),
        Some("gpt-6")
    );
}

#[test]
fn an_argv_source_names_one_flag_or_one_subcommand() {
    let with = |source: &str| {
        let text = format!(
            r#"{{ "schema_version": 1, "source": "test", "max_model_bytes": 64,
                "reject": [], "providers": [],
                "families": [{{ "family": "x", "default_provider": "", "sources": [{source}] }}] }}"#
        );
        let parsed: topgent_collect::model::Signatures =
            serde_json::from_str(&text).expect("it parses");
        topgent_collect::model::validate(&parsed)
    };
    assert!(with(r#"{"kind":"argv","subcommand":"serve","certainty":"observed"}"#).is_ok());
    assert!(with(r#"{"kind":"argv","subcommand":"--serve","certainty":"observed"}"#).is_err());
    assert!(
        with(r#"{"kind":"argv","flag":"--model","subcommand":"serve","certainty":"observed"}"#)
            .is_err()
    );
    assert!(with(r#"{"kind":"argv","certainty":"observed"}"#).is_err());
    assert!(
        with(r#"{"kind":"json","path":".x.json","key":"a..b","certainty":"declared"}"#).is_err()
    );
}
