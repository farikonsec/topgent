//! Which offensive tool a program is, and on what evidence.
//!
//! A name list is beaten by renaming the file. This crate looks at what a
//! program contains first, then where it is installed, and only last at its
//! name, and says which of the three a match rests on.
//!
//! | Evidence | Strength | Survives renaming |
//! |---|---|---|
//! | Go module path in the build information (`path\tgithub.com/…`) | strong | yes |
//! | A string the tool carries (`https://nmap.org`) | strong | yes |
//! | Install path (`/usr/share/sqlmap/`) | medium | no |
//! | Program name | weak | no |
//!
//! The catalog (`data/offensive-tools.json`) is generated from Kali's
//! offensive `kali-tools-*` metapackages and a curated layer of signatures
//! (`scripts/tool-catalog.py`). Programs on its dual-use list (curl, git,
//! python and similar) are never named offensive by name alone.
//!
//! Content is searched in one Aho-Corasick pass over every signature, bounded
//! to [`MAX_SCAN`] bytes. [`Cache`] keeps results per file identity so a
//! program run a thousand times is read once.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, MatchKind};
use serde::Deserialize;

const DATA: &str = include_str!("../data/offensive-tools.json");

/// Most bytes of a program read for content signatures.
pub const MAX_SCAN: usize = 64 << 20;

/// One tool in the catalog.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Tool {
    /// Package or project id, such as `nmap`.
    pub id: String,
    /// Category id, such as `passwords`.
    pub category: String,
    /// Program names it installs.
    #[serde(default)]
    pub names: Vec<String>,
    /// Directories it installs into.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Strings it carries.
    #[serde(default)]
    pub markers: Vec<String>,
    /// Go module paths it is built from.
    #[serde(default)]
    pub go_modules: Vec<String>,
}

/// A category and its ATT&CK mapping.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Category {
    /// Its plain name.
    pub name: String,
    /// ATT&CK tactic and technique ids.
    #[serde(default)]
    pub attack: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct Raw {
    #[serde(default)]
    about: String,
    categories: BTreeMap<String, Category>,
    dual_use: Vec<String>,
    tools: Vec<Tool>,
}

/// What a match rests on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Evidence {
    /// The Go module path in the program's build information.
    GoModule(String),
    /// A string the program carries.
    Marker(String),
    /// The directory it was installed into.
    Path(String),
    /// Its file name, and nothing else.
    Name(String),
}

impl Evidence {
    /// `strong`, `medium` or `weak`.
    #[must_use]
    pub const fn strength(&self) -> &'static str {
        match self {
            Self::GoModule(_) | Self::Marker(_) => "strong",
            Self::Path(_) => "medium",
            Self::Name(_) => "weak",
        }
    }

    /// One phrase for a card: "its Go module path github.com/ffuf/ffuf".
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::GoModule(m) => format!("its Go module path {m}"),
            Self::Marker(m) => format!("the text \"{m}\" inside the program"),
            Self::Path(p) => format!("its install location {p}"),
            Self::Name(n) => format!("its name {n} only"),
        }
    }
}

/// A program identified as a catalog tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity<'a> {
    /// The tool.
    pub tool: &'a Tool,
    /// Its category.
    pub category: &'a Category,
    /// What the match rests on.
    pub evidence: Evidence,
}

/// The catalog, indexed for matching.
#[derive(Debug)]
pub struct Catalog {
    tools: Vec<Tool>,
    categories: BTreeMap<String, Category>,
    dual: BTreeSet<String>,
    by_name: BTreeMap<String, usize>,
    by_path: Vec<(String, usize)>,
    content: AhoCorasick,
    /// For each content pattern: the tool and the evidence it yields.
    patterns: Vec<(usize, Evidence)>,
    /// The content pattern that marks a Topgent build: the catalog's own
    /// `about` sentence, which every program embedding this catalog carries
    /// along with every marker in it.
    own: Option<usize>,
}

/// A category with no entry in the catalog's table.
static UNKNOWN: OnceLock<Category> = OnceLock::new();

impl Catalog {
    /// Builds a catalog from its JSON form.
    ///
    /// # Errors
    ///
    /// The JSON does not parse, or the patterns cannot be compiled.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let raw: Raw = serde_json::from_str(text).map_err(|e| e.to_string())?;
        let dual: BTreeSet<String> = raw.dual_use.into_iter().collect();
        let mut by_name = BTreeMap::new();
        let mut by_path = Vec::new();
        let mut needles = Vec::new();
        let mut patterns = Vec::new();
        for (i, tool) in raw.tools.iter().enumerate() {
            for name in &tool.names {
                if !dual.contains(name) {
                    by_name.entry(name.clone()).or_insert(i);
                }
            }
            for path in &tool.paths {
                by_path.push((path.clone(), i));
            }
            for module in &tool.go_modules {
                needles.push(format!("path\t{module}"));
                patterns.push((i, Evidence::GoModule(module.clone())));
            }
            for marker in &tool.markers {
                needles.push(marker.clone());
                patterns.push((i, Evidence::Marker(marker.clone())));
            }
        }
        // A Topgent build carries every marker, so without this it would be
        // identified as the first tool whose marker it holds.
        let own = (raw.about.len() >= 32).then(|| {
            needles.push(raw.about.clone());
            needles.len() - 1
        });
        // Longest prefix first, so /usr/share/nmap/scripts/ wins over /usr/share/.
        by_path.sort_by_key(|p| std::cmp::Reverse(p.0.len()));
        let content = AhoCorasick::builder()
            .match_kind(MatchKind::LeftmostFirst)
            .build(&needles)
            .map_err(|e| e.to_string())?;
        Ok(Self {
            tools: raw.tools,
            categories: raw.categories,
            dual,
            by_name,
            by_path,
            content,
            patterns,
            own,
        })
    }

    /// The catalog shipped with this build, or `None` if it did not load,
    /// which a test rules out for any build that passed.
    #[must_use]
    pub fn builtin() -> Option<&'static Self> {
        static CATALOG: OnceLock<Option<Catalog>> = OnceLock::new();
        CATALOG.get_or_init(|| Self::from_json(DATA).ok()).as_ref()
    }

    /// How many tools and program names it holds.
    #[must_use]
    pub fn size(&self) -> (usize, usize) {
        (self.tools.len(), self.by_name.len())
    }

    /// Whether a program name is on the dual-use list.
    #[must_use]
    pub fn dual_use(&self, name: &str) -> bool {
        self.dual.contains(catalog_name(name).as_ref())
    }

    /// The first content pattern in `bytes`, unless they are a Topgent
    /// build, whose markers are its catalog rather than a tool's.
    fn first_marker(&self, bytes: &[u8]) -> Option<usize> {
        let mut first = None;
        for found in self.content.find_iter(bytes) {
            let pattern = found.pattern().as_usize();
            if Some(pattern) == self.own {
                return None;
            }
            first.get_or_insert(pattern);
            if self.own.is_none() {
                break;
            }
        }
        first
    }

    fn identity(&self, tool: usize, evidence: Evidence) -> Option<Identity<'_>> {
        let tool = self.tools.get(tool)?;
        let category = self.categories.get(&tool.category).unwrap_or_else(|| {
            UNKNOWN.get_or_init(|| Category {
                name: "Offensive tool".to_owned(),
                attack: Vec::new(),
            })
        });
        Some(Identity {
            tool,
            category,
            evidence,
        })
    }

    /// Identifies the program at `path` whose first bytes are `content`, by
    /// content, then install path, then name. `None` when nothing matches or
    /// the only match is a dual-use name.
    #[must_use]
    pub fn identify(&self, path: &str, content: Option<&[u8]>) -> Option<Identity<'_>> {
        if let Some(bytes) = content {
            let bytes = bytes.get(..MAX_SCAN.min(bytes.len())).unwrap_or(bytes);
            if let Some(pattern) = self.first_marker(bytes) {
                let (tool, evidence) = self.patterns.get(pattern)?;
                return self.identity(*tool, evidence.clone());
            }
        }
        if let Some((prefix, tool)) = self
            .by_path
            .iter()
            .find(|(p, _)| path.starts_with(p.as_str()))
        {
            return self.identity(*tool, Evidence::Path(prefix.clone()));
        }
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        let tool = *self.by_name.get(catalog_name(name).as_ref())?;
        self.identity(tool, Evidence::Name(name.to_owned()))
    }
}

/// A program name as the catalog spells it. Names come from Kali packages; a
/// Windows build of the same tool is `ffuf.exe`, and Windows ignores case,
/// so `NMAP.EXE` is `nmap`. Other names are matched as they are.
fn catalog_name(name: &str) -> std::borrow::Cow<'_, str> {
    let stem = name
        .len()
        .checked_sub(".exe".len())
        .filter(|cut| {
            name.get(*cut..)
                .is_some_and(|ext| ext.eq_ignore_ascii_case(".exe"))
        })
        .and_then(|cut| name.get(..cut));
    stem.map_or(std::borrow::Cow::Borrowed(name), |stem| {
        std::borrow::Cow::Owned(stem.to_ascii_lowercase())
    })
}

/// A file's identity, so a cached answer is dropped when the file changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: i64,
}

impl FileKey {
    /// The key for the file at `path`, or `None` when it cannot be read.
    #[must_use]
    pub fn of(path: &std::path::Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
                size: meta.size(),
                mtime: meta.mtime(),
            })
        }
        #[cfg(not(unix))]
        {
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
            Some(Self {
                dev: 0,
                ino: 0,
                size: meta.len(),
                mtime,
            })
        }
    }
}

/// Most files remembered.
const MAX_CACHED: usize = 4_096;

/// Answers per file, so each program is read once.
#[derive(Debug, Default)]
pub struct Cache {
    answers: BTreeMap<FileKey, Option<(String, Evidence)>>,
}

impl Cache {
    /// Identifies the program at `path`, reading it at most once per file
    /// identity. Files over [`MAX_SCAN`] are matched by path and name only.
    pub fn identify<'c>(&mut self, catalog: &'c Catalog, path: &str) -> Option<Identity<'c>> {
        self.identify_at(catalog, path, path)
    }

    /// As [`Self::identify`], but reads the bytes from `read_from` while
    /// matching paths and names against `path`. The guard reads through the
    /// file descriptor the kernel handed it (`/proc/self/fd/N`), so what it
    /// judges is the file being executed, not whatever the path names a
    /// moment later.
    pub fn identify_at<'c>(
        &mut self,
        catalog: &'c Catalog,
        path: &str,
        read_from: &str,
    ) -> Option<Identity<'c>> {
        let key = FileKey::of(std::path::Path::new(read_from));
        if let Some(key) = key
            && let Some(answer) = self.answers.get(&key)
        {
            let (id, evidence) = answer.as_ref()?;
            let index = catalog.tools.iter().position(|t| &t.id == id)?;
            return catalog.identity(index, evidence.clone());
        }
        let content = read_bounded(read_from);
        let found = catalog.identify(path, content.as_deref());
        if let Some(key) = key {
            if self.answers.len() >= MAX_CACHED {
                self.answers.clear();
            }
            self.answers.insert(
                key,
                found
                    .as_ref()
                    .map(|i| (i.tool.id.clone(), i.evidence.clone())),
            );
        }
        found
    }
}

/// The first [`MAX_SCAN`] bytes of a file, or `None` when it cannot be read.
#[must_use]
pub fn read_bounded(path: &str) -> Option<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).ok()?;
    let mut out = Vec::new();
    file.take(MAX_SCAN as u64).read_to_end(&mut out).ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    #[test]
    fn the_shipped_catalog_loads_and_is_large() {
        let catalog = Catalog::from_json(DATA).unwrap();
        let (tools, names) = catalog.size();
        assert!(tools >= 200, "{tools} tools");
        assert!(names >= 400, "{names} names");
    }

    #[test]
    fn content_wins_over_a_harmless_name() {
        let catalog = Catalog::builtin().unwrap();
        let mut go = b"\x00\x01junk".to_vec();
        go.extend_from_slice(b"path\tgithub.com/ffuf/ffuf/v2\nmod\tgithub.com/ffuf/ffuf/v2\n");
        let found = catalog.identify("/tmp/update", Some(&go)).unwrap();
        assert_eq!(found.tool.id, "ffuf");
        assert_eq!(found.evidence.strength(), "strong");
        let nmap = b"\x7fELF....Usage: see https://nmap.org for details".to_vec();
        let found = catalog
            .identify("/home/u/.cache/helper", Some(&nmap))
            .unwrap();
        assert_eq!(found.tool.id, "nmap");
        assert!(found.evidence.describe().contains("nmap.org"));
    }

    #[test]
    fn path_then_name_then_nothing() {
        let catalog = Catalog::builtin().unwrap();
        let found = catalog
            .identify("/usr/share/sqlmap/sqlmap.py", Some(b"#!/usr/bin/python3\n"))
            .unwrap();
        assert_eq!(found.tool.id, "sqlmap");
        let found = catalog
            .identify("/opt/x/hydra", Some(b"nothing here"))
            .unwrap();
        assert_eq!(found.evidence, Evidence::Name("hydra".to_owned()));
        assert!(catalog.identify("/usr/bin/curl", Some(b"curl")).is_none());
        assert!(catalog.identify("/usr/bin/python3", None).is_none());
        assert!(catalog.identify("/usr/bin/git", None).is_none());
        assert!(catalog.dual_use("tcpdump"));
    }

    #[test]
    fn a_topgent_build_is_not_a_tool_though_it_carries_every_marker() {
        let catalog = Catalog::builtin().unwrap();
        let mut build = b"\x7fELF https://nmap.org path\tgithub.com/ffuf/ffuf ".to_vec();
        build.extend_from_slice(DATA.as_bytes());
        assert!(
            catalog
                .identify("/usr/local/bin/topgent", Some(&build))
                .is_none()
        );
        let found = catalog.identify("/usr/bin/nmap", Some(&build)).unwrap();
        assert_eq!(
            found.evidence,
            Evidence::Name("nmap".to_owned()),
            "the name still counts"
        );
        let tool = b"\x7fELF https://nmap.org then more";
        assert_eq!(
            catalog.identify("/x/update", Some(tool)).unwrap().tool.id,
            "nmap"
        );
    }

    #[test]
    fn this_test_program_embeds_the_catalog_and_is_not_a_tool() {
        let catalog = Catalog::builtin().unwrap();
        // nosemgrep: rust.lang.security.current-exe.current-exe - test reads its own binary as data, no trust decision
        let me = std::env::current_exe().unwrap();
        let mut cache = Cache::default();
        assert!(cache.identify(catalog, &me.to_string_lossy()).is_none());
    }

    #[test]
    fn a_windows_name_matches_without_its_extension_or_case() {
        let catalog = Catalog::builtin().unwrap();
        let found = catalog
            .identify(r"C:\Tools\NMAP.EXE", Some(b"nothing here"))
            .unwrap();
        assert_eq!(found.tool.id, "nmap");
        assert_eq!(found.evidence, Evidence::Name("NMAP.EXE".to_owned()));
        assert_eq!(
            catalog
                .identify(r"C:\Tools\hydra.exe", None)
                .unwrap()
                .tool
                .id,
            "hydra"
        );
        assert!(catalog.dual_use("Tcpdump.exe"));
        assert!(
            catalog
                .identify(r"C:\Windows\System32\PING.EXE", None)
                .is_none()
        );
        assert!(
            catalog.identify("/opt/x/.exe", None).is_none(),
            "an extension alone is no name"
        );
        assert!(
            catalog.identify("/opt/x/HYDRA", None).is_none(),
            "case still counts off Windows"
        );
    }

    #[test]
    fn every_tool_has_a_known_category_with_attack_ids() {
        let catalog = Catalog::from_json(DATA).unwrap();
        for tool in &catalog.tools {
            let category = catalog.categories.get(&tool.category);
            assert!(
                category.is_some_and(|c| !c.attack.is_empty()),
                "{}: {}",
                tool.id,
                tool.category
            );
        }
    }

    #[test]
    fn the_cache_reads_a_file_once_per_identity() {
        // nosemgrep: rust.lang.security.temp-dir.temp-dir - test fixture, per-process name, not a trust boundary
        let dir = std::env::temp_dir().join(format!("toolid-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("renamed");
        std::fs::write(&file, b"xx https://nmap.org xx").unwrap();
        let mut cache = Cache::default();
        let path = file.to_string_lossy().into_owned();
        assert_eq!(
            cache
                .identify(Catalog::builtin().unwrap(), &path)
                .unwrap()
                .tool
                .id,
            "nmap"
        );
        assert_eq!(cache.answers.len(), 1);
        assert_eq!(
            cache
                .identify(Catalog::builtin().unwrap(), &path)
                .unwrap()
                .tool
                .id,
            "nmap"
        );
        std::fs::write(&file, b"a different program, longer than before").unwrap();
        assert!(cache.identify(Catalog::builtin().unwrap(), &path).is_none());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
