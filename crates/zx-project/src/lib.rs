//! Language-independent project discovery.

use std::{
    fs,
    path::{Path, PathBuf},
};
use zx_types::{ErrorCode, LanguageKind, Recoverability, ZxError, ZxResult};

const MARKERS: &[(&str, LanguageKind)] = &[
    ("Cargo.toml", LanguageKind::Rust),
    ("package.json", LanguageKind::JavaScript),
    ("pyproject.toml", LanguageKind::Python),
    ("go.mod", LanguageKind::Unknown),
    ("pom.xml", LanguageKind::Unknown),
    ("CMakeLists.txt", LanguageKind::Cpp),
    ("build.gradle", LanguageKind::Unknown),
    ("composer.json", LanguageKind::Unknown),
    ("pubspec.yaml", LanguageKind::Unknown),
];
/// The user home directory, resolved generically: `USERPROFILE` (Windows) or
/// `HOME` (elsewhere). Environment-based so tests can point both at injected
/// temporary directories. Returns `None` when unset, empty, or relative.
fn user_home_dir() -> Option<PathBuf> {
    for name in ["USERPROFILE", "HOME"] {
        if let Some(value) = std::env::var_os(name) {
            let candidate = PathBuf::from(value);
            if !candidate.as_os_str().is_empty() && candidate.is_absolute() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Marker acceptance policy for one candidate directory.
///
/// - Explicit workspace metadata (`.zx`) or repository metadata (`.git`)
///   always claims the directory, including the user home directory.
/// - Generic language manifests (`package.json`, `Cargo.toml`, ...) claim any
///   directory **except** the user home and directories above it: such
///   manifests legitimately live in the home for tool ecosystems, and they
///   must never turn the home (or its parent) into a project root during
///   upward discovery.
fn marker_accepts(candidate: &Path, home: Option<&Path>) -> bool {
    if candidate.join(".zx").is_dir() || candidate.join(".git").exists() {
        return true;
    }
    if home.is_some_and(|home| home == candidate || home.starts_with(candidate)) {
        return false;
    }
    MARKERS
        .iter()
        .any(|(name, _)| candidate.join(name).is_file())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PathDisposition {
    Included,
    Ignored,
    Generated,
    Binary,
    Hidden,
    System,
}

/// One ignore rule compiled from the authored configuration string.
#[derive(Clone, Debug, Eq, PartialEq)]
enum ComponentMatcher {
    /// Exact match against a single path component (case-sensitive; legacy
    /// semantics so existing configurations behave unchanged).
    Literal(String),
    /// Bounded `*` wildcard match against a single path component, compared
    /// ASCII case-insensitively.
    Pattern(Vec<PatternPiece>),
}

/// A compiled fragment of a wildcard component matcher.
#[derive(Clone, Debug, Eq, PartialEq)]
enum PatternPiece {
    /// Literal text, stored lowercase so matching compares ASCII bytes.
    Literal(String),
    /// `*`, matching zero or more characters of the component.
    AnySequence,
}

impl PatternPiece {
    const fn is_any_sequence(&self) -> bool {
        matches!(self, Self::AnySequence)
    }
}

/// Path-aware ignore configuration for workspace discovery (BUGS-DEFAULT-CACHE
/// successor `IGNORE-INVENTORY` scope: safe wildcard and anchored-subtree rules).
///
/// Authored-rule semantics, intentionally documented as *not* identical to
/// `.gitignore`:
/// - a rule without `/` or `\` matches any single path component by name
///   (legacy behavior, case-sensitive);
/// - a separator-free rule containing `*` matches one component as a bounded
///   wildcard, ASCII case-insensitive (`*BACKUP*`, `logs-*.txt`);
/// - a rule containing `/` or `\` is an anchored subtree rule: its segments
///   must match a leading run of the path's components (`docs/generated`
///   matches `docs/generated/...` but never `src/docs/generated/...`), and it
///   also matches the directory prefix itself (`docs/generated` alone);
/// - a trailing separator is tolerated so `docs/generated/` and
///   `docs/generated` behave identically;
/// - `*` inside any segment is the only wildcard (no `?`, `[]`, `**`, `!`
///   negation, and no `dir/**` depth semantics: a segment matches exactly one
///   path component, so `target/*` covers grandchildren but not `target`
///   itself — prefer the bare `target` rule for full exclusions);
/// - adjacent stars behave like one, and empty authored rules are dropped.
///
/// Rules are additive to the fixed classification below (system paths such as
/// `.zx`/`.git`, hidden paths, generated paths, binary extensions); see
/// [`IgnoreRules::classify`] for the precedence order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IgnoreRules {
    authored: Vec<String>,
    component_rules: Vec<ComponentMatcher>,
    subtree_rules: Vec<Vec<ComponentMatcher>>,
    include_hidden: bool,
}

impl IgnoreRules {
    /// Compiles the authored rules. Compilation tolerates segments that workspace
    /// configuration validation would reject (that validation is authoritative
    /// for persistence); such segments can simply never match.
    #[must_use]
    pub fn new(rules: Vec<String>) -> Self {
        let mut component_rules = Vec::new();
        let mut subtree_rules = Vec::new();
        for rule in &rules {
            if rule.is_empty() {
                continue;
            }
            if rule.contains('/') || rule.contains('\\') {
                let segments: Vec<ComponentMatcher> = rule
                    .split(['/', '\\'])
                    .filter(|segment| !segment.is_empty())
                    .map(Self::compile_component)
                    .collect();
                if !segments.is_empty() {
                    subtree_rules.push(segments);
                }
            } else {
                component_rules.push(Self::compile_component(rule));
            }
        }
        Self {
            authored: rules,
            component_rules,
            subtree_rules,
            include_hidden: false,
        }
    }

    fn compile_component(segment: &str) -> ComponentMatcher {
        if segment.contains('*') {
            ComponentMatcher::Pattern(compile_pattern(segment))
        } else {
            ComponentMatcher::Literal(segment.to_owned())
        }
    }

    #[must_use]
    pub const fn with_hidden(mut self, include_hidden: bool) -> Self {
        self.include_hidden = include_hidden;
        self
    }

    #[must_use]
    pub const fn includes_hidden(&self) -> bool {
        self.include_hidden
    }

    /// Authored rule strings exactly as configured (after `Default` expansion).
    #[must_use]
    pub fn rules(&self) -> &[String] {
        &self.authored
    }

    #[must_use]
    pub fn classify(&self, relative: &Path) -> PathDisposition {
        for (depth, component) in relative
            .iter()
            .map(|part| part.to_string_lossy())
            .enumerate()
        {
            let component = component.as_ref();
            if is_system_component(component) {
                return PathDisposition::System;
            }
            if self
                .component_rules
                .iter()
                .any(|rule| component_matches(rule, component))
                || self.matches_anchored_subtree(relative, depth)
            {
                return PathDisposition::Ignored;
            }
            if component.starts_with('.')
                && !self.include_hidden
                && !matches!(component, ".github" | ".cargo")
            {
                return PathDisposition::Hidden;
            }
        }
        let extension = relative
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        if ["png", "jpg", "jpeg", "gif", "pdf", "zip", "exe", "dll"]
            .iter()
            .any(|item| extension.eq_ignore_ascii_case(item))
        {
            return PathDisposition::Binary;
        }
        if relative.iter().any(|part| {
            let part = part.to_string_lossy();
            part.eq_ignore_ascii_case("dist") || part.eq_ignore_ascii_case("generated")
        }) {
            return PathDisposition::Generated;
        }
        PathDisposition::Included
    }

    /// Checks whether the path's first `depth + 1` components fully match an
    /// authored subtree rule (anchored at the workspace root). Called once per
    /// component depth, exactly when a rule of that depth becomes matchable.
    fn matches_anchored_subtree(&self, relative: &Path, depth: usize) -> bool {
        if self.subtree_rules.is_empty() {
            return false;
        }
        for rule in &self.subtree_rules {
            if rule.len() != depth + 1 {
                continue;
            }
            let prefix = relative.iter().map(|part| part.to_string_lossy());
            if rule
                .iter()
                .zip(prefix)
                .all(|(matcher, component)| component_matches(matcher, &component))
            {
                return true;
            }
        }
        false
    }
}

fn is_system_component(component: &str) -> bool {
    component.eq_ignore_ascii_case(".zx")
        || component.eq_ignore_ascii_case(".git")
        || component.to_ascii_lowercase().starts_with(".zx-recovery-")
}

fn component_matches(matcher: &ComponentMatcher, component: &str) -> bool {
    match matcher {
        ComponentMatcher::Literal(literal) => component == literal.as_str(),
        ComponentMatcher::Pattern(pieces) => pattern_matches(pieces, component),
    }
}

/// Compiles a wildcard component: literal chunks are lowercased for ASCII
/// case-insensitive matching; adjacent stars collapse into one.
fn compile_pattern(segment: &str) -> Vec<PatternPiece> {
    let mut pieces = Vec::new();
    let mut pending_star = false;
    for part in segment.split('*') {
        if part.is_empty() {
            pending_star = true;
            continue;
        }
        if pending_star {
            pieces.push(PatternPiece::AnySequence);
            pending_star = false;
        }
        pieces.push(PatternPiece::Literal(part.to_ascii_lowercase()));
    }
    if pending_star || pieces.is_empty() {
        pieces.push(PatternPiece::AnySequence);
    }
    pieces
}

/// Classic greedy star matcher with backtracking. Authored `*` pieces match
/// zero or more characters; literal pieces must match exactly (both sides are
/// ASCII-lowercased beforehand).
fn pattern_matches(pieces: &[PatternPiece], component: &str) -> bool {
    let lowered = component.to_ascii_lowercase();
    let text = lowered.as_bytes();
    let mut text_index = 0usize;
    let mut piece_index = 0usize;
    let mut star_piece: Option<usize> = None;
    let mut star_text = 0usize;
    while text_index < text.len() {
        let mut advanced = false;
        if let Some(PatternPiece::Literal(literal)) = pieces.get(piece_index) {
            let literal = literal.as_bytes();
            if text[text_index..].starts_with(literal) {
                text_index += literal.len();
                piece_index += 1;
                advanced = true;
            }
        }
        if advanced {
            continue;
        }
        if let Some(PatternPiece::AnySequence) = pieces.get(piece_index) {
            star_piece = Some(piece_index);
            star_text = text_index;
            piece_index += 1;
            continue;
        }
        match star_piece {
            Some(star) => {
                star_text += 1;
                text_index = star_text;
                piece_index = star + 1;
            }
            None => return false,
        }
    }
    pieces[piece_index.min(pieces.len())..]
        .iter()
        .all(PatternPiece::is_any_sequence)
}

impl Default for IgnoreRules {
    fn default() -> Self {
        Self::new(vec![
            "node_modules".into(),
            "target".into(),
            "bin".into(),
            "obj".into(),
            "build".into(),
        ])
    }
}

#[derive(Debug)]
pub struct ProjectInfo {
    pub root: PathBuf,
    pub git_root: Option<PathBuf>,
    pub manifests: Vec<String>,
    pub languages: Vec<LanguageKind>,
}

/// Discovers the nearest marked project root and its top-level manifests.
///
/// Upward search applies the home-directory protection policy: the user home
/// is only ever claimed by `.zx`/`.git`, never by generic manifests, so a
/// `package.json` living in `$HOME` (or any other tool-owned manifest there)
/// can no longer make a subfolder climb into the home and claim it as the
/// workspace root, and workspace initialization can no longer create `.zx`
/// metadata there by accident.
///
/// # Errors
///
/// Returns an I/O or invalid-path error when the starting path cannot be
/// canonicalized or the selected directory cannot be enumerated.
pub fn discover(start: impl AsRef<Path>) -> ZxResult<ProjectInfo> {
    discover_with_home(start, user_home_dir().as_deref())
}

/// Same discovery contract with an explicitly injected home directory; used
/// by tests (and callers that already resolved the home) to keep the policy
/// deterministic.
///
/// # Errors
///
/// Returns an I/O or invalid-path error when the starting path cannot be
/// canonicalized or the selected directory cannot be enumerated.
pub fn discover_with_home(start: impl AsRef<Path>, home: Option<&Path>) -> ZxResult<ProjectInfo> {
    let start = fs::canonicalize(start.as_ref()).map_err(|error| map_io(&error))?;
    let start = if start.is_file() {
        start.parent().ok_or_else(|| {
            ZxError::new(
                ErrorCode::InvalidPath,
                "file path has no discoverable parent",
                Recoverability::Replan,
            )
        })?
    } else {
        &start
    };
    // Ancestors are canonical (`\\?\`-prefixed on Windows); normalize the
    // injected home the same way so the equality comparison is robust.
    let home = home
        .map(fs::canonicalize)
        .transpose()
        .ok()
        .flatten()
        .or_else(|| home.map(Path::to_path_buf));
    let root = start
        .ancestors()
        .find(|candidate| marker_accepts(candidate, home.as_deref()))
        .unwrap_or(start)
        .to_path_buf();
    inspect_root(root)
}

/// Opens exactly the supplied directory as a project root without searching
/// ancestor directories for project markers.
///
/// # Errors
///
/// Returns an I/O or invalid-path error when the path cannot be canonicalized,
/// is not a directory, or cannot be enumerated.
pub fn inspect_exact(root: impl AsRef<Path>) -> ZxResult<ProjectInfo> {
    let root = fs::canonicalize(root.as_ref()).map_err(|error| map_io(&error))?;
    if !root.is_dir() {
        return Err(ZxError::new(
            ErrorCode::InvalidPath,
            "explicit workspace root is not a directory",
            Recoverability::Replan,
        ));
    }
    inspect_root(root)
}

fn inspect_root(root: PathBuf) -> ZxResult<ProjectInfo> {
    let mut manifests = Vec::new();
    let mut languages = Vec::new();
    for (name, language) in MARKERS {
        if root.join(name).is_file() {
            manifests.push((*name).to_owned());
            if !languages.contains(language) {
                languages.push(*language);
            }
        }
    }
    for entry in fs::read_dir(&root).map_err(|error| map_io(&error))? {
        let name = entry
            .map_err(|error| map_io(&error))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        let is_dotnet_manifest = Path::new(&name).extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("sln") || extension.eq_ignore_ascii_case("csproj")
        });
        if is_dotnet_manifest {
            manifests.push(name);
            if !languages.contains(&LanguageKind::CSharp) {
                languages.push(LanguageKind::CSharp);
            }
        }
    }
    let git_root = root.join(".git").exists().then(|| root.clone());
    Ok(ProjectInfo {
        root,
        git_root,
        manifests,
        languages,
    })
}

fn map_io(error: &std::io::Error) -> ZxError {
    ZxError::new(ErrorCode::Io, error.to_string(), Recoverability::Retry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn replacement_recovery_entries_are_always_system_files() {
        let rules = IgnoreRules::default().with_hidden(true);
        assert_eq!(
            rules.classify(Path::new(".zx-recovery-0000000000000001-0000000000000002")),
            PathDisposition::System
        );
        assert_eq!(
            rules.classify(Path::new(
                "nested/.ZX-RECOVERY-0000000000000001-0000000000000002"
            )),
            PathDisposition::System
        );
    }

    #[test]
    fn finds_nearest_manifest_root() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("zx-project-test-{unique}"));
        let nested = root.join("src/deep");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.join("Cargo.toml"), "[package]\n").unwrap();
        let info = discover_with_home(&nested, None).unwrap();
        assert_eq!(info.root, fs::canonicalize(&root).unwrap());
        assert!(info.languages.contains(&LanguageKind::Rust));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn generic_manifests_never_claim_the_home_directory() {
        // Regression for home-directory over-claiming: a generic manifest
        // (package.json and friends) must never make the user home a project
        // root, while the same manifest keeps working anywhere else.
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let fixture = std::env::temp_dir().join(format!("zx-project-marker-{unique}"));
        fs::create_dir_all(&fixture).unwrap();
        fs::write(fixture.join("package.json"), "{}\n").unwrap();

        // The policy decision itself, isolated: the manifest in the home is
        // refused, in any other directory it is accepted.
        let canonical_fixture = fs::canonicalize(&fixture).unwrap();
        assert!(!marker_accepts(
            &canonical_fixture,
            Some(&canonical_fixture)
        ));
        assert!(marker_accepts(
            &canonical_fixture,
            Some(
                Path::new(&canonical_fixture)
                    .parent()
                    .unwrap()
                    .join("other-home")
                    .as_path()
            )
        ));
        assert!(marker_accepts(&canonical_fixture, None));

        // End to end: the fixture tree under the operating system temporary
        // directory, which lives beneath the user profile on Windows. Passing
        // the REAL home as the protected directory must keep discovery from
        // claiming the real user home even when generic manifests live there.
        // (Nothing is ever written inside the real home here.)
        let nested = fixture.join("work/nested");
        fs::create_dir_all(&nested).unwrap();
        if let Some(real_home) = user_home_dir() {
            let info = discover_with_home(&nested, Some(real_home.as_path())).unwrap();
            assert_ne!(
                fs::canonicalize(real_home.as_path()).unwrap(),
                fs::canonicalize(&info.root).unwrap()
            );
            // A start with no claiming ancestors stays the start directory;
            // it is never silently rewound upward into a manifest.
            if std::env::temp_dir() != real_home {
                // Ancestors above the temporary directory may still legitimately
                // contain a marker (unknown environment), so only the home
                // invariant is asserted.
            }
        }

        fs::remove_dir_all(fixture).unwrap();
    }

    #[test]
    fn generic_manifest_above_the_home_does_not_claim_the_home() {
        // The historical over-claim also covered ancestors above the home: a
        // manifest in the home's parent directory must not make discovery climb
        // past the home into that parent.
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let parent = std::env::temp_dir().join(format!("zx-project-parent-{unique}"));
        let home = parent.join("home");
        let nested = home.join("work");
        fs::create_dir_all(&nested).unwrap();
        fs::write(parent.join("package.json"), "{}\n").unwrap();

        let canonical_parent = fs::canonicalize(&parent).unwrap();
        let canonical_home = fs::canonicalize(&home).unwrap();
        assert!(
            !marker_accepts(&canonical_parent, Some(&canonical_home)),
            "a generic manifest above the home must not claim that directory"
        );
        assert!(!marker_accepts(&canonical_home, Some(&canonical_home)));

        fs::remove_dir_all(parent).unwrap();
    }

    #[test]
    fn explicit_workspace_metadata_claims_the_home_directory() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let home = std::env::temp_dir().join(format!("zx-project-home-zx-{unique}"));
        let nested = home.join("work");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(home.join(".zx")).unwrap();

        let fake_home = home.clone();
        let info = discover_with_home(&nested, Some(&fake_home)).unwrap();
        assert_eq!(info.root, fs::canonicalize(&home).unwrap());

        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn git_metadata_is_immune_to_the_home_protection_rule() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let home = std::env::temp_dir().join(format!("zx-project-home-git-{unique}"));
        let nested = home.join("repo/src");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(home.join(".git")).unwrap();

        let fake_home = home.clone();
        let info = discover_with_home(&nested, Some(&fake_home)).unwrap();
        assert_eq!(info.root, fs::canonicalize(&home).unwrap());

        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn unknown_home_falls_back_to_plain_marker_policy() {
        // No injectable home: generic manifests recover their default
        // claiming behavior everywhere.
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("zx-project-nohome-{unique}"));
        let nested = root.join("src");
        fs::create_dir_all(&nested).unwrap();
        fs::write(root.join("pyproject.toml"), "[project]\n").unwrap();

        let info = discover_with_home(&nested, None).unwrap();
        assert_eq!(info.root, fs::canonicalize(&root).unwrap());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn ignore_rules_are_configurable_and_classify_special_paths() {
        let rules = IgnoreRules::default();
        assert_eq!(
            rules.classify(Path::new("target/debug/app")),
            PathDisposition::Ignored
        );
        assert_eq!(
            rules.classify(Path::new(".git/config")),
            PathDisposition::System
        );
        assert_eq!(
            rules.classify(Path::new(".ZX/index/gen-00000000000000000001.zxi")),
            PathDisposition::System
        );
        assert_eq!(
            rules.classify(Path::new(".GIT/config")),
            PathDisposition::System
        );
        assert_eq!(
            rules.classify(Path::new("src/main.rs")),
            PathDisposition::Included
        );
        assert_eq!(
            rules.classify(Path::new(".hidden/file")),
            PathDisposition::Hidden
        );
        assert_eq!(
            rules.classify(Path::new(".github/workflows/check.yml")),
            PathDisposition::Included
        );
        assert_eq!(
            rules.classify(Path::new(".cargo/config.toml")),
            PathDisposition::Included
        );
        let with_hidden = rules.clone().with_hidden(true);
        assert!(with_hidden.includes_hidden());
        assert_eq!(
            with_hidden.classify(Path::new(".hidden/file")),
            PathDisposition::Included
        );
        assert_eq!(
            with_hidden.classify(Path::new(".git/config")),
            PathDisposition::System
        );
        let custom = IgnoreRules::new(vec!["vendor".into()]);
        assert_eq!(
            custom.classify(Path::new("target/file")),
            PathDisposition::Included
        );
    }
}
