//! Multi-ecosystem dependency extraction and local OSV-style advisory matching.

use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Package {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub manifest: PathBuf,
    pub direct: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReachabilityStatus {
    Reachable,
    NotProvenReachable,
    Unknown,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ReachabilityGraph {
    pub entry_points: BTreeSet<String>,
    pub edges: BTreeMap<String, BTreeSet<String>>,
    pub complete_for_scope: bool,
}

impl ReachabilityGraph {
    pub fn add_entry_point(&mut self, symbol: impl AsRef<str>) {
        self.entry_points.insert(normalize_symbol(symbol.as_ref()));
    }

    pub fn add_edge(&mut self, from: impl AsRef<str>, to: impl AsRef<str>) {
        self.edges
            .entry(normalize_symbol(from.as_ref()))
            .or_default()
            .insert(normalize_symbol(to.as_ref()));
    }

    #[must_use]
    pub fn path_to_any(&self, targets: &BTreeSet<String>) -> Option<Vec<String>> {
        if targets.is_empty() {
            return None;
        }
        let normalized_targets = targets
            .iter()
            .map(|target| normalize_symbol(target))
            .collect::<BTreeSet<_>>();
        let mut queue = VecDeque::new();
        let mut parent = BTreeMap::<String, String>::new();
        let mut seen = BTreeSet::new();
        for entry in &self.entry_points {
            let entry = normalize_symbol(entry);
            if normalized_targets.contains(&entry) {
                return Some(vec![entry]);
            }
            if seen.insert(entry.clone()) {
                queue.push_back(entry);
            }
        }
        while let Some(node) = queue.pop_front() {
            let Some(nexts) = self.edges.get(&node) else {
                continue;
            };
            for next in nexts {
                let next = normalize_symbol(next);
                if !seen.insert(next.clone()) {
                    continue;
                }
                parent.insert(next.clone(), node.clone());
                if normalized_targets.contains(&next) {
                    let mut path = vec![next.clone()];
                    let mut current = next;
                    while let Some(previous) = parent.get(&current) {
                        path.push(previous.clone());
                        current = previous.clone();
                    }
                    path.reverse();
                    return Some(path);
                }
                queue.push_back(next);
            }
        }
        None
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AdvisoryMatch {
    pub advisory_id: String,
    pub package: Package,
    pub affected_symbols: BTreeSet<String>,
    pub reachability: ReachabilityStatus,
    pub call_path: Vec<String>,
    pub attacker_reachable: bool,
    pub confidence: ReachabilityConfidence,
}

impl AdvisoryMatch {
    #[must_use]
    pub fn reachable(&self) -> bool {
        self.reachability == ReachabilityStatus::Reachable
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReachabilityConfidence {
    Exact,
    High,
    Medium,
    Unknown,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScaReport {
    pub packages: Vec<Package>,
    pub advisory_matches: Vec<AdvisoryMatch>,
}

#[must_use]
pub fn parse_manifest(path: &Path, text: &str) -> Vec<Package> {
    let name = path
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    match name.as_str() {
        "cargo.lock" => parse_cargo_lock(path, text),
        "package-lock.json" => parse_package_lock(path, text),
        "go.mod" => parse_go_mod(path, text),
        "composer.lock" => parse_composer_lock(path, text),
        "gemfile.lock" => parse_gemfile_lock(path, text),
        "mix.lock" => parse_mix_lock(path, text),
        "pom.xml" => parse_pom(path, text),
        "pipfile.lock" => parse_pipfile_lock(path, text),
        "poetry.lock" => parse_poetry_lock(path, text),
        "pnpm-lock.yaml" => parse_pnpm_lock(path, text),
        "yarn.lock" => parse_yarn_lock(path, text),
        "package.resolved" => parse_swift_package_resolved(path, text),
        "gradle.lockfile" => parse_gradle_lock(path, text),
        "cabal.project.freeze" => parse_cabal_freeze(path, text),
        _ if name.ends_with(".csproj")
            || name.ends_with(".fsproj")
            || name.ends_with(".vbproj") =>
        {
            parse_dotnet_project(path, text)
        }
        _ if name.starts_with("requirements")
            && Path::new(&name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("txt")) =>
        {
            parse_requirements(path, text)
        }
        _ => Vec::new(),
    }
}

#[must_use]
pub fn match_osv_json(
    packages: &[Package],
    text: &str,
    reachability: &ReachabilityGraph,
) -> Vec<AdvisoryMatch> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let advisories: Vec<&serde_json::Value> = match &root {
        serde_json::Value::Array(items) => items.iter().collect(),
        serde_json::Value::Object(map) if map.contains_key("vulns") => map["vulns"]
            .as_array()
            .map_or_else(Vec::new, |items| items.iter().collect()),
        _ => vec![&root],
    };
    let mut out = Vec::new();
    for advisory in advisories {
        let id = advisory
            .get("id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown")
            .to_owned();
        for affected in advisory
            .get("affected")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            let package = &affected["package"];
            let ecosystem = package
                .get("ecosystem")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let name = package
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let affected_symbols = extract_affected_symbols(affected);
            for installed in packages.iter().filter(|p| {
                eq_ecosystem(&p.ecosystem, ecosystem) && p.name.eq_ignore_ascii_case(name)
            }) {
                let version_match = affected_version(affected, &installed.version);
                if version_match == AffectedVersion::NotAffected {
                    continue;
                }
                let (status, call_path, confidence) =
                    if version_match == AffectedVersion::Unknown || affected_symbols.is_empty() {
                        (
                            ReachabilityStatus::Unknown,
                            Vec::new(),
                            ReachabilityConfidence::Unknown,
                        )
                    } else if let Some(path) = reachability.path_to_any(&affected_symbols) {
                        (
                            ReachabilityStatus::Reachable,
                            path,
                            ReachabilityConfidence::High,
                        )
                    } else if reachability.complete_for_scope {
                        (
                            ReachabilityStatus::NotProvenReachable,
                            Vec::new(),
                            ReachabilityConfidence::Medium,
                        )
                    } else {
                        (
                            ReachabilityStatus::Unknown,
                            Vec::new(),
                            ReachabilityConfidence::Unknown,
                        )
                    };
                out.push(AdvisoryMatch {
                    advisory_id: id.clone(),
                    package: installed.clone(),
                    affected_symbols: affected_symbols.clone(),
                    reachability: status,
                    call_path,
                    attacker_reachable: false,
                    confidence,
                });
            }
        }
    }
    out
}

fn extract_affected_symbols(affected: &serde_json::Value) -> BTreeSet<String> {
    let mut symbols = BTreeSet::new();
    for key in [
        "symbols",
        "functions",
        "affected_symbols",
        "affected_functions",
    ] {
        collect_string_array(affected.get(key), &mut symbols);
    }
    if let Some(ecosystem_specific) = affected.get("ecosystem_specific") {
        for key in [
            "symbols",
            "functions",
            "affected_symbols",
            "affected_functions",
        ] {
            collect_string_array(ecosystem_specific.get(key), &mut symbols);
        }
        if let Some(imports) = ecosystem_specific.get("imports").and_then(|v| v.as_array()) {
            for import in imports {
                collect_string_array(import.get("symbols"), &mut symbols);
            }
        }
    }
    if let Some(database_specific) = affected.get("database_specific") {
        for key in [
            "symbols",
            "functions",
            "affected_symbols",
            "affected_functions",
        ] {
            collect_string_array(database_specific.get(key), &mut symbols);
        }
    }
    symbols
        .into_iter()
        .map(|symbol| normalize_symbol(&symbol))
        .collect()
}

fn collect_string_array(value: Option<&serde_json::Value>, out: &mut BTreeSet<String>) {
    for item in value.and_then(|v| v.as_array()).into_iter().flatten() {
        if let Some(symbol) = item.as_str() {
            let symbol = symbol.trim();
            if !symbol.is_empty() {
                out.insert(symbol.to_owned());
            }
        }
    }
}

fn normalize_symbol(value: &str) -> String {
    value
        .trim()
        .replace("::", ".")
        .replace("->", ".")
        .replace('/', ".")
        .to_ascii_lowercase()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AffectedVersion {
    Affected,
    NotAffected,
    Unknown,
}

fn affected_version(affected: &serde_json::Value, version: &str) -> AffectedVersion {
    let versions = affected.get("versions").and_then(|value| value.as_array());
    if versions.is_some_and(|items| items.iter().any(|item| item.as_str() == Some(version))) {
        return AffectedVersion::Affected;
    }

    let ranges = affected.get("ranges").and_then(|value| value.as_array());
    let mut saw_unknown = false;
    let mut saw_supported = false;
    for range in ranges.into_iter().flatten() {
        if range.get("type").and_then(|value| value.as_str()) != Some("SEMVER") {
            saw_unknown = true;
            continue;
        }
        saw_supported = true;
        match semver_range_contains(range, version) {
            Some(true) => return AffectedVersion::Affected,
            Some(false) => {}
            None => saw_unknown = true,
        }
    }

    if saw_unknown {
        AffectedVersion::Unknown
    } else if saw_supported || versions.is_some() {
        AffectedVersion::NotAffected
    } else {
        // An advisory entry without a supported exact/range version expression
        // is insufficient to prove that the installed version is unaffected.
        AffectedVersion::Unknown
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SemVer {
    major: u64,
    minor: u64,
    patch: u64,
    prerelease: Vec<SemVerIdentifier>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum SemVerIdentifier {
    Numeric(u64),
    Text(String),
}

fn semver_range_contains(range: &serde_json::Value, version: &str) -> Option<bool> {
    let version = parse_semver(version)?;
    let events = range.get("events")?.as_array()?;
    let mut active = false;
    for event in events {
        if let Some(introduced) = event.get("introduced").and_then(|value| value.as_str())
            && (introduced == "0"
                || semver_cmp(&version, &parse_semver(introduced)?) != Ordering::Less)
        {
            active = true;
        }
        if let Some(fixed) = event.get("fixed").and_then(|value| value.as_str())
            && semver_cmp(&version, &parse_semver(fixed)?) != Ordering::Less
        {
            active = false;
        }
        if let Some(last) = event.get("last_affected").and_then(|value| value.as_str())
            && semver_cmp(&version, &parse_semver(last)?) == Ordering::Greater
        {
            active = false;
        }
        if let Some(limit) = event.get("limit").and_then(|value| value.as_str())
            && semver_cmp(&version, &parse_semver(limit)?) != Ordering::Less
        {
            active = false;
        }
    }
    Some(active)
}

fn parse_semver(value: &str) -> Option<SemVer> {
    let value = value.trim().strip_prefix('v').unwrap_or(value.trim());
    let value = value.split_once('+').map_or(value, |(core, _)| core);
    let (core, prerelease) = value
        .split_once('-')
        .map_or((value, None), |(core, prerelease)| (core, Some(prerelease)));
    let mut core_parts = core.split('.');
    let major = parse_semver_number(core_parts.next()?)?;
    let minor = parse_semver_number(core_parts.next()?)?;
    let patch = parse_semver_number(core_parts.next()?)?;
    if core_parts.next().is_some() {
        return None;
    }
    let prerelease = if let Some(value) = prerelease {
        if value.is_empty() {
            return None;
        }
        value
            .split('.')
            .map(|part| {
                if part.is_empty()
                    || !part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                {
                    return None;
                }
                if part.bytes().all(|byte| byte.is_ascii_digit()) {
                    parse_semver_number(part).map(SemVerIdentifier::Numeric)
                } else {
                    Some(SemVerIdentifier::Text(part.to_owned()))
                }
            })
            .collect::<Option<Vec<_>>>()?
    } else {
        Vec::new()
    };
    Some(SemVer {
        major,
        minor,
        patch,
        prerelease,
    })
}

fn parse_semver_number(value: &str) -> Option<u64> {
    if value.is_empty() || (value.len() > 1 && value.starts_with('0')) {
        return None;
    }
    value.parse().ok()
}

fn semver_cmp(left: &SemVer, right: &SemVer) -> Ordering {
    let core = (left.major, left.minor, left.patch).cmp(&(right.major, right.minor, right.patch));
    if core != Ordering::Equal {
        return core;
    }
    match (left.prerelease.is_empty(), right.prerelease.is_empty()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Greater,
        (false, true) => Ordering::Less,
        (false, false) => compare_prerelease(&left.prerelease, &right.prerelease),
    }
}

fn compare_prerelease(left: &[SemVerIdentifier], right: &[SemVerIdentifier]) -> Ordering {
    for (left, right) in left.iter().zip(right) {
        let ordering = match (left, right) {
            (SemVerIdentifier::Numeric(left), SemVerIdentifier::Numeric(right)) => left.cmp(right),
            (SemVerIdentifier::Numeric(_), SemVerIdentifier::Text(_)) => Ordering::Less,
            (SemVerIdentifier::Text(_), SemVerIdentifier::Numeric(_)) => Ordering::Greater,
            (SemVerIdentifier::Text(left), SemVerIdentifier::Text(right)) => left.cmp(right),
        };
        if ordering != Ordering::Equal {
            return ordering;
        }
    }
    left.len().cmp(&right.len())
}

fn eq_ecosystem(left: &str, right: &str) -> bool {
    left.eq_ignore_ascii_case(right)
        || matches!(
            (
                left.to_ascii_lowercase().as_str(),
                right.to_ascii_lowercase().as_str()
            ),
            ("cargo", "crates.io") | ("npm", "node") | ("nuget", ".net")
        )
}

fn parse_cargo_lock(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut name = None::<String>;
    let mut version = None::<String>;
    for line in text.lines().chain(std::iter::once("[[package]]")) {
        if line.trim() == "[[package]]" {
            if let (Some(n), Some(v)) = (name.take(), version.take()) {
                out.push(pkg("crates.io", n, v, path, false));
            }
        } else if let Some(value) = quoted_value(line, "name") {
            name = Some(value);
        } else if let Some(value) = quoted_value(line, "version") {
            version = Some(value);
        }
    }
    out
}

fn parse_package_lock(path: &Path, text: &str) -> Vec<Package> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(packages) = root.get("packages").and_then(|v| v.as_object()) {
        for (key, value) in packages {
            if key.is_empty() {
                continue;
            }
            let Some(version) = value.get("version").and_then(|v| v.as_str()) else {
                continue;
            };
            let name = key.strip_prefix("node_modules/").unwrap_or(key).to_owned();
            out.push(pkg("npm", name, version.to_owned(), path, false));
        }
    } else if let Some(deps) = root.get("dependencies").and_then(|v| v.as_object()) {
        for (name, value) in deps {
            if let Some(version) = value.get("version").and_then(|v| v.as_str()) {
                out.push(pkg("npm", name.clone(), version.to_owned(), path, true));
            }
        }
    }
    out
}

fn parse_go_mod(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut in_block = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "require (" {
            in_block = true;
            continue;
        }
        if in_block && line == ")" {
            in_block = false;
            continue;
        }
        let body = if let Some(v) = line.strip_prefix("require ") {
            v
        } else if in_block {
            line
        } else {
            continue;
        };
        let mut parts = body.split_whitespace();
        if let (Some(name), Some(version)) = (parts.next(), parts.next()) {
            out.push(pkg(
                "Go",
                name.into(),
                version.trim_start_matches('v').into(),
                path,
                true,
            ));
        }
    }
    out
}
fn parse_requirements(path: &Path, text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|raw| {
            let line = raw.split('#').next()?.trim();
            let (name, version) = line.split_once("==")?;
            Some(pkg(
                "PyPI",
                name.trim().into(),
                version.trim().into(),
                path,
                true,
            ))
        })
        .collect()
}
fn parse_composer_lock(path: &Path, text: &str) -> Vec<Package> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    root.get("packages")
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| {
            Some(pkg(
                "Packagist",
                v.get("name")?.as_str()?.into(),
                v.get("version")?.as_str()?.trim_start_matches('v').into(),
                path,
                false,
            ))
        })
        .collect()
}
fn parse_gemfile_lock(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut specs = false;
    for raw in text.lines() {
        if raw.trim() == "specs:" {
            specs = true;
            continue;
        }
        if specs && !raw.starts_with("    ") {
            if raw.trim().is_empty() {
                continue;
            }
            break;
        }
        if specs {
            let line = raw.trim();
            if let Some(open) = line.rfind(" (")
                && let Some(version) = line[open + 2..].strip_suffix(')')
            {
                out.push(pkg(
                    "RubyGems",
                    line[..open].into(),
                    version.into(),
                    path,
                    false,
                ));
            }
        }
    }
    out
}
fn parse_mix_lock(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some((name, rest)) = line.trim().split_once(": {:hex, :") {
            let name = name.trim_matches(['"', ':', ' ']).to_owned();
            if let Some(version) = rest.split('"').nth(1) {
                out.push(pkg("Hex", name, version.into(), path, false));
            }
        }
    }
    out
}
fn parse_pom(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for dep in text.split("<dependency>").skip(1) {
        let block = dep.split("</dependency>").next().unwrap_or(dep);
        let group = xml_value(block, "groupId").unwrap_or_default();
        let artifact = xml_value(block, "artifactId").unwrap_or_default();
        let version = xml_value(block, "version").unwrap_or_default();
        if !artifact.is_empty() && !version.is_empty() && !version.contains("${") {
            out.push(pkg(
                "Maven",
                format!("{group}:{artifact}"),
                version,
                path,
                true,
            ));
        }
    }
    out
}
fn parse_pipfile_lock(path: &Path, text: &str) -> Vec<Package> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["default", "develop"] {
        for (name, value) in root
            .get(section)
            .and_then(|value| value.as_object())
            .into_iter()
            .flatten()
        {
            let Some(version) = value.get("version").and_then(|value| value.as_str()) else {
                continue;
            };
            let version = version.trim_start_matches("==").to_owned();
            if !version.is_empty() {
                out.push(pkg(
                    "PyPI",
                    name.clone(),
                    version,
                    path,
                    section == "default",
                ));
            }
        }
    }
    out
}

fn parse_poetry_lock(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut name = None::<String>;
    let mut version = None::<String>;
    for line in text.lines().chain(std::iter::once("[[package]]")) {
        if line.trim() == "[[package]]" {
            if let (Some(name), Some(version)) = (name.take(), version.take()) {
                out.push(pkg("PyPI", name, version, path, false));
            }
        } else if let Some(value) = quoted_value(line, "name") {
            name = Some(value);
        } else if let Some(value) = quoted_value(line, "version") {
            version = Some(value);
        }
    }
    out
}

fn parse_pnpm_lock(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        let Some(key) = line.strip_suffix(':') else {
            continue;
        };
        let key = key.trim_matches(['\'', '"']);
        let Some(package) = key.strip_prefix('/') else {
            continue;
        };
        let mut split = package.rsplitn(2, '/');
        let version = split.next().unwrap_or_default();
        let name = split.next().unwrap_or_default();
        if !name.is_empty() && version.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            out.push(pkg("npm", name.to_owned(), version.to_owned(), path, false));
        }
    }
    out
}

fn parse_yarn_lock(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut current = None::<String>;
    for raw in text.lines() {
        if !raw.starts_with(' ') && raw.trim_end().ends_with(':') {
            let selector = raw.trim().trim_end_matches(':').trim_matches('"');
            let name = if selector.starts_with('@') {
                selector.rsplit_once('@').map_or(selector, |(name, _)| name)
            } else {
                selector.split('@').next().unwrap_or(selector)
            };
            current = (!name.is_empty()).then(|| name.to_owned());
        } else if let Some(version) = raw.trim().strip_prefix("version ")
            && let Some(name) = current.take()
        {
            out.push(pkg(
                "npm",
                name,
                version.trim_matches('"').to_owned(),
                path,
                false,
            ));
        }
    }
    out
}

fn parse_swift_package_resolved(path: &Path, text: &str) -> Vec<Package> {
    let Ok(root) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let pins = root
        .get("pins")
        .or_else(|| root.get("object").and_then(|value| value.get("pins")))
        .and_then(|value| value.as_array());
    pins.into_iter()
        .flatten()
        .filter_map(|pin| {
            let name = pin
                .get("identity")
                .or_else(|| pin.get("package"))?
                .as_str()?;
            let state = pin.get("state")?;
            let version = state
                .get("version")
                .or_else(|| state.get("revision"))?
                .as_str()?;
            Some(pkg(
                "SwiftURL",
                name.to_owned(),
                version.to_owned(),
                path,
                false,
            ))
        })
        .collect()
}

fn parse_gradle_lock(path: &Path, text: &str) -> Vec<Package> {
    text.lines()
        .filter_map(|raw| {
            let line = raw.split('#').next()?.trim();
            if line.is_empty() {
                return None;
            }
            let coordinate = line.split('=').next()?.trim();
            let mut parts = coordinate.split(':');
            let group = parts.next()?;
            let artifact = parts.next()?;
            let version = parts.next()?;
            Some(pkg(
                "Maven",
                format!("{group}:{artifact}"),
                version.to_owned(),
                path,
                false,
            ))
        })
        .collect()
}

fn parse_cabal_freeze(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for chunk in text.split(',') {
        let part = chunk.trim().trim_start_matches("constraints:").trim();
        let Some((name, version)) = part.split_once(" ==") else {
            continue;
        };
        let version = version.split_whitespace().next().unwrap_or_default();
        if !name.is_empty() && !version.is_empty() {
            out.push(pkg(
                "Hackage",
                name.trim().to_owned(),
                version.to_owned(),
                path,
                false,
            ));
        }
    }
    out
}

fn parse_dotnet_project(path: &Path, text: &str) -> Vec<Package> {
    let mut out = Vec::new();
    for chunk in text.split("<PackageReference").skip(1) {
        let head = chunk.split('>').next().unwrap_or(chunk);
        let name = attribute(head, "Include").or_else(|| attribute(head, "Update"));
        let version = attribute(head, "Version");
        if let (Some(name), Some(version)) = (name, version) {
            out.push(pkg("NuGet", name, version, path, true));
        }
    }
    out
}
fn pkg(ecosystem: &str, name: String, version: String, path: &Path, direct: bool) -> Package {
    Package {
        ecosystem: ecosystem.into(),
        name,
        version,
        manifest: path.to_path_buf(),
        direct,
    }
}
fn quoted_value(line: &str, key: &str) -> Option<String> {
    let (left, right) = line.split_once('=')?;
    if left.trim() != key {
        return None;
    }
    Some(right.trim().trim_matches('"').to_owned())
}
fn xml_value(text: &str, key: &str) -> Option<String> {
    let start = format!("<{key}>");
    let end = format!("</{key}>");
    let body = text.split_once(&start)?.1.split_once(&end)?.0;
    Some(body.trim().to_owned())
}
fn attribute(text: &str, key: &str) -> Option<String> {
    let needle = format!("{key}=\"");
    let rest = text.split_once(&needle)?.1;
    Some(rest.split('"').next()?.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_cargo_and_matches_osv() {
        let packages = parse_manifest(
            Path::new("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"1.2.3\"\n",
        );
        let graph = ReachabilityGraph {
            entry_points: BTreeSet::from(["app.main".into()]),
            edges: BTreeMap::from([("app.main".into(), BTreeSet::from(["demo.danger".into()]))]),
            complete_for_scope: true,
        };
        let advisory = r#"{"id":"OSV-X","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"2.0.0"}]}],"ecosystem_specific":{"symbols":["demo::danger"]}}]}"#;
        let matches = match_osv_json(&packages, advisory, &graph);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].reachability, ReachabilityStatus::Reachable);
        assert!(!matches[0].call_path.is_empty());
    }
    #[test]
    fn parses_node_python_go_dotnet() {
        assert!(!parse_manifest(Path::new("requirements.txt"), "flask==3.0.0\n").is_empty());
        assert!(
            !parse_manifest(
                Path::new("go.mod"),
                "module x\nrequire example.org/a v1.2.0\n"
            )
            .is_empty()
        );
        assert!(
            !parse_manifest(
                Path::new("app.csproj"),
                r#"<PackageReference Include="A" Version="1.2.3" />"#
            )
            .is_empty()
        );
    }
    #[test]
    fn parses_additional_lockfiles() {
        assert!(
            !parse_manifest(
                Path::new("Pipfile.lock"),
                r#"{"default":{"flask":{"version":"==3.0.0"}}}"#,
            )
            .is_empty()
        );
        assert!(
            !parse_manifest(
                Path::new("Package.resolved"),
                r#"{"pins":[{"identity":"demo","state":{"version":"1.2.3"}}]}"#,
            )
            .is_empty()
        );
        assert!(
            !parse_manifest(
                Path::new("gradle.lockfile"),
                "com.example:demo:1.2.3=runtimeClasspath\n",
            )
            .is_empty()
        );
    }
    #[test]
    fn version_match_without_symbols_is_unknown() {
        let packages = parse_manifest(
            Path::new("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"1.2.3\"\n",
        );
        let advisory = r#"{"id":"OSV-X","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"versions":["1.2.3"]}]}"#;
        let matches = match_osv_json(&packages, advisory, &ReachabilityGraph::default());
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].reachability, ReachabilityStatus::Unknown);
    }

    #[test]
    fn complete_graph_without_path_is_not_proven_reachable() {
        let packages = parse_manifest(
            Path::new("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"1.2.3\"\n",
        );
        let advisory = r#"{"id":"OSV-X","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"versions":["1.2.3"],"ecosystem_specific":{"symbols":["demo::danger"]}}]}"#;
        let graph = ReachabilityGraph {
            entry_points: BTreeSet::from(["app.main".into()]),
            edges: BTreeMap::new(),
            complete_for_scope: true,
        };
        let matches = match_osv_json(&packages, advisory, &graph);
        assert_eq!(
            matches[0].reachability,
            ReachabilityStatus::NotProvenReachable
        );
    }

    #[test]
    fn semver_prerelease_is_not_treated_as_equal_to_release_boundary() {
        let packages = parse_manifest(
            Path::new("Cargo.lock"),
            "[[package]]\nname = \"demo\"\nversion = \"1.0.0-beta.1\"\n",
        );
        let advisory = r#"{"id":"OSV-PRE","affected":[{"package":{"ecosystem":"crates.io","name":"demo"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0.9.0"},{"fixed":"1.0.0"}]}]}]}"#;
        let matches = match_osv_json(&packages, advisory, &ReachabilityGraph::default());
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].reachability, ReachabilityStatus::Unknown);
    }

    #[test]
    fn unsupported_version_range_stays_visible_as_unknown() {
        let packages = parse_manifest(Path::new("requirements.txt"), "demo==1.2.post1\n");
        let advisory = r#"{"id":"OSV-ECOSYSTEM","affected":[{"package":{"ecosystem":"PyPI","name":"demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"1.0"},{"fixed":"2.0"}]}]}]}"#;
        let matches = match_osv_json(&packages, advisory, &ReachabilityGraph::default());
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].reachability, ReachabilityStatus::Unknown);
        assert_eq!(matches[0].confidence, ReachabilityConfidence::Unknown);
    }
}
