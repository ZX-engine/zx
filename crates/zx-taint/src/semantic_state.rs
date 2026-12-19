use crate::SemanticMode;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use zx_index::{
    FileRecord, IndexSnapshot, SemanticCallEdge, SemanticDependencyRecord, SemanticFileFingerprint,
    SemanticFingerprintInputs, SemanticImportRecord, SemanticIndexSnapshot, SemanticLocation,
    SemanticReferenceRecord, SemanticSymbolRecord, stable_symbol_id,
};
use zx_semantic_ir::SemanticProgram;
use zx_types::{ContentHash, ContentHasher, FileId, LanguageKind, SymbolId};

#[derive(Clone, Copy, Debug)]
pub struct SemanticContextHashes {
    compiler_flags: ContentHash,
    features: ContentHash,
    target: ContentHash,
    manifests: ContentHash,
    generated_inputs: ContentHash,
    macros: ContentHash,
    toolchain: ContentHash,
    build_configuration: ContentHash,
    environment: ContentHash,
}

impl Default for SemanticContextHashes {
    /// A zeroed context, used as the inert placeholder on scan paths that
    /// never build semantic fingerprints (for example the Fast bug-search
    /// depth, which skips dependency and data-flow analysis entirely).
    ///
    /// The zero digest is deliberately distinct from any value produced by
    /// [`semantic_context_hashes`], so a placeholder can never be mistaken
    /// for a real environment fingerprint.
    fn default() -> Self {
        let zero = ContentHash::from_bytes([0_u8; 32]);
        Self {
            compiler_flags: zero,
            features: zero,
            target: zero,
            manifests: zero,
            generated_inputs: zero,
            macros: zero,
            toolchain: zero,
            build_configuration: zero,
            environment: zero,
        }
    }
}

#[must_use]
#[allow(clippy::too_many_lines)]
pub fn semantic_context_hashes(
    snapshot: &IndexSnapshot,
    mode: SemanticMode,
) -> SemanticContextHashes {
    let records = snapshot.files().collect::<Vec<_>>();
    let compiler_flags = hash_records(&records, |path| {
        let name = normalized(path);
        name.ends_with("compile_commands.json")
            || name.ends_with(".cargo/config")
            || name.ends_with(".cargo/config.toml")
            || name.ends_with("cmakecache.txt")
            || name.ends_with("directory.build.props")
            || name.ends_with("directory.build.targets")
    });
    let features = hash_records(&records, |path| {
        matches!(
            file_name(path),
            "Cargo.toml"
                | "Cargo.lock"
                | "package.json"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "go.mod"
                | "go.sum"
                | "gradle.properties"
        )
    });
    let manifests = hash_records(&records, |path| {
        matches!(
            file_name(path),
            "Cargo.toml"
                | "Cargo.lock"
                | "package.json"
                | "package-lock.json"
                | "pnpm-lock.yaml"
                | "yarn.lock"
                | "go.mod"
                | "go.sum"
                | "pom.xml"
                | "build.gradle"
                | "build.gradle.kts"
                | "settings.gradle"
                | "settings.gradle.kts"
                | "Package.swift"
                | "pyproject.toml"
                | "requirements.txt"
                | "Directory.Build.props"
                | "Directory.Build.targets"
        )
    });
    let generated_inputs = hash_records(&records, |path| {
        matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("proto" | "thrift" | "fbs" | "capnp" | "xsd" | "graphql" | "gql")
        ) || file_name(path) == "build.rs"
    });
    let macros = hash_records(&records, |path| {
        let name = normalized(path);
        file_name(path) == "build.rs"
            || name.contains("/macro/")
            || name.contains("/macros/")
            || name.contains("proc-macro")
    });
    let build_configuration = hash_records(&records, |path| {
        let name = file_name(path);
        matches!(
            name,
            "Makefile"
                | "CMakeLists.txt"
                | "build.rs"
                | "build.gradle"
                | "build.gradle.kts"
                | "settings.gradle"
                | "settings.gradle.kts"
                | "tsconfig.json"
                | "jsconfig.json"
                | "pyproject.toml"
                | "Package.swift"
        ) || normalized(path).ends_with(".cargo/config.toml")
    });
    let target = hash_environment(
        [
            "TARGET",
            "HOST",
            "CARGO_BUILD_TARGET",
            "RUSTFLAGS",
            "CFLAGS",
            "CXXFLAGS",
            "GOOS",
            "GOARCH",
            "DOTNET_RUNTIME_ID",
            "SWIFTFLAGS",
        ]
        .as_slice(),
        &[],
    );
    let toolchain = {
        let mut hasher = ContentHasher::new();
        hasher.update(
            &hash_records(&records, |path| {
                matches!(
                    file_name(path),
                    "rust-toolchain"
                        | "rust-toolchain.toml"
                        | ".python-version"
                        | ".node-version"
                        | ".nvmrc"
                        | "global.json"
                )
            })
            .as_bytes()[..],
        );
        hasher.update(
            hash_environment(
                [
                    "RUSTC",
                    "RUSTUP_TOOLCHAIN",
                    "CC",
                    "CXX",
                    "JAVA_HOME",
                    "DOTNET_ROOT",
                    "SWIFT_EXEC",
                    "GOROOT",
                    "GOTOOLCHAIN",
                    "NODE",
                    "PYTHONHOME",
                ]
                .as_slice(),
                &[],
            )
            .as_bytes(),
        );
        hasher.finalize()
    };
    let environment = hash_environment(
        [
            "RUSTFLAGS",
            "RUSTDOCFLAGS",
            "CFLAGS",
            "CPPFLAGS",
            "CXXFLAGS",
            "LDFLAGS",
            "GOFLAGS",
            "JAVA_TOOL_OPTIONS",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "SWIFTFLAGS",
            "DOTNET_CLI_HOME",
        ]
        .as_slice(),
        &["CARGO_FEATURE_", "DEP_"],
    );
    let mut environment_hasher = ContentHasher::new();
    environment_hasher.update(environment.as_bytes());
    environment_hasher.update(match mode {
        SemanticMode::StaticSafe => b"semantic-mode:static-safe",
        SemanticMode::CompilerAssisted => b"semantic-mode:compiler-assisted",
    });

    SemanticContextHashes {
        compiler_flags,
        features,
        target,
        manifests,
        generated_inputs,
        macros,
        toolchain,
        build_configuration,
        environment: environment_hasher.finalize(),
    }
}

#[must_use]
pub fn discover_dependencies(
    record: &FileRecord,
    text: &str,
    records_by_path: &BTreeMap<PathBuf, FileRecord>,
) -> Vec<SemanticDependencyRecord> {
    let mut targets = dependency_targets(record.language, text);
    targets.sort();
    targets.dedup();
    let mut out = Vec::with_capacity(targets.len());
    for target in targets {
        let resolved_file = resolve_dependency(record, &target, records_by_path);
        out.push(SemanticDependencyRecord {
            owner_file: record.id,
            target,
            resolved_file,
        });
    }
    out
}

#[must_use]
pub fn refresh_dependencies_from_previous(
    record: &FileRecord,
    previous: &[SemanticDependencyRecord],
    records_by_path: &BTreeMap<PathBuf, FileRecord>,
) -> Vec<SemanticDependencyRecord> {
    let mut targets = previous
        .iter()
        .map(|dependency| dependency.target.clone())
        .collect::<Vec<_>>();
    targets.sort();
    targets.dedup();
    targets
        .into_iter()
        .map(|target| SemanticDependencyRecord {
            owner_file: record.id,
            resolved_file: resolve_dependency(record, &target, records_by_path),
            target,
        })
        .collect()
}

#[must_use]
#[allow(clippy::items_after_statements)]
pub fn dependency_closure_hashes(
    records_by_id: &BTreeMap<FileId, FileRecord>,
    dependencies: &[SemanticDependencyRecord],
    language_fallback_hashes: &BTreeMap<LanguageKind, ContentHash>,
) -> BTreeMap<FileId, ContentHash> {
    let mut by_owner = BTreeMap::<FileId, Vec<&SemanticDependencyRecord>>::new();
    for dependency in dependencies {
        by_owner
            .entry(dependency.owner_file)
            .or_default()
            .push(dependency);
    }
    for edges in by_owner.values_mut() {
        edges.sort_by(|left, right| {
            left.target
                .cmp(&right.target)
                .then(left.resolved_file.cmp(&right.resolved_file))
        });
    }

    fn visit(
        file_id: FileId,
        records_by_id: &BTreeMap<FileId, FileRecord>,
        by_owner: &BTreeMap<FileId, Vec<&SemanticDependencyRecord>>,
        language_fallback_hashes: &BTreeMap<LanguageKind, ContentHash>,
        visiting: &mut BTreeSet<FileId>,
        memo: &mut BTreeMap<FileId, ContentHash>,
    ) -> ContentHash {
        if let Some(cached) = memo.get(&file_id).copied() {
            return cached;
        }
        if !visiting.insert(file_id) {
            let mut cycle = ContentHasher::new();
            cycle.update(b"semantic-dependency-cycle");
            cycle.update(file_id.as_bytes());
            return cycle.finalize();
        }

        let mut hasher = ContentHasher::new();
        hasher.update(b"semantic-dependency-closure-v1");
        if let Some(edges) = by_owner.get(&file_id) {
            for dependency in edges {
                hasher.update(dependency.target.as_bytes());
                if let Some(target_id) = dependency.resolved_file {
                    hasher.update(target_id.as_bytes());
                    if let Some(target) = records_by_id.get(&target_id) {
                        hasher.update(target.content_hash.as_bytes());
                        hasher.update(
                            visit(
                                target_id,
                                records_by_id,
                                by_owner,
                                language_fallback_hashes,
                                visiting,
                                memo,
                            )
                            .as_bytes(),
                        );
                    } else {
                        hasher.update(b"missing-resolved-file");
                    }
                } else {
                    hasher.update(b"unresolved-dependency");
                    if let Some(owner) = records_by_id.get(&file_id)
                        && let Some(language_hash) = language_fallback_hashes.get(&owner.language)
                    {
                        hasher.update(language_hash.as_bytes());
                    }
                }
            }
        }
        visiting.remove(&file_id);
        let digest = hasher.finalize();
        memo.insert(file_id, digest);
        digest
    }

    let mut memo = BTreeMap::new();
    for file_id in records_by_id.keys().copied() {
        let mut visiting = BTreeSet::new();
        let _ = visit(
            file_id,
            records_by_id,
            &by_owner,
            language_fallback_hashes,
            &mut visiting,
            &mut memo,
        );
    }
    memo
}

#[must_use]
pub fn semantic_fingerprint(
    record: &FileRecord,
    dependencies: &[SemanticDependencyRecord],
    records_by_id: &BTreeMap<FileId, FileRecord>,
    language_fallback_hashes: &BTreeMap<LanguageKind, ContentHash>,
    dependency_closure_hashes: &BTreeMap<FileId, ContentHash>,
    context: &SemanticContextHashes,
) -> SemanticFileFingerprint {
    let mut dependency_hasher = ContentHasher::new();
    for dependency in dependencies {
        dependency_hasher.update(dependency.target.as_bytes());
        if let Some(file_id) = dependency.resolved_file {
            dependency_hasher.update(file_id.as_bytes());
            if let Some(target) = records_by_id.get(&file_id) {
                dependency_hasher.update(target.content_hash.as_bytes());
                if let Some(closure) = dependency_closure_hashes.get(&file_id) {
                    dependency_hasher.update(closure.as_bytes());
                }
            } else {
                dependency_hasher.update(b"missing-resolved-file");
            }
        } else {
            dependency_hasher.update(b"unresolved-dependency");
            if let Some(language_hash) = language_fallback_hashes.get(&record.language) {
                dependency_hasher.update(language_hash.as_bytes());
            }
        }
    }
    // A lowering change must invalidate persisted semantics for unchanged source.
    // v4: structured compiler diagnostics + compiler validation status were
    // added to SemanticFile; older persisted facts lack that evidence.
    let mut frontend_version = ContentHasher::new();
    frontend_version.update(b"zx-static-frontend-lowering-v4");
    frontend_version.update(context.toolchain.as_bytes());
    SemanticFileFingerprint {
        file_id: record.id,
        inputs: SemanticFingerprintInputs {
            source: record.content_hash,
            dependencies: dependency_hasher.finalize(),
            compiler_flags: context.compiler_flags,
            features: context.features,
            target: context.target,
            manifests: context.manifests,
            generated_inputs: context.generated_inputs,
            macros: context.macros,
            toolchain: frontend_version.finalize(),
            build_configuration: context.build_configuration,
            environment: context.environment,
        },
    }
}

#[must_use]
pub fn language_fallback_hashes(records: &[FileRecord]) -> BTreeMap<LanguageKind, ContentHash> {
    let mut grouped = BTreeMap::<LanguageKind, Vec<&FileRecord>>::new();
    for record in records {
        grouped.entry(record.language).or_default().push(record);
    }
    grouped
        .into_iter()
        .map(|(language, mut files)| {
            files.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
            let mut hasher = ContentHasher::new();
            for record in files {
                hasher.update(record.relative_path.to_string_lossy().as_bytes());
                hasher.update(record.content_hash.as_bytes());
            }
            (language, hasher.finalize())
        })
        .collect()
}

#[must_use]
#[allow(clippy::too_many_lines, clippy::similar_names)]
pub fn build_semantic_index_snapshot(
    workspace_generation: u64,
    program: &SemanticProgram,
    dependencies: Vec<SemanticDependencyRecord>,
    fingerprints: Vec<SemanticFileFingerprint>,
) -> SemanticIndexSnapshot {
    let mut symbols = Vec::<SemanticSymbolRecord>::new();
    let mut symbol_by_function = BTreeMap::<(FileId, u32), SymbolId>::new();
    let mut exact_names = BTreeMap::<String, Vec<SymbolId>>::new();
    let mut simple_names = BTreeMap::<String, Vec<SymbolId>>::new();

    for file in &program.files {
        for function in &file.functions {
            let id = stable_symbol_id(
                file.file_id,
                &function.qualified_name,
                function.span.start_byte,
            );
            symbol_by_function.insert((file.file_id, function.id), id);
            exact_names
                .entry(function.qualified_name.clone())
                .or_default()
                .push(id);
            simple_names
                .entry(simple_name(&function.qualified_name).to_owned())
                .or_default()
                .push(id);
            symbols.push(SemanticSymbolRecord {
                id,
                qualified_name: function.qualified_name.clone(),
                language: file.language,
                definition: SemanticLocation {
                    file_id: file.file_id,
                    byte_start: function.span.start_byte,
                    byte_end: function.span.end_byte,
                },
                references: Vec::new(),
                semantic_fingerprint: file.content_hash,
            });
        }
    }
    normalize_symbol_map(&mut exact_names);
    normalize_symbol_map(&mut simple_names);

    let mut symbol_positions = symbols
        .iter()
        .enumerate()
        .map(|(index, symbol)| (symbol.id, index))
        .collect::<BTreeMap<_, _>>();
    let mut calls = Vec::<SemanticCallEdge>::new();
    for file in &program.files {
        for function in &file.functions {
            let Some(caller) = symbol_by_function
                .get(&(file.file_id, function.id))
                .copied()
            else {
                continue;
            };
            for operation in &function.operations {
                for call in &operation.calls {
                    let candidates =
                        resolve_call_candidates(&call.target, &exact_names, &simple_names);
                    let (callee, unresolved_reason) = match candidates.as_slice() {
                        [only] => (Some(*only), None),
                        [] => (
                            None,
                            Some(
                                if call.target.trim().is_empty() {
                                    "missing type info"
                                } else {
                                    "external or unresolved"
                                }
                                .to_owned(),
                            ),
                        ),
                        _ => (None, Some("ambiguous".to_owned())),
                    };
                    if let Some(callee_id) = callee
                        && let Some(position) = symbol_positions.get(&callee_id).copied()
                    {
                        symbols[position].references.push(SemanticReferenceRecord {
                            location: SemanticLocation {
                                file_id: call.span.file_id,
                                byte_start: call.span.start_byte,
                                byte_end: call.span.end_byte,
                            },
                            kind: "call".to_owned(),
                        });
                    }
                    calls.push(SemanticCallEdge {
                        caller,
                        callee,
                        target_hint: call.target.clone(),
                        unresolved_reason,
                    });
                }
            }
        }
    }
    for symbol in &mut symbols {
        symbol.references.sort_by(|left, right| {
            left.location
                .file_id
                .cmp(&right.location.file_id)
                .then(left.location.byte_start.cmp(&right.location.byte_start))
                .then(left.kind.cmp(&right.kind))
        });
        symbol.references.dedup();
    }
    symbol_positions.clear();

    let imports = dependencies
        .iter()
        .map(|dependency| SemanticImportRecord {
            owner_file: dependency.owner_file,
            target: dependency.target.clone(),
            resolved_file: dependency.resolved_file,
        })
        .collect();
    SemanticIndexSnapshot::from_records(
        workspace_generation,
        symbols,
        calls,
        imports,
        dependencies,
        fingerprints,
    )
}

fn normalize_symbol_map(map: &mut BTreeMap<String, Vec<SymbolId>>) {
    for ids in map.values_mut() {
        ids.sort();
        ids.dedup();
    }
}

fn resolve_call_candidates(
    target: &str,
    exact: &BTreeMap<String, Vec<SymbolId>>,
    simple: &BTreeMap<String, Vec<SymbolId>>,
) -> Vec<SymbolId> {
    if let Some(candidates) = exact.get(target) {
        return candidates.clone();
    }
    simple.get(simple_name(target)).cloned().unwrap_or_default()
}

fn simple_name(name: &str) -> &str {
    name.rsplit([':', '.'])
        .find(|part| !part.is_empty())
        .unwrap_or(name)
}

fn hash_records(records: &[&FileRecord], mut predicate: impl FnMut(&Path) -> bool) -> ContentHash {
    let mut selected = records
        .iter()
        .copied()
        .filter(|record| predicate(&record.relative_path))
        .collect::<Vec<_>>();
    selected.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
    let mut hasher = ContentHasher::new();
    for record in selected {
        hasher.update(record.relative_path.to_string_lossy().as_bytes());
        hasher.update(record.content_hash.as_bytes());
    }
    hasher.finalize()
}

fn hash_environment(exact: &[&str], prefixes: &[&str]) -> ContentHash {
    let exact = exact.iter().copied().collect::<BTreeSet<_>>();
    let mut values = std::env::vars_os()
        .filter_map(|(key, value)| {
            let key = key.to_string_lossy().into_owned();
            if exact.contains(key.as_str()) || prefixes.iter().any(|prefix| key.starts_with(prefix))
            {
                Some((key, value.to_string_lossy().into_owned()))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    values.sort();
    let mut hasher = ContentHasher::new();
    for (key, value) in values {
        hasher.update(key.as_bytes());
        hasher.update(b"=");
        hasher.update(value.as_bytes());
        hasher.update(b"\0");
    }
    hasher.finalize()
}

fn dependency_targets(language: LanguageKind, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        match language {
            LanguageKind::Rust => {
                if let Some(rest) = line.strip_prefix("mod ")
                    && let Some(name) = rest.split(';').next()
                {
                    out.push(format!("mod:{}", name.trim()));
                }
                if let Some(rest) = line.strip_prefix("use ")
                    && let Some(path) = rest.split(';').next()
                {
                    out.push(format!("use:{}", path.trim()));
                }
            }
            LanguageKind::C | LanguageKind::Cpp | LanguageKind::ObjectiveC => {
                if let Some(rest) = line.strip_prefix("#include") {
                    let rest = rest.trim();
                    if let Some(local) = rest
                        .strip_prefix('"')
                        .and_then(|value| value.split('"').next())
                    {
                        out.push(local.to_owned());
                    }
                }
            }
            LanguageKind::TypeScript | LanguageKind::JavaScript => {
                if let Some(target) = quoted_after(line, " from ") {
                    out.push(target);
                } else if let Some(target) = quoted_after(line, "require(") {
                    out.push(target);
                } else if line.starts_with("import ")
                    && let Some(target) = first_quoted(line)
                {
                    out.push(target);
                }
            }
            LanguageKind::Python => {
                if let Some(rest) = line.strip_prefix("from ")
                    && let Some(module) = rest.split_whitespace().next()
                {
                    out.push(module.to_owned());
                } else if let Some(rest) = line.strip_prefix("import ") {
                    for module in rest.split(',') {
                        if let Some(name) = module.split_whitespace().next() {
                            out.push(name.to_owned());
                        }
                    }
                }
            }
            LanguageKind::Go => {
                if line.starts_with("import ")
                    && let Some(target) = first_quoted(line)
                {
                    out.push(target);
                }
            }
            LanguageKind::Java | LanguageKind::Kotlin => {
                if let Some(rest) = line.strip_prefix("import ") {
                    out.push(rest.trim_end_matches(';').trim().to_owned());
                }
            }
            LanguageKind::CSharp => {
                if let Some(rest) = line.strip_prefix("using ") {
                    out.push(rest.trim_end_matches(';').trim().to_owned());
                }
            }
            LanguageKind::Swift => {
                if let Some(rest) = line.strip_prefix("import ") {
                    out.push(
                        rest.split_whitespace()
                            .next()
                            .unwrap_or_default()
                            .to_owned(),
                    );
                }
            }
            _ => {}
        }
    }
    out.retain(|value| !value.is_empty());
    out
}

fn resolve_dependency(
    record: &FileRecord,
    target: &str,
    records_by_path: &BTreeMap<PathBuf, FileRecord>,
) -> Option<FileId> {
    let parent = record
        .relative_path
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let mut candidates = Vec::<PathBuf>::new();
    match record.language {
        LanguageKind::Rust => {
            if let Some(module) = target.strip_prefix("mod:") {
                candidates.push(parent.join(format!("{module}.rs")));
                candidates.push(parent.join(module).join("mod.rs"));
            } else if let Some(import) = target.strip_prefix("use:") {
                let import = import
                    .trim_start_matches("crate::")
                    .trim_start_matches("self::");
                let first = import.split("::").next().unwrap_or_default();
                if !first.is_empty() && !matches!(first, "std" | "core" | "alloc" | "super") {
                    let root = rust_source_root(&record.relative_path);
                    candidates.push(root.join(format!("{first}.rs")));
                    candidates.push(root.join(first).join("mod.rs"));
                }
            }
        }
        LanguageKind::C | LanguageKind::Cpp | LanguageKind::ObjectiveC => {
            candidates.push(parent.join(target));
        }
        LanguageKind::TypeScript | LanguageKind::JavaScript if target.starts_with('.') => {
            let base = parent.join(target);
            candidates.push(base.clone());
            for extension in ["ts", "tsx", "js", "jsx", "mts", "cts", "mjs", "cjs"] {
                candidates.push(base.with_extension(extension));
                candidates.push(base.join(format!("index.{extension}")));
            }
        }
        LanguageKind::Python => {
            if target.starts_with('.') {
                let dots = target.chars().take_while(|value| *value == '.').count();
                let module = target.trim_start_matches('.').replace('.', "/");
                let mut base = parent.to_path_buf();
                for _ in 1..dots {
                    base.pop();
                }
                if !module.is_empty() {
                    base.push(module);
                }
                candidates.push(base.with_extension("py"));
                candidates.push(base.join("__init__.py"));
            } else {
                let module = target.replace('.', "/");
                candidates.push(PathBuf::from(format!("{module}.py")));
                candidates.push(PathBuf::from(module).join("__init__.py"));
            }
        }
        LanguageKind::Java | LanguageKind::Kotlin => {
            let module = target.trim_end_matches(".*").replace('.', "/");
            candidates.push(PathBuf::from(format!("{module}.java")));
            candidates.push(PathBuf::from(format!("{module}.kt")));
        }
        _ => {}
    }
    candidates.into_iter().find_map(|candidate| {
        records_by_path
            .get(&normalize_relative(&candidate))
            .map(|file| file.id)
    })
}

fn rust_source_root(path: &Path) -> PathBuf {
    let components = path.components().collect::<Vec<_>>();
    for (index, component) in components.iter().enumerate() {
        if component.as_os_str() == "src" {
            let mut root = PathBuf::new();
            for component in &components[..=index] {
                root.push(component.as_os_str());
            }
            return root;
        }
    }
    path.parent().unwrap_or_else(|| Path::new("")).to_path_buf()
}

fn normalize_relative(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::Normal(value) => out.push(value),
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {
                return path.to_path_buf();
            }
        }
    }
    out
}

fn first_quoted(text: &str) -> Option<String> {
    for quote in ['"', '\''] {
        if let Some(start) = text.find(quote) {
            let tail = &text[start + quote.len_utf8()..];
            if let Some(end) = tail.find(quote) {
                return Some(tail[..end].to_owned());
            }
        }
    }
    None
}

fn quoted_after(text: &str, marker: &str) -> Option<String> {
    text.find(marker)
        .and_then(|offset| first_quoted(&text[offset + marker.len()..]))
}

fn normalized(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn file_name(path: &Path) -> &str {
    path.file_name()
        .and_then(|value| value.to_str())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zx_types::{EncodingKind, FileKind};

    fn record(path: &str, language: LanguageKind, source: &[u8]) -> FileRecord {
        FileRecord {
            id: FileId::new(),
            relative_path: PathBuf::from(path),
            file_kind: FileKind::Text,
            language,
            size: u64::try_from(source.len()).unwrap(),
            content_hash: ContentHash::digest(source),
            encoding: EncodingKind::Utf8,
            line_ending: zx_types::LineEnding::Lf,
            modified: zx_types::ModifiedState::Unmodified,
            modified_at: None,
            filesystem_identity: None,
            hard_link_count: Some(1),
            line_starts: vec![0],
            blocks: Vec::new(),
            // Match real scan output so semantic state sees genuine postings.
            trigram_postings: zx_index::TrigramPostings::known(source),
        }
    }

    #[test]
    fn rust_module_dependency_resolves_to_sibling() {
        let owner = record("src/lib.rs", LanguageKind::Rust, b"mod worker;\n");
        let worker = record("src/worker.rs", LanguageKind::Rust, b"pub fn run() {}\n");
        let files = BTreeMap::from([
            (owner.relative_path.clone(), owner.clone()),
            (worker.relative_path.clone(), worker.clone()),
        ]);
        let dependencies = discover_dependencies(&owner, "mod worker;\n", &files);
        assert_eq!(dependencies.len(), 1);
        assert_eq!(dependencies[0].resolved_file, Some(worker.id));
    }

    #[test]
    fn unresolved_dependency_uses_language_fallback_hash() {
        let owner = record("src/lib.rs", LanguageKind::Rust, b"use missing::Type;\n");
        let peer = record("src/peer.rs", LanguageKind::Rust, b"pub struct Type;\n");
        let records = vec![owner.clone(), peer.clone()];
        let fallbacks = language_fallback_hashes(&records);
        let dependencies = vec![SemanticDependencyRecord {
            owner_file: owner.id,
            target: "use:missing::Type".into(),
            resolved_file: None,
        }];
        let by_id = records.into_iter().map(|file| (file.id, file)).collect();
        let zero = ContentHash::digest(b"");
        let context = SemanticContextHashes {
            compiler_flags: zero,
            features: zero,
            target: zero,
            manifests: zero,
            generated_inputs: zero,
            macros: zero,
            toolchain: zero,
            build_configuration: zero,
            environment: zero,
        };
        let closures = dependency_closure_hashes(&by_id, &dependencies, &fallbacks);
        let first = semantic_fingerprint(
            &owner,
            &dependencies,
            &by_id,
            &fallbacks,
            &closures,
            &context,
        );
        assert_ne!(first.inputs.dependencies, zero);
    }

    #[test]
    fn dependency_closure_changes_transitively() {
        let root = record("src/lib.rs", LanguageKind::Rust, b"mod worker;\n");
        let worker = record("src/worker.rs", LanguageKind::Rust, b"use crate::leaf;\n");
        let leaf_a = record(
            "src/leaf.rs",
            LanguageKind::Rust,
            b"pub const VALUE: u8 = 1;\n",
        );
        let mut leaf_b = leaf_a.clone();
        leaf_b.content_hash = ContentHash::digest(b"pub const VALUE: u8 = 2;\n");

        let deps = vec![
            SemanticDependencyRecord {
                owner_file: root.id,
                target: "mod:worker".into(),
                resolved_file: Some(worker.id),
            },
            SemanticDependencyRecord {
                owner_file: worker.id,
                target: "use:crate::leaf".into(),
                resolved_file: Some(leaf_a.id),
            },
        ];
        let records_a = BTreeMap::from([
            (root.id, root.clone()),
            (worker.id, worker.clone()),
            (leaf_a.id, leaf_a.clone()),
        ]);
        let records_b = BTreeMap::from([
            (root.id, root.clone()),
            (worker.id, worker.clone()),
            (leaf_b.id, leaf_b.clone()),
        ]);
        let fallbacks_a =
            language_fallback_hashes(&records_a.values().cloned().collect::<Vec<_>>());
        let fallbacks_b =
            language_fallback_hashes(&records_b.values().cloned().collect::<Vec<_>>());
        let closure_a = dependency_closure_hashes(&records_a, &deps, &fallbacks_a);
        let closure_b = dependency_closure_hashes(&records_b, &deps, &fallbacks_b);
        assert_ne!(closure_a.get(&root.id), closure_b.get(&root.id));
        assert_ne!(closure_a.get(&worker.id), closure_b.get(&worker.id));
    }
}
