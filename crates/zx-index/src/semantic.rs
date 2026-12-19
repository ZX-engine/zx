use crate::codec::{language_from_byte, language_to_byte};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::Path,
    sync::{Arc, Mutex, PoisonError, RwLock},
};
use zx_fs::WorkspaceFs;
use zx_types::{
    ContentHash, ContentHasher, ErrorCode, FileId, LanguageKind, Recoverability, SymbolId, ZxError,
    ZxResult,
};

const INDEX_DIRECTORY: &str = ".zx/index";
const SEMANTIC_MAGIC: &[u8; 4] = b"ZXSI";
const SEMANTIC_SCHEMA_MAJOR: u16 = 1;
const SEMANTIC_SCHEMA_MINOR: u16 = 0;
const MAX_RECORDS: usize = 10_000_000;
const MAX_STRING_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticLocation {
    pub file_id: FileId,
    pub byte_start: u64,
    pub byte_end: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticReferenceRecord {
    pub location: SemanticLocation,
    pub kind: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticSymbolRecord {
    pub id: SymbolId,
    pub qualified_name: String,
    pub language: LanguageKind,
    pub definition: SemanticLocation,
    pub references: Vec<SemanticReferenceRecord>,
    pub semantic_fingerprint: ContentHash,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticCallEdge {
    pub caller: SymbolId,
    pub callee: Option<SymbolId>,
    pub target_hint: String,
    pub unresolved_reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticImportRecord {
    pub owner_file: FileId,
    pub target: String,
    pub resolved_file: Option<FileId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticDependencyRecord {
    pub owner_file: FileId,
    pub target: String,
    pub resolved_file: Option<FileId>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticFingerprintInputs {
    pub source: ContentHash,
    pub dependencies: ContentHash,
    pub compiler_flags: ContentHash,
    pub features: ContentHash,
    pub target: ContentHash,
    pub manifests: ContentHash,
    pub generated_inputs: ContentHash,
    pub macros: ContentHash,
    pub toolchain: ContentHash,
    pub build_configuration: ContentHash,
    pub environment: ContentHash,
}

impl SemanticFingerprintInputs {
    #[must_use]
    pub fn combined(&self) -> ContentHash {
        let mut hasher = ContentHasher::new();
        for hash in [
            self.source,
            self.dependencies,
            self.compiler_flags,
            self.features,
            self.target,
            self.manifests,
            self.generated_inputs,
            self.macros,
            self.toolchain,
            self.build_configuration,
            self.environment,
        ] {
            hasher.update(hash.as_bytes());
        }
        hasher.finalize()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SemanticInvalidationCause {
    Source,
    Dependency,
    CompilerFlags,
    Features,
    Target,
    Manifest,
    GeneratedInput,
    Macro,
    Toolchain,
    BuildConfiguration,
    Environment,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SemanticInvalidationPlan {
    pub invalidated_files: BTreeMap<FileId, Vec<SemanticInvalidationCause>>,
    pub propagated_from: BTreeMap<FileId, Vec<FileId>>,
    pub added_files: BTreeSet<FileId>,
    pub deleted_files: BTreeSet<FileId>,
}

impl SemanticInvalidationPlan {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.invalidated_files.is_empty()
            && self.added_files.is_empty()
            && self.deleted_files.is_empty()
    }

    #[must_use]
    pub fn invalidated_count(&self) -> usize {
        self.invalidated_files.len()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticFileFingerprint {
    pub file_id: FileId,
    pub inputs: SemanticFingerprintInputs,
}

impl SemanticFileFingerprint {
    #[must_use]
    pub fn combined(&self) -> ContentHash {
        self.inputs.combined()
    }

    #[must_use]
    pub fn invalidation_causes(&self, newer: &Self) -> Vec<SemanticInvalidationCause> {
        let mut causes = Vec::new();
        if self.inputs.source != newer.inputs.source {
            causes.push(SemanticInvalidationCause::Source);
        }
        if self.inputs.dependencies != newer.inputs.dependencies {
            causes.push(SemanticInvalidationCause::Dependency);
        }
        if self.inputs.compiler_flags != newer.inputs.compiler_flags {
            causes.push(SemanticInvalidationCause::CompilerFlags);
        }
        if self.inputs.features != newer.inputs.features {
            causes.push(SemanticInvalidationCause::Features);
        }
        if self.inputs.target != newer.inputs.target {
            causes.push(SemanticInvalidationCause::Target);
        }
        if self.inputs.manifests != newer.inputs.manifests {
            causes.push(SemanticInvalidationCause::Manifest);
        }
        if self.inputs.generated_inputs != newer.inputs.generated_inputs {
            causes.push(SemanticInvalidationCause::GeneratedInput);
        }
        if self.inputs.macros != newer.inputs.macros {
            causes.push(SemanticInvalidationCause::Macro);
        }
        if self.inputs.toolchain != newer.inputs.toolchain {
            causes.push(SemanticInvalidationCause::Toolchain);
        }
        if self.inputs.build_configuration != newer.inputs.build_configuration {
            causes.push(SemanticInvalidationCause::BuildConfiguration);
        }
        if self.inputs.environment != newer.inputs.environment {
            causes.push(SemanticInvalidationCause::Environment);
        }
        causes
    }
}

#[must_use]
pub fn plan_semantic_invalidation(
    previous: &SemanticIndexSnapshot,
    current_fingerprints: &[SemanticFileFingerprint],
) -> SemanticInvalidationPlan {
    let current = current_fingerprints
        .iter()
        .map(|fingerprint| (fingerprint.file_id, fingerprint))
        .collect::<BTreeMap<_, _>>();
    let mut plan = SemanticInvalidationPlan::default();
    let mut queue = VecDeque::new();

    for (file_id, prior) in &previous.fingerprints {
        if let Some(newer) = current.get(file_id) {
            let causes = prior.invalidation_causes(newer);
            if !causes.is_empty() {
                plan.invalidated_files.insert(*file_id, causes);
                queue.push_back(*file_id);
            }
        } else {
            plan.deleted_files.insert(*file_id);
            plan.invalidated_files
                .insert(*file_id, vec![SemanticInvalidationCause::Source]);
            queue.push_back(*file_id);
        }
    }
    for file_id in current.keys() {
        if !previous.fingerprints.contains_key(file_id) {
            plan.added_files.insert(*file_id);
            plan.invalidated_files
                .insert(*file_id, vec![SemanticInvalidationCause::Source]);
            queue.push_back(*file_id);
        }
    }

    let mut reverse_dependencies = BTreeMap::<FileId, Vec<FileId>>::new();
    for dependency in &previous.dependencies {
        if let Some(target) = dependency.resolved_file {
            reverse_dependencies
                .entry(target)
                .or_default()
                .push(dependency.owner_file);
        }
    }
    for dependents in reverse_dependencies.values_mut() {
        dependents.sort();
        dependents.dedup();
    }

    while let Some(changed) = queue.pop_front() {
        let Some(dependents) = reverse_dependencies.get(&changed) else {
            continue;
        };
        for dependent in dependents {
            let sources = plan.propagated_from.entry(*dependent).or_default();
            if !sources.contains(&changed) {
                sources.push(changed);
                sources.sort();
            }
            if plan.invalidated_files.contains_key(dependent) {
                continue;
            }
            plan.invalidated_files
                .insert(*dependent, vec![SemanticInvalidationCause::Dependency]);
            queue.push_back(*dependent);
        }
    }
    plan
}

#[derive(Clone, Debug, Default)]
pub struct SemanticIndexSnapshot {
    generation: u64,
    workspace_generation: u64,
    symbols: BTreeMap<SymbolId, SemanticSymbolRecord>,
    names: BTreeMap<String, Vec<SymbolId>>,
    calls: Vec<SemanticCallEdge>,
    imports: Vec<SemanticImportRecord>,
    dependencies: Vec<SemanticDependencyRecord>,
    fingerprints: BTreeMap<FileId, SemanticFileFingerprint>,
}

impl SemanticIndexSnapshot {
    #[must_use]
    pub fn from_records(
        workspace_generation: u64,
        symbols: Vec<SemanticSymbolRecord>,
        calls: Vec<SemanticCallEdge>,
        imports: Vec<SemanticImportRecord>,
        dependencies: Vec<SemanticDependencyRecord>,
        fingerprints: Vec<SemanticFileFingerprint>,
    ) -> Self {
        Self::with_generation(
            0,
            workspace_generation,
            symbols,
            calls,
            imports,
            dependencies,
            fingerprints,
        )
    }

    fn with_generation(
        generation: u64,
        workspace_generation: u64,
        symbols: Vec<SemanticSymbolRecord>,
        mut calls: Vec<SemanticCallEdge>,
        mut imports: Vec<SemanticImportRecord>,
        mut dependencies: Vec<SemanticDependencyRecord>,
        fingerprints: Vec<SemanticFileFingerprint>,
    ) -> Self {
        let mut symbol_map = BTreeMap::new();
        let mut names = BTreeMap::<String, Vec<SymbolId>>::new();
        for symbol in symbols {
            names
                .entry(symbol.qualified_name.clone())
                .or_default()
                .push(symbol.id);
            symbol_map.insert(symbol.id, symbol);
        }
        for ids in names.values_mut() {
            ids.sort();
            ids.dedup();
        }
        calls.sort_by(|left, right| {
            left.caller
                .cmp(&right.caller)
                .then(left.callee.cmp(&right.callee))
                .then(left.target_hint.cmp(&right.target_hint))
        });
        imports.sort_by(|left, right| {
            left.owner_file
                .cmp(&right.owner_file)
                .then(left.target.cmp(&right.target))
        });
        dependencies.sort_by(|left, right| {
            left.owner_file
                .cmp(&right.owner_file)
                .then(left.target.cmp(&right.target))
        });
        let fingerprint_map = fingerprints
            .into_iter()
            .map(|fingerprint| (fingerprint.file_id, fingerprint))
            .collect();
        Self {
            generation,
            workspace_generation,
            symbols: symbol_map,
            names,
            calls,
            imports,
            dependencies,
            fingerprints: fingerprint_map,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub const fn workspace_generation(&self) -> u64 {
        self.workspace_generation
    }

    #[must_use]
    pub fn symbol_count(&self) -> usize {
        self.symbols.len()
    }

    #[must_use]
    pub fn symbol(&self, id: SymbolId) -> Option<&SemanticSymbolRecord> {
        self.symbols.get(&id)
    }

    #[must_use]
    pub fn symbols_named(&self, qualified_name: &str) -> Vec<&SemanticSymbolRecord> {
        self.names
            .get(qualified_name)
            .into_iter()
            .flatten()
            .filter_map(|id| self.symbols.get(id))
            .collect()
    }

    #[must_use]
    pub fn symbols(&self) -> impl ExactSizeIterator<Item = &SemanticSymbolRecord> {
        self.symbols.values()
    }

    #[must_use]
    pub fn incoming_calls(&self, id: SymbolId) -> Vec<&SemanticCallEdge> {
        self.calls
            .iter()
            .filter(|edge| edge.callee == Some(id))
            .collect()
    }

    #[must_use]
    pub fn outgoing_calls(&self, id: SymbolId) -> Vec<&SemanticCallEdge> {
        self.calls.iter().filter(|edge| edge.caller == id).collect()
    }

    #[must_use]
    pub fn unresolved_calls(&self) -> Vec<&SemanticCallEdge> {
        self.calls
            .iter()
            .filter(|edge| edge.callee.is_none())
            .collect()
    }

    #[must_use]
    pub fn imports_for(&self, file_id: FileId) -> Vec<&SemanticImportRecord> {
        self.imports
            .iter()
            .filter(|record| record.owner_file == file_id)
            .collect()
    }

    #[must_use]
    pub fn dependencies_for(&self, file_id: FileId) -> Vec<&SemanticDependencyRecord> {
        self.dependencies
            .iter()
            .filter(|record| record.owner_file == file_id)
            .collect()
    }

    #[must_use]
    pub fn fingerprint(&self, file_id: FileId) -> Option<&SemanticFileFingerprint> {
        self.fingerprints.get(&file_id)
    }

    #[must_use]
    pub fn fingerprint_count(&self) -> usize {
        self.fingerprints.len()
    }

    #[must_use]
    pub fn fingerprints(&self) -> impl ExactSizeIterator<Item = &SemanticFileFingerprint> {
        self.fingerprints.values()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SemanticIndexHealth {
    Missing,
    Ready {
        generation: u64,
        workspace_generation: u64,
        symbols: usize,
    },
    Recovered {
        generation: u64,
        workspace_generation: u64,
        symbols: usize,
        skipped_generations: usize,
    },
    Corrupted {
        generation: u64,
        reason: String,
    },
}

#[derive(Debug)]
pub struct SemanticIndexStore {
    filesystem: Arc<WorkspaceFs>,
    snapshot: RwLock<Arc<SemanticIndexSnapshot>>,
    health: RwLock<SemanticIndexHealth>,
    writer: Mutex<()>,
    maximum_generation: Mutex<u64>,
}

impl SemanticIndexStore {
    /// Opens only persisted semantic metadata. It does not scan project source.
    ///
    /// # Errors
    ///
    /// Returns filesystem errors while enumerating or reading semantic index artifacts.
    pub fn open(filesystem: Arc<WorkspaceFs>) -> ZxResult<Self> {
        let (snapshot, health, maximum_generation) = load_latest(&filesystem)?;
        Ok(Self {
            filesystem,
            snapshot: RwLock::new(Arc::new(snapshot)),
            health: RwLock::new(health),
            writer: Mutex::new(()),
            maximum_generation: Mutex::new(maximum_generation),
        })
    }

    #[must_use]
    pub fn snapshot(&self) -> Arc<SemanticIndexSnapshot> {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    #[must_use]
    pub fn health(&self) -> SemanticIndexHealth {
        self.health
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Persists and publishes a complete semantic successor generation.
    ///
    /// The caller is responsible for computing only the semantically affected
    /// records; this method does not inspect workspace source files.
    ///
    /// # Errors
    ///
    /// Returns index/filesystem errors when encoding or atomic persistence fails.
    pub fn publish(&self, successor: SemanticIndexSnapshot) -> ZxResult<u64> {
        let _writer = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _publication_lock = self.filesystem.lock_index_publication()?;
        self.refresh_from_disk()?;
        let current_workspace_generation = self.snapshot().workspace_generation();
        if successor.workspace_generation < current_workspace_generation {
            return Err(ZxError::new(
                ErrorCode::IndexStale,
                "semantic publication targets an older workspace generation",
                Recoverability::Refresh,
            ));
        }
        let generation = self.next_generation();
        let snapshot = SemanticIndexSnapshot::with_generation(
            generation,
            successor.workspace_generation,
            successor.symbols.into_values().collect(),
            successor.calls,
            successor.imports,
            successor.dependencies,
            successor.fingerprints.into_values().collect(),
        );
        persist(&self.filesystem, &snapshot)?;
        let symbols = snapshot.symbol_count();
        let workspace_generation = snapshot.workspace_generation();
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
        *self.health.write().unwrap_or_else(PoisonError::into_inner) = SemanticIndexHealth::Ready {
            generation,
            workspace_generation,
            symbols,
        };
        Ok(generation)
    }

    fn refresh_from_disk(&self) -> ZxResult<()> {
        let (snapshot, health, maximum_generation) = load_latest(&self.filesystem)?;
        *self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(snapshot);
        *self.health.write().unwrap_or_else(PoisonError::into_inner) = health;
        *self
            .maximum_generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = maximum_generation;
        Ok(())
    }

    fn next_generation(&self) -> u64 {
        let mut maximum = self
            .maximum_generation
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *maximum = maximum.saturating_add(1);
        *maximum
    }
}

#[must_use]
pub fn stable_symbol_id(
    file_id: FileId,
    qualified_name: &str,
    definition_byte_start: u64,
) -> SymbolId {
    let mut hasher = ContentHasher::new();
    hasher.update(file_id.as_bytes());
    hasher.update(qualified_name.as_bytes());
    hasher.update(&definition_byte_start.to_le_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    SymbolId::from_bytes(bytes)
}

fn load_latest(
    filesystem: &WorkspaceFs,
) -> ZxResult<(SemanticIndexSnapshot, SemanticIndexHealth, u64)> {
    let entries = match filesystem.read_directory_relative(INDEX_DIRECTORY) {
        Ok(entries) => entries,
        Err(error)
            if matches!(
                error.code,
                ErrorCode::TargetNotFound | ErrorCode::FileDisappeared
            ) =>
        {
            return Ok((
                SemanticIndexSnapshot::default(),
                SemanticIndexHealth::Missing,
                0,
            ));
        }
        Err(error) => return Err(error),
    };
    let mut generations = entries
        .into_iter()
        .filter_map(|entry| {
            parse_generation(&entry.relative_path)
                .map(|generation| (generation, entry.relative_path))
        })
        .collect::<Vec<_>>();
    generations.sort_by_key(|(generation, _)| *generation);
    let Some((maximum, _)) = generations.last() else {
        return Ok((
            SemanticIndexSnapshot::default(),
            SemanticIndexHealth::Missing,
            0,
        ));
    };
    let maximum = *maximum;
    let mut skipped = 0usize;
    let mut newest_failure = None::<(u64, String)>;
    for (generation, path) in generations.into_iter().rev() {
        let decoded = filesystem
            .read_relative(&path)
            .and_then(|content| decode(&content.bytes));
        match decoded {
            Ok(snapshot) if snapshot.generation() == generation => {
                let symbols = snapshot.symbol_count();
                let workspace_generation = snapshot.workspace_generation();
                let health = if skipped == 0 {
                    SemanticIndexHealth::Ready {
                        generation,
                        workspace_generation,
                        symbols,
                    }
                } else {
                    SemanticIndexHealth::Recovered {
                        generation,
                        workspace_generation,
                        symbols,
                        skipped_generations: skipped,
                    }
                };
                return Ok((snapshot, health, maximum));
            }
            Ok(_) => {
                newest_failure.get_or_insert_with(|| {
                    (
                        generation,
                        "semantic generation filename/header mismatch".to_owned(),
                    )
                });
                skipped = skipped.saturating_add(1);
            }
            Err(error) => {
                newest_failure.get_or_insert((generation, error.message));
                skipped = skipped.saturating_add(1);
            }
        }
    }
    let (generation, reason) =
        newest_failure.unwrap_or((maximum, "no valid committed semantic generation".to_owned()));
    Ok((
        SemanticIndexSnapshot::default(),
        SemanticIndexHealth::Corrupted { generation, reason },
        maximum,
    ))
}

fn persist(filesystem: &WorkspaceFs, snapshot: &SemanticIndexSnapshot) -> ZxResult<()> {
    filesystem.ensure_directory(INDEX_DIRECTORY)?;
    let path = format!(
        "{INDEX_DIRECTORY}/semantic-gen-{:020}.zxs",
        snapshot.generation()
    );
    filesystem.write_new_atomic(path, &encode(snapshot)?)
}

fn parse_generation(path: &Path) -> Option<u64> {
    let name = path.file_name()?.to_str()?;
    name.strip_prefix("semantic-gen-")?
        .strip_suffix(".zxs")?
        .parse()
        .ok()
}

fn encode(snapshot: &SemanticIndexSnapshot) -> ZxResult<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(SEMANTIC_MAGIC);
    put_u16(&mut bytes, SEMANTIC_SCHEMA_MAJOR);
    put_u16(&mut bytes, SEMANTIC_SCHEMA_MINOR);
    put_u64(&mut bytes, snapshot.generation);
    put_u64(&mut bytes, snapshot.workspace_generation);
    put_count(&mut bytes, snapshot.symbols.len(), "semantic symbol count")?;
    put_count(&mut bytes, snapshot.calls.len(), "semantic call count")?;
    put_count(&mut bytes, snapshot.imports.len(), "semantic import count")?;
    put_count(
        &mut bytes,
        snapshot.dependencies.len(),
        "semantic dependency count",
    )?;
    put_count(
        &mut bytes,
        snapshot.fingerprints.len(),
        "semantic fingerprint count",
    )?;

    for symbol in snapshot.symbols.values() {
        bytes.extend_from_slice(symbol.id.as_bytes());
        put_string(&mut bytes, &symbol.qualified_name)?;
        bytes.push(language_to_byte(symbol.language));
        put_location(&mut bytes, &symbol.definition);
        bytes.extend_from_slice(symbol.semantic_fingerprint.as_bytes());
        put_count(
            &mut bytes,
            symbol.references.len(),
            "symbol reference count",
        )?;
        for reference in &symbol.references {
            put_location(&mut bytes, &reference.location);
            put_string(&mut bytes, &reference.kind)?;
        }
    }
    for edge in &snapshot.calls {
        bytes.extend_from_slice(edge.caller.as_bytes());
        put_optional_symbol(&mut bytes, edge.callee);
        put_string(&mut bytes, &edge.target_hint)?;
        put_optional_string(&mut bytes, edge.unresolved_reason.as_deref())?;
    }
    for import in &snapshot.imports {
        bytes.extend_from_slice(import.owner_file.as_bytes());
        put_string(&mut bytes, &import.target)?;
        put_optional_file(&mut bytes, import.resolved_file);
    }
    for dependency in &snapshot.dependencies {
        bytes.extend_from_slice(dependency.owner_file.as_bytes());
        put_string(&mut bytes, &dependency.target)?;
        put_optional_file(&mut bytes, dependency.resolved_file);
    }
    for fingerprint in snapshot.fingerprints.values() {
        bytes.extend_from_slice(fingerprint.file_id.as_bytes());
        put_fingerprint_inputs(&mut bytes, &fingerprint.inputs);
    }
    let checksum = ContentHash::digest(&bytes);
    bytes.extend_from_slice(checksum.as_bytes());
    Ok(bytes)
}

fn decode(bytes: &[u8]) -> ZxResult<SemanticIndexSnapshot> {
    if bytes.len() < 4 + 2 + 2 + 8 + 8 + 5 * 4 + 32 {
        return Err(corrupt("semantic index artifact is truncated"));
    }
    let (body, stored_checksum) = bytes.split_at(bytes.len() - 32);
    if ContentHash::digest(body).as_bytes() != stored_checksum {
        return Err(corrupt("semantic index checksum mismatch"));
    }
    let mut reader = Reader::new(body);
    if reader.take(4)? != SEMANTIC_MAGIC {
        return Err(corrupt("semantic index magic mismatch"));
    }
    if reader.u16()? != SEMANTIC_SCHEMA_MAJOR || reader.u16()? != SEMANTIC_SCHEMA_MINOR {
        return Err(corrupt("unsupported semantic index schema"));
    }
    let generation = reader.u64()?;
    let workspace_generation = reader.u64()?;
    let symbol_count = reader.count()?;
    let call_count = reader.count()?;
    let import_count = reader.count()?;
    let dependency_count = reader.count()?;
    let fingerprint_count = reader.count()?;

    let mut symbols = Vec::with_capacity(symbol_count.min(1_024));
    for _ in 0..symbol_count {
        let id = SymbolId::from_bytes(reader.array()?);
        let qualified_name = reader.string()?;
        let language = language_from_byte(reader.u8()?)?;
        let definition = reader.location()?;
        let semantic_fingerprint = ContentHash::from_bytes(reader.array()?);
        let reference_count = reader.count()?;
        let mut references = Vec::with_capacity(reference_count.min(1_024));
        for _ in 0..reference_count {
            references.push(SemanticReferenceRecord {
                location: reader.location()?,
                kind: reader.string()?,
            });
        }
        symbols.push(SemanticSymbolRecord {
            id,
            qualified_name,
            language,
            definition,
            references,
            semantic_fingerprint,
        });
    }

    let mut calls = Vec::with_capacity(call_count.min(1_024));
    for _ in 0..call_count {
        calls.push(SemanticCallEdge {
            caller: SymbolId::from_bytes(reader.array()?),
            callee: reader.optional_symbol()?,
            target_hint: reader.string()?,
            unresolved_reason: reader.optional_string()?,
        });
    }
    let mut imports = Vec::with_capacity(import_count.min(1_024));
    for _ in 0..import_count {
        imports.push(SemanticImportRecord {
            owner_file: FileId::from_bytes(reader.array()?),
            target: reader.string()?,
            resolved_file: reader.optional_file()?,
        });
    }
    let mut dependencies = Vec::with_capacity(dependency_count.min(1_024));
    for _ in 0..dependency_count {
        dependencies.push(SemanticDependencyRecord {
            owner_file: FileId::from_bytes(reader.array()?),
            target: reader.string()?,
            resolved_file: reader.optional_file()?,
        });
    }
    let mut fingerprints = Vec::with_capacity(fingerprint_count.min(1_024));
    for _ in 0..fingerprint_count {
        fingerprints.push(SemanticFileFingerprint {
            file_id: FileId::from_bytes(reader.array()?),
            inputs: reader.fingerprint_inputs()?,
        });
    }
    if !reader.is_empty() {
        return Err(corrupt("semantic index artifact has trailing payload"));
    }
    Ok(SemanticIndexSnapshot::with_generation(
        generation,
        workspace_generation,
        symbols,
        calls,
        imports,
        dependencies,
        fingerprints,
    ))
}

fn put_location(bytes: &mut Vec<u8>, location: &SemanticLocation) {
    bytes.extend_from_slice(location.file_id.as_bytes());
    put_u64(bytes, location.byte_start);
    put_u64(bytes, location.byte_end);
}

fn put_fingerprint_inputs(bytes: &mut Vec<u8>, inputs: &SemanticFingerprintInputs) {
    for hash in [
        inputs.source,
        inputs.dependencies,
        inputs.compiler_flags,
        inputs.features,
        inputs.target,
        inputs.manifests,
        inputs.generated_inputs,
        inputs.macros,
        inputs.toolchain,
        inputs.build_configuration,
        inputs.environment,
    ] {
        bytes.extend_from_slice(hash.as_bytes());
    }
}

fn put_optional_symbol(bytes: &mut Vec<u8>, value: Option<SymbolId>) {
    if let Some(value) = value {
        bytes.push(1);
        bytes.extend_from_slice(value.as_bytes());
    } else {
        bytes.push(0);
    }
}

fn put_optional_file(bytes: &mut Vec<u8>, value: Option<FileId>) {
    if let Some(value) = value {
        bytes.push(1);
        bytes.extend_from_slice(value.as_bytes());
    } else {
        bytes.push(0);
    }
}

fn put_optional_string(bytes: &mut Vec<u8>, value: Option<&str>) -> ZxResult<()> {
    if let Some(value) = value {
        bytes.push(1);
        put_string(bytes, value)?;
    } else {
        bytes.push(0);
    }
    Ok(())
}

fn put_string(bytes: &mut Vec<u8>, value: &str) -> ZxResult<()> {
    if value.len() > MAX_STRING_BYTES {
        return Err(corrupt("semantic index string exceeds configured limit"));
    }
    let length = u32::try_from(value.len())
        .map_err(|_| corrupt("semantic index string length does not fit u32"))?;
    put_u32(bytes, length);
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

fn put_count(bytes: &mut Vec<u8>, count: usize, label: &str) -> ZxResult<()> {
    if count > MAX_RECORDS {
        return Err(corrupt(format!("{label} exceeds configured limit")));
    }
    put_u32(
        bytes,
        u32::try_from(count).map_err(|_| corrupt(format!("{label} does not fit u32")))?,
    );
    Ok(())
}

fn put_u16(bytes: &mut Vec<u8>, value: u16) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut Vec<u8>, value: u64) {
    bytes.extend_from_slice(&value.to_le_bytes());
}

struct Reader<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> Reader<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, cursor: 0 }
    }

    fn is_empty(&self) -> bool {
        self.cursor == self.bytes.len()
    }

    fn take(&mut self, length: usize) -> ZxResult<&'a [u8]> {
        let end = self
            .cursor
            .checked_add(length)
            .ok_or_else(|| corrupt("semantic index offset overflow"))?;
        let value = self
            .bytes
            .get(self.cursor..end)
            .ok_or_else(|| corrupt("semantic index artifact is truncated"))?;
        self.cursor = end;
        Ok(value)
    }

    fn array<const N: usize>(&mut self) -> ZxResult<[u8; N]> {
        self.take(N)?
            .try_into()
            .map_err(|_| corrupt("semantic index fixed-width field is truncated"))
    }

    fn u8(&mut self) -> ZxResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> ZxResult<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> ZxResult<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> ZxResult<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    fn count(&mut self) -> ZxResult<usize> {
        let count = self.u32()? as usize;
        if count > MAX_RECORDS {
            return Err(corrupt(
                "semantic index record count exceeds configured limit",
            ));
        }
        Ok(count)
    }

    fn string(&mut self) -> ZxResult<String> {
        let length = self.u32()? as usize;
        if length > MAX_STRING_BYTES {
            return Err(corrupt("semantic index string exceeds configured limit"));
        }
        let bytes = self.take(length)?;
        String::from_utf8(bytes.to_vec())
            .map_err(|_| corrupt("semantic index string is not valid UTF-8"))
    }

    fn optional_string(&mut self) -> ZxResult<Option<String>> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.string().map(Some),
            _ => Err(corrupt("invalid semantic optional-string tag")),
        }
    }

    fn optional_symbol(&mut self) -> ZxResult<Option<SymbolId>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(SymbolId::from_bytes(self.array()?))),
            _ => Err(corrupt("invalid semantic optional-symbol tag")),
        }
    }

    fn optional_file(&mut self) -> ZxResult<Option<FileId>> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(FileId::from_bytes(self.array()?))),
            _ => Err(corrupt("invalid semantic optional-file tag")),
        }
    }

    fn location(&mut self) -> ZxResult<SemanticLocation> {
        let file_id = FileId::from_bytes(self.array()?);
        let byte_start = self.u64()?;
        let byte_end = self.u64()?;
        if byte_start > byte_end {
            return Err(corrupt("semantic location has inverted byte range"));
        }
        Ok(SemanticLocation {
            file_id,
            byte_start,
            byte_end,
        })
    }

    fn fingerprint_inputs(&mut self) -> ZxResult<SemanticFingerprintInputs> {
        Ok(SemanticFingerprintInputs {
            source: ContentHash::from_bytes(self.array()?),
            dependencies: ContentHash::from_bytes(self.array()?),
            compiler_flags: ContentHash::from_bytes(self.array()?),
            features: ContentHash::from_bytes(self.array()?),
            target: ContentHash::from_bytes(self.array()?),
            manifests: ContentHash::from_bytes(self.array()?),
            generated_inputs: ContentHash::from_bytes(self.array()?),
            macros: ContentHash::from_bytes(self.array()?),
            toolchain: ContentHash::from_bytes(self.array()?),
            build_configuration: ContentHash::from_bytes(self.array()?),
            environment: ContentHash::from_bytes(self.array()?),
        })
    }
}

fn corrupt(message: impl Into<String>) -> ZxError {
    ZxError::new(ErrorCode::IndexCorrupted, message, Recoverability::Repair)
}

#[cfg(test)]
mod decode_tests {
    use super::*;

    #[test]
    fn corrupt_large_semantic_count_does_not_require_large_preallocation() {
        let mut body = Vec::new();
        body.extend_from_slice(SEMANTIC_MAGIC);
        body.extend_from_slice(&SEMANTIC_SCHEMA_MAJOR.to_le_bytes());
        body.extend_from_slice(&SEMANTIC_SCHEMA_MINOR.to_le_bytes());
        body.extend_from_slice(&1_u64.to_le_bytes());
        body.extend_from_slice(&1_u64.to_le_bytes());
        body.extend_from_slice(&u32::try_from(MAX_RECORDS).unwrap().to_le_bytes());
        for _ in 0..4 {
            body.extend_from_slice(&0_u32.to_le_bytes());
        }
        let checksum = ContentHash::digest(&body);
        body.extend_from_slice(checksum.as_bytes());

        let error = decode(&body).unwrap_err();
        assert_eq!(error.code, ErrorCode::IndexCorrupted);
    }
}
