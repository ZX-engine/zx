//! Opt-in inventory reporting (`IGNORE-INVENTORY`).
//!
//! `build_inventory` walks the workspace with the capability boundary using
//! **only directory enumeration and symlink metadata** — it never opens or
//! reads file contents — and classifies every entry through the active
//! [`IgnoreRules`]. Unlike the scan walk, it descends into ignored, hidden,
//! generated, and system subtrees once, on purpose: the point of the report is
//! to show how many bytes live inside excluded paths so retention decisions can
//! be made explicitly. It never mutates anything.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BinaryHeap},
    path::PathBuf,
};

use zx_fs::WorkspaceFs;
use zx_project::{IgnoreRules, PathDisposition};
use zx_types::{FileKind, ZxResult};

/// File/byte totals accumulated for one [`PathDisposition`] bucket.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InventoryBucket {
    pub files: u64,
    pub bytes: u64,
}

impl InventoryBucket {
    fn record(&mut self, bytes: u64) {
        self.files += 1;
        self.bytes += bytes;
    }
}

/// Totals for one top-level directory group. Files at the workspace root are
/// grouped under their own file name (they are their own top-level entry).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryGroup {
    pub name: String,
    pub files: u64,
    pub bytes: u64,
    pub included_files: u64,
    pub included_bytes: u64,
}

/// One of the largest indexable files.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InventoryLargest {
    pub relative_path: PathBuf,
    pub bytes: u64,
}

/// Metadata-only size and disposition summary, independent of any scan state.
///
/// `included` is what a scan would index; every other bucket reports bytes
/// deliberately excluded by rules or fixed classification.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IndexInventory {
    /// Published snapshot generation, when one is loaded (None when missing).
    pub published_generation: Option<u64>,
    /// Published snapshot record count, when one is loaded.
    pub published_files: Option<usize>,
    pub included: InventoryBucket,
    pub ignored: InventoryBucket,
    pub generated: InventoryBucket,
    pub binary: InventoryBucket,
    pub hidden: InventoryBucket,
    pub system: InventoryBucket,
    /// Directory entries the inventory walk enumerated (the root itself is
    /// not counted).
    pub directories: u64,
    /// Sorted by descending `included_bytes`, then by name.
    pub top_level: Vec<InventoryGroup>,
    /// Sorted by descending size, capped at the requested `largest` count.
    pub largest_included: Vec<InventoryLargest>,
}

/// Walks the workspace once and classifies every entry into the report.
///
/// The walk follows directories but is careful to classify directory paths as
/// well (they anchor the report even before any descendant file is counted), and
/// it never follows symlinks, so cycles are impossible.
///
/// # Errors
///
/// Returns structured filesystem errors when capability-bound enumeration
/// fails; nothing is mutated and no file content is read.
pub fn build_inventory(
    filesystem: &WorkspaceFs,
    rules: &IgnoreRules,
    largest_limit: usize,
) -> ZxResult<IndexInventory> {
    let mut inventory = IndexInventory::default();
    let mut groups: BTreeMap<String, InventoryGroup> = BTreeMap::new();
    let mut largest: BinaryHeap<Reverse<(u64, PathBuf)>> = BinaryHeap::new();
    let mut pending = vec![PathBuf::from(".")];

    while let Some(directory) = pending.pop() {
        for entry in filesystem.read_directory_relative(&directory)? {
            let relative = entry.relative_path;
            if entry.file_kind == FileKind::Directory {
                inventory.directories += 1;
                pending.push(relative);
                continue;
            }
            let bytes = entry.metadata.as_ref().map_or(0, |metadata| metadata.size);
            let disposition = rules.classify(&relative);
            disposition_bucket(disposition, &mut inventory).record(bytes);
            record_group(&mut groups, &relative, disposition, bytes);
            if disposition == PathDisposition::Included && largest_limit > 0 {
                largest.push(Reverse((bytes, relative)));
                if largest.len() > largest_limit {
                    largest.pop();
                }
            }
        }
    }

    let mut top_level: Vec<InventoryGroup> = groups.into_values().collect();
    top_level.sort_by(|left, right| {
        right
            .included_bytes
            .cmp(&left.included_bytes)
            .then_with(|| left.name.cmp(&right.name))
    });

    let mut largest_included: Vec<InventoryLargest> = largest
        .into_iter()
        .map(|Reverse((bytes, path))| InventoryLargest {
            relative_path: path,
            bytes,
        })
        .collect();
    largest_included.sort_by(|left, right| {
        right
            .bytes
            .cmp(&left.bytes)
            .then_with(|| left.relative_path.cmp(&right.relative_path))
    });

    inventory.top_level = top_level;
    inventory.largest_included = largest_included;
    Ok(inventory)
}

fn disposition_bucket(
    disposition: PathDisposition,
    inventory: &mut IndexInventory,
) -> &mut InventoryBucket {
    match disposition {
        PathDisposition::Included => &mut inventory.included,
        PathDisposition::Ignored => &mut inventory.ignored,
        PathDisposition::Generated => &mut inventory.generated,
        PathDisposition::Binary => &mut inventory.binary,
        PathDisposition::Hidden => &mut inventory.hidden,
        PathDisposition::System => &mut inventory.system,
    }
}

fn record_group(
    groups: &mut BTreeMap<String, InventoryGroup>,
    relative: &std::path::Path,
    disposition: PathDisposition,
    bytes: u64,
) {
    let first = relative
        .components()
        .next()
        .map(|component| component.as_os_str().to_string_lossy().into_owned());
    if let Some(name) = first {
        let group = groups
            .entry(name.clone())
            .or_insert_with(|| InventoryGroup {
                name,
                files: 0,
                bytes: 0,
                included_files: 0,
                included_bytes: 0,
            });
        group.files += 1;
        group.bytes += bytes;
        if disposition == PathDisposition::Included {
            group.included_files += 1;
            group.included_bytes += bytes;
        }
    }
}
