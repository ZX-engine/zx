# Phase 3 low-level search and context

## API and deterministic ordering

`zx-search` owns a small machine-oriented API:

- `SearchRequest`: query, mode, scope, metadata filters, limit, and offset.
- `SearchResponse`: bounded matches, `has_more`, index generation, skipped-file reasons, and I/O statistics.
- `SearchMatch`: `FileId`, relative path, half-open byte range, one-based line/column positions, indexed content hash, matched-byte hash, and containing `BlockId` when one exists.
- `context(file_id, first_line, last_line)` and `context_from_match(match, before, after)`: explicit source retrieval only.

Results are ordered by relative path, then start byte, then end byte. The implementation obtains files from the path-ordered immutable `IndexSnapshot` and occurrences from left-to-right non-overlapping string matches. There is no relevance score, probabilistic ranking, semantic inference, or AI behavior.

`limit` is bounded to 10,000 and `offset` to 10,000,000. Search stops after finding one result beyond the requested page and reports `has_more`; it does not build an unbounded complete result vector.

## Search modes

`Exact` is case-sensitive Unicode text equality. `ExactCaseInsensitive` applies Rust's deterministic Unicode lowercase mapping to query and source characters while retaining a map back to exact source byte ranges. This is lowercase matching, not locale-specific collation or a semantic language comparison.

Regex is not implemented. It was optional for Phase 3, and omitting it avoids a second complexity/resource-limit surface. Search is generic text search; no language parser or AST exists.

## Scopes and filters

Scopes are Project, relative Directory, one File ID, multiple File IDs, or indexed Block IDs. Filters intersect the scope using relative include prefixes, relative exclude prefixes, file IDs, file kinds, and generic language hints. All path selectors reject absolute, prefix/root, and parent components before consulting indexed metadata.

The index is the only candidate catalog. Ignored files never become candidates. Binary records are returned as structured skips and are not opened. Unknown/non-searchable encodings are skipped or rejected rather than guessed. Project search opens each eligible text candidate whose bytes the engine cannot already rule out from trigram postings (below); narrower scopes and filters reduce those reads exactly.

## Trigram postings pre-filter (D2)

Text records whose body is UTF-8 (optionally BOM-marked) store a bounded, deduplicated, ascending list of the 3-byte window values occurring in exactly the bytes the scan hashed. Derived from the same verified bytes as the content hash, postings reuse under the identical incremental-scan trust contract.

For case-sensitive `Exact` searches over such records, a needle cannot occur where any of its own 3-byte windows (`windows(3)` of the needle bytes) is absent from a record's postings. Pruning additionally requires the scan-same metadata gate (`size`, `modified_at`, `filesystem_identity`), and is evaluated only after postings say "absent". A pruned candidate is counted in `SearchStatistics::files_pruned` (via `zx-protocol` response statistics, protocol minor 12); it is not opened and never yields a skip entry. False-positive trigram coverage (windows present, needle absent) is correct behavior: the file is simply opened and verified.

Never pruned: case-insensitive mode (postings are case-sensitive byte windows and the fold is full Unicode, not ASCII), needles shorter than 3 bytes, UTF-16 bodies (a UTF-8 needle cannot be byte-verified against them), non-text records, records with `Unknown` postings, and candidates whose metadata gate fails — those follow the existing stale-detection path. Postings are bounded at 16,384 entries; bodies that would exceed the bound carry `Unknown` postings instead of failing the scan.

Incremental warming keeps posts honest: warmed records keep their previous postings verbatim because the gate proves the bytes unchanged, so a workspace transitioned from an older artifact without postings adopts Known postings for changed files first and for all records on its next explicit rebuild.

## Encoding, positions, and context

Search decodes the Phase 2 supported formats: UTF-8, UTF-8 BOM, and BOM-marked UTF-16 LE/BE. Each decoded character retains its original byte start/end, so matches remain directly usable by Phase 2 range reads. Lines use the persisted LF/CRLF/CR/mixed line map. Columns are one-based Unicode scalar positions; byte ranges remain authoritative.

Search responses contain no snippets. Context is a separate call returning only explicitly requested original bytes and metadata. It preserves BOMs and line endings and does not normalize, summarize, explain, or duplicate source persistently.

## Stale state and concurrency

A search holds one immutable `Arc<IndexSnapshot>`. Every source read supplies the expected ID, relative path, and content hash to `zx-index`; publication, rename, replacement, deletion, or byte changes produce `IndexStale` instead of mixed-generation results. Matches carry path and content hash. `context_from_match` validates both before reading and never relocates an old result.

Concurrent searches may use the old or new complete index generation. Phase 2's atomic snapshot publication prevents partial records. Search stores no mutable project index and creates no persistent search database.

## Resource and product boundaries

Queries, pages, offsets, and context lines are bounded. Responses report candidate files, files opened, and source bytes read. Whole candidate files are held only for the duration of that file's search; project contents are not cached. Exact context range validation may stream its source file twice through the Phase 2 stale-checking API.

Phase 3 contains no regex, watcher, symbol search, parser, semantic search, embeddings, vector database, summarization, token counting, LLM, protocol runtime, editing, or autonomous decision-making.
