//! Agent-first, bounded deep bug-search foundation for ZX.
//!
//! This crate deliberately separates defect discovery from repair. It emits
//! compact, source-state-bound findings and evidence that an AI agent can
//! inspect before editing through ZX's transactional mutation layer.
//!
//! # Ownership
//!
//! The implementation lives in [`zx_taint`], which owns the bug-search engine
//! together with the taint analysis and the shared evidence, feasibility,
//! cache, and semantic-state modules. This crate re-exports that single
//! implementation, so downstream crates depend on one code base instead of a
//! second copy that can drift away from the first without any signal.
//!
//! The public API of this crate is unchanged: every item that used to be
//! defined here is still reachable through the same path.

pub use zx_taint::*;
