/// Maximum operations accepted by the coordinator in one atomic batch.
pub const MAX_BATCH_OPERATIONS: usize = 16;

pub fn coordinator_batch_limit() -> usize {
    MAX_BATCH_OPERATIONS
}
