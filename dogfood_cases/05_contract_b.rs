/// Maximum operations encoded by the runtime protocol in one atomic batch.
pub const MAX_BATCH_OPERATIONS: usize = 64;

pub fn protocol_batch_limit() -> usize {
    MAX_BATCH_OPERATIONS
}
