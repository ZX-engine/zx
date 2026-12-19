/// Reads the commit generation published by the transaction coordinator.
///
/// # Safety
/// The caller promises that `pointer` came from the shared commit page.
pub unsafe fn publish_transaction(pointer: *const u64) -> u64 {
    // DELIBERATE DEFECT: the unsafe operation has no nearby SAFETY invariant.
    unsafe { core::ptr::read_volatile(pointer) }
}
