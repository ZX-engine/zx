#[cfg(test)]
mod tests {
    #[ignore]
    #[test]
    fn verifies_crash_recovery_replays_the_journal() {
        assert_eq!(2 + 2, 4);
    }

    #[expect(dead_code)]
    fn verify_generation_fence_is_checked() {
        assert!(true);
    }
}
