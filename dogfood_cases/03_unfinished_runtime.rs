#[derive(Debug, Clone, Copy)]
pub enum RecoveryAction {
    Resume,
    RollBack,
}

pub fn recover_interrupted_transaction(needs_rollback: bool) -> RecoveryAction {
    if needs_rollback {
        todo!("restore the pre-commit journal before reopening the workspace");
    }

    unimplemented!("resume path must validate the durable generation first")
}
