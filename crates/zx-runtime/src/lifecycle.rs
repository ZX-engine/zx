use crate::{RuntimeError, RuntimeErrorCode, RuntimeResult};
use std::sync::{Mutex, PoisonError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeState {
    Starting,
    Ready,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug)]
pub(crate) struct Lifecycle {
    state: Mutex<RuntimeState>,
}

impl Lifecycle {
    pub const fn new() -> Self {
        Self {
            state: Mutex::new(RuntimeState::Starting),
        }
    }

    pub fn state(&self) -> RuntimeState {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn transition(&self, next: RuntimeState) -> RuntimeResult<()> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let valid = matches!(
            (*state, next),
            (
                RuntimeState::Starting,
                RuntimeState::Ready | RuntimeState::Failed
            ) | (
                RuntimeState::Ready,
                RuntimeState::Stopping | RuntimeState::Failed
            ) | (
                RuntimeState::Stopping,
                RuntimeState::Stopped | RuntimeState::Failed
            ) | (RuntimeState::Failed, RuntimeState::Stopped)
        );
        if !valid {
            return Err(RuntimeError::new(
                RuntimeErrorCode::InvalidStateTransition,
                format!("invalid runtime transition from {state:?} to {next:?}"),
            ));
        }
        *state = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifecycle_rejects_invalid_transitions() {
        let lifecycle = Lifecycle::new();
        lifecycle.transition(RuntimeState::Ready).unwrap();
        assert_eq!(
            lifecycle
                .transition(RuntimeState::Stopped)
                .unwrap_err()
                .code,
            RuntimeErrorCode::InvalidStateTransition
        );
        lifecycle.transition(RuntimeState::Stopping).unwrap();
        lifecycle.transition(RuntimeState::Stopped).unwrap();
    }
}
