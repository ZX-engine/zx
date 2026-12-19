use crate::{
    Lifecycle, RuntimeConfig, RuntimeError, RuntimeErrorCode, RuntimeMetrics,
    RuntimeMetricsSnapshot, RuntimeResult, RuntimeState,
};
use std::{
    path::Path,
    sync::{
        Arc, Condvar, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use zx_core::{MetadataState, ProjectIndex, TransactionEngine, WorkspaceSession, ZXEngine};
use zx_protocol::{
    PROTOCOL_VERSION, ProtocolDispatcher, ProtocolError, ProtocolErrorCode, ProtocolRequest,
    ProtocolResponse, RequestOperation, ResponseOutcome, ResponseResult,
};
use zx_types::{Deadline, Recoverability, WorkspaceId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuntimeHealth {
    Ready,
    Busy,
    Stopping,
    Stopped,
    Failed,
}

#[derive(Debug)]
pub(crate) struct RuntimeReply {
    pub response: ProtocolResponse,
    pub shutdown_requested: bool,
}

#[derive(Clone, Debug)]
pub struct Runtime {
    inner: Arc<RuntimeInner>,
}

#[derive(Debug)]
struct RuntimeInner {
    config: RuntimeConfig,
    lifecycle: Lifecycle,
    accepting: AtomicBool,
    engine: Arc<ZXEngine>,
    session: Mutex<Option<WorkspaceSession>>,
    workspace_id: WorkspaceId,
    index: Arc<ProjectIndex>,
    dispatcher: ProtocolDispatcher,
    metrics: RuntimeMetrics,
    idle: Mutex<()>,
    idle_changed: Condvar,
}

impl Runtime {
    /// Initializes one long-lived runtime for an existing ZX workspace.
    ///
    /// # Errors
    ///
    /// Returns a structured runtime error when configuration, workspace
    /// metadata, recovery, index startup, or the startup deadline fails.
    pub fn start(config: RuntimeConfig) -> RuntimeResult<Self> {
        let started = Instant::now();
        config.validate()?;
        let engine = Arc::new(ZXEngine::default());
        // RuntimeConfig.workspace is an authorization boundary, not a project
        // discovery hint. Never inherit an ancestor `.zx` workspace here.
        let session = engine.open_workspace_exact(&config.workspace)?;
        if !matches!(session.metadata_state(), MetadataState::Valid(_)) {
            return Err(RuntimeError::new(
                RuntimeErrorCode::WorkspaceUnavailable,
                "runtime requires initialized, valid `.zx` workspace metadata",
            ));
        }
        session.configuration().validate()?;
        let workspace_id = session.id();
        let index = Arc::new(session.open_index()?);
        let recovery = TransactionEngine::new(Arc::clone(&index)).recover_all()?;
        index.scan()?;
        if started.elapsed() > config.startup_timeout {
            return Err(RuntimeError::new(
                RuntimeErrorCode::IdleTimeout,
                "runtime startup exceeded its configured timeout",
            ));
        }
        let runtime = Self {
            inner: Arc::new(RuntimeInner {
                dispatcher: ProtocolDispatcher::with_limits(
                    Arc::clone(&index),
                    config.protocol_limits,
                ),
                config,
                lifecycle: Lifecycle::new(),
                accepting: AtomicBool::new(true),
                engine,
                session: Mutex::new(Some(session)),
                workspace_id,
                index,
                metrics: RuntimeMetrics::default(),
                idle: Mutex::new(()),
                idle_changed: Condvar::new(),
            }),
        };
        runtime.inner.metrics.recovery_events.store(
            u64::try_from(recovery.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        runtime.inner.lifecycle.transition(RuntimeState::Ready)?;
        Ok(runtime)
    }

    #[must_use]
    pub fn state(&self) -> RuntimeState {
        self.inner.lifecycle.state()
    }

    #[must_use]
    pub fn health(&self) -> RuntimeHealth {
        match self.state() {
            RuntimeState::Starting | RuntimeState::Ready
                if self.inner.metrics.in_flight.load(Ordering::Acquire) > 0 =>
            {
                RuntimeHealth::Busy
            }
            RuntimeState::Starting | RuntimeState::Ready => RuntimeHealth::Ready,
            RuntimeState::Stopping => RuntimeHealth::Stopping,
            RuntimeState::Stopped => RuntimeHealth::Stopped,
            RuntimeState::Failed => RuntimeHealth::Failed,
        }
    }

    #[must_use]
    pub fn workspace_id(&self) -> WorkspaceId {
        self.inner.workspace_id
    }

    #[must_use]
    pub fn workspace_root(&self) -> &Path {
        &self.inner.config.workspace
    }

    #[must_use]
    pub fn index(&self) -> Arc<ProjectIndex> {
        Arc::clone(&self.inner.index)
    }

    #[must_use]
    pub fn config(&self) -> &RuntimeConfig {
        &self.inner.config
    }

    #[must_use]
    pub fn metrics(&self) -> RuntimeMetricsSnapshot {
        self.inner.metrics.snapshot()
    }

    #[must_use]
    pub fn is_accepting(&self) -> bool {
        self.inner.accepting.load(Ordering::Acquire) && self.state() == RuntimeState::Ready
    }

    pub(crate) fn dispatch_with_deadline(
        &self,
        request: ProtocolRequest,
        deadline: Deadline,
    ) -> RuntimeResult<RuntimeReply> {
        if !self.is_accepting() {
            return Err(RuntimeError::new(
                RuntimeErrorCode::InvalidStateTransition,
                "runtime is not accepting requests",
            ));
        }
        if matches!(request.operation, RequestOperation::RuntimeShutdown) {
            return Ok(RuntimeReply {
                response: ProtocolResponse {
                    version: PROTOCOL_VERSION,
                    request_id: request.request_id,
                    outcome: ResponseOutcome::Success(ResponseResult::Ack),
                },
                shutdown_requested: true,
            });
        }
        if matches!(request.operation, RequestOperation::Authenticate { .. }) {
            return Ok(RuntimeReply {
                response: rejected_control(&request),
                shutdown_requested: false,
            });
        }
        let _guard = WorkGuard::new(&self.inner);
        let response = self
            .inner
            .dispatcher
            .dispatch_with_deadline(request, deadline);
        if matches!(response.outcome, ResponseOutcome::Failure(_)) {
            self.inner
                .metrics
                .requests_failed
                .fetch_add(1, Ordering::Relaxed);
        }
        self.inner
            .metrics
            .requests_completed
            .fetch_add(1, Ordering::Relaxed);
        Ok(RuntimeReply {
            response,
            shutdown_requested: false,
        })
    }

    /// Executes one ordinary ZXWP request through the shared runtime dispatcher.
    /// Runtime-control operations remain transport-owned.
    ///
    /// # Errors
    ///
    /// Returns a state error when the runtime is not accepting work, or an
    /// invalid-configuration error for a transport-owned control operation.
    pub fn execute(&self, request: ProtocolRequest) -> RuntimeResult<ProtocolResponse> {
        self.execute_with_deadline(request, Deadline::unbounded())
    }

    /// Executes a request under an explicit cooperative deadline.
    ///
    /// # Errors
    ///
    /// Returns the same transport errors as [`Self::execute`]. An expired or
    /// canceled deadline produces a `Canceled` protocol failure response, not
    /// a transport error, so the caller can distinguish cancellation from
    /// connection problems while state stays consistent.
    pub fn execute_with_deadline(
        &self,
        request: ProtocolRequest,
        deadline: Deadline,
    ) -> RuntimeResult<ProtocolResponse> {
        if matches!(
            request.operation,
            RequestOperation::Authenticate { .. } | RequestOperation::RuntimeShutdown
        ) {
            return Err(RuntimeError::new(
                RuntimeErrorCode::InvalidConfiguration,
                "runtime control operations must use a transport connection",
            ));
        }
        Ok(self.dispatch_with_deadline(request, deadline)?.response)
    }

    /// Stops accepting work, drains in-flight operations, and closes resources.
    ///
    /// # Errors
    ///
    /// Returns a lifecycle or shutdown-timeout error when graceful draining
    /// cannot complete.
    pub fn shutdown(&self) -> RuntimeResult<()> {
        match self.state() {
            RuntimeState::Stopped | RuntimeState::Stopping => return Ok(()),
            RuntimeState::Failed => {
                self.inner.lifecycle.transition(RuntimeState::Stopped)?;
                return Ok(());
            }
            RuntimeState::Starting | RuntimeState::Ready => {}
        }
        self.inner.lifecycle.transition(RuntimeState::Stopping)?;
        self.inner.accepting.store(false, Ordering::Release);
        let deadline = Instant::now() + self.inner.config.shutdown_timeout;
        let mut idle = self
            .inner
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        while self.inner.metrics.in_flight.load(Ordering::Acquire) != 0 {
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                self.inner.lifecycle.transition(RuntimeState::Failed)?;
                return Err(RuntimeError::new(
                    RuntimeErrorCode::ShutdownTimeout,
                    "runtime shutdown timed out while safe work was in flight",
                ));
            };
            let waited = self
                .inner
                .idle_changed
                .wait_timeout(idle, remaining)
                .unwrap_or_else(PoisonError::into_inner);
            idle = waited.0;
        }
        drop(idle);
        if let Some(mut session) = self
            .inner
            .session
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            session.close();
        }
        self.inner.engine.shutdown();
        self.inner.lifecycle.transition(RuntimeState::Stopped)?;
        Ok(())
    }

    pub(crate) fn connection_opened(&self) {
        self.inner
            .metrics
            .connections_opened
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn connection_closed(&self) {
        self.inner
            .metrics
            .connections_closed
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn protocol_error(&self) {
        self.inner
            .metrics
            .protocol_errors
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn authentication_failure(&self) {
        self.inner
            .metrics
            .authentication_failures
            .fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn response_bytes(&self, bytes: usize) {
        self.inner
            .metrics
            .response_bytes
            .fetch_add(u64::try_from(bytes).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    pub(crate) fn request_timeout_observed(&self) {
        self.inner
            .metrics
            .request_timeouts_observed
            .fetch_add(1, Ordering::Relaxed);
    }
}

fn rejected_control(request: &ProtocolRequest) -> ProtocolResponse {
    ProtocolResponse {
        version: PROTOCOL_VERSION,
        request_id: request.request_id,
        outcome: ResponseOutcome::Failure(ProtocolError::new(
            ProtocolErrorCode::UnsupportedOperation,
            "authentication is valid only as the first IPC connection operation",
            Recoverability::Denied,
        )),
    }
}

struct WorkGuard<'a> {
    inner: &'a RuntimeInner,
}

impl<'a> WorkGuard<'a> {
    fn new(inner: &'a RuntimeInner) -> Self {
        inner
            .metrics
            .requests_started
            .fetch_add(1, Ordering::Relaxed);
        inner.metrics.in_flight.fetch_add(1, Ordering::AcqRel);
        Self { inner }
    }
}

impl Drop for WorkGuard<'_> {
    fn drop(&mut self) {
        if self.inner.metrics.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.inner.idle_changed.notify_all();
        }
    }
}
