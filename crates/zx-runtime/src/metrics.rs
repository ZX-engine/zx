use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RuntimeMetricsSnapshot {
    pub connections_opened: u64,
    pub connections_closed: u64,
    pub requests_started: u64,
    pub requests_completed: u64,
    pub requests_failed: u64,
    pub request_timeouts_observed: u64,
    pub protocol_errors: u64,
    pub authentication_failures: u64,
    pub response_bytes: u64,
    pub recovery_events: u64,
    pub in_flight: usize,
}

#[derive(Debug, Default)]
pub(crate) struct RuntimeMetrics {
    pub connections_opened: AtomicU64,
    pub connections_closed: AtomicU64,
    pub requests_started: AtomicU64,
    pub requests_completed: AtomicU64,
    pub requests_failed: AtomicU64,
    pub request_timeouts_observed: AtomicU64,
    pub protocol_errors: AtomicU64,
    pub authentication_failures: AtomicU64,
    pub response_bytes: AtomicU64,
    pub recovery_events: AtomicU64,
    pub in_flight: AtomicUsize,
}

impl RuntimeMetrics {
    pub fn snapshot(&self) -> RuntimeMetricsSnapshot {
        RuntimeMetricsSnapshot {
            connections_opened: self.connections_opened.load(Ordering::Relaxed),
            connections_closed: self.connections_closed.load(Ordering::Relaxed),
            requests_started: self.requests_started.load(Ordering::Relaxed),
            requests_completed: self.requests_completed.load(Ordering::Relaxed),
            requests_failed: self.requests_failed.load(Ordering::Relaxed),
            request_timeouts_observed: self.request_timeouts_observed.load(Ordering::Relaxed),
            protocol_errors: self.protocol_errors.load(Ordering::Relaxed),
            authentication_failures: self.authentication_failures.load(Ordering::Relaxed),
            response_bytes: self.response_bytes.load(Ordering::Relaxed),
            recovery_events: self.recovery_events.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Acquire),
        }
    }
}
