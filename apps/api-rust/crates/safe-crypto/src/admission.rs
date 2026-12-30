#![forbid(unsafe_code)]

//! Server-side Argon2id DoS / OOM admission gate (HTTP `429 Too Many Requests`).
//!
//! Whenever a server endpoint ever executes memory-hard `Argon2id` verification,
//! this gate bounds both concurrent workers and waiting requests so an attacker
//! cannot exhaust server RAM or CPU.

use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

#[derive(Debug, Error, PartialEq, Eq)]
pub enum AdmissionError {
    #[error("server KDF queue full; retry later (HTTP 429)")]
    Busy429,
}

/// Bounded concurrency + bounded wait-queue admission controller for server KDF tasks.
#[derive(Clone, Debug)]
pub struct Argon2AdmissionGate {
    semaphore: Arc<Semaphore>,
    waiting: Arc<AtomicUsize>,
    max_queue: usize,
}

/// RAII permit released automatically when KDF execution finishes.
pub struct AdmissionPermit {
    _permit: OwnedSemaphorePermit,
}

impl Argon2AdmissionGate {
    /// Create a gate allowing at most `max_concurrent` parallel Argon2id tasks and
    /// at most `max_queue` additional waiting callers before immediately returning `Busy429`.
    #[must_use]
    pub fn new(max_concurrent: usize, max_queue: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_concurrent.max(1))),
            waiting: Arc::new(AtomicUsize::new(0)),
            max_queue,
        }
    }

    /// Try to acquire immediately or wait within `max_queue`; otherwise reject with `Busy429`.
    pub async fn acquire(&self) -> Result<AdmissionPermit, AdmissionError> {
        if let Ok(permit) = self.semaphore.clone().try_acquire_owned() {
            return Ok(AdmissionPermit { _permit: permit });
        }

        let prev = self.waiting.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max_queue {
            self.waiting.fetch_sub(1, Ordering::AcqRel);
            return Err(AdmissionError::Busy429);
        }

        struct WaitGuard<'a>(&'a AtomicUsize);
        impl Drop for WaitGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        let _guard = WaitGuard(&self.waiting);

        let permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| AdmissionError::Busy429)?;
        Ok(AdmissionPermit { _permit: permit })
    }
}
