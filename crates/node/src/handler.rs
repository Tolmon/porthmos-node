//! The one way into a module: authorise, validate, bound, circuit-break, translate errors, audit.
//!
//! The caller's `subject` and roles must already be established; the handler checks what they may do, not who
//! they are. Every call it lets through is in the audit log; so are its refusals, up to a share per subject.

use std::{future::Future, sync::Mutex, time::Duration};

use porthmos_api::MAX_MESSAGE_BYTES;
use porthmos_audit::{Actor, AuditLog, Entry, Outcome};
use porthmos_error::Error;
use porthmos_ops::{Decision, Grants, Operation, Policy, Risk, Subject, SubjectKind};
use serde_json::{Value, json};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout},
};

use crate::refusals::Refusals;

/// A module's engine, as its handler sees it.
pub trait Engine {
    /// The risk of an operation, or `None` when the module does not have it.
    fn risk(&self, operation: &str) -> Option<Risk>;

    /// Refuses input the engine must never see. A rejection here does not count against the module.
    fn check(&self, operation: &Operation) -> Result<(), Error>;

    /// Must not block its thread, or the time limit cannot stop the wait.
    fn run(&self, operation: &Operation) -> impl Future<Output = Result<Value, Error>>;
}

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The longest one call may take. Keep it under the caller's own deadline, or a hang is never counted.
    pub time: Duration,
    /// Calls running at once; one more is refused, not queued.
    pub concurrent: usize,
    /// Failures in a row that open the circuit.
    pub failures: u32,
    /// How long an open circuit refuses before it lets one call try.
    pub cooldown: Duration,
}

#[derive(Default)]
struct Breaker {
    failures: u32,
    retry_at: Option<Instant>,
}

pub struct Handler<E> {
    module: &'static str,
    engine: E,
    grants: Grants,
    policy: Policy,
    limits: Limits,
    slots: Semaphore,
    breaker: Mutex<Breaker>,
    log: AuditLog,
    refusals: Refusals,
}

impl<E: Engine> Handler<E> {
    pub fn new(module: &'static str, engine: E, grants: Grants, policy: Policy, limits: Limits, log: AuditLog) -> Self {
        let slots = Semaphore::new(limits.concurrent);
        Self {
            module,
            engine,
            grants,
            policy,
            limits,
            slots,
            breaker: Mutex::default(),
            refusals: Refusals::new(log.clone()),
            log,
        }
    }

    pub fn engine(&self) -> &E {
        &self.engine
    }

    /// Runs one operation, if the subject may and the module can. The engine's risk replaces the caller's.
    ///
    /// shortcut: a caller that gives up first leaves only the `requested` entry and is not counted.
    pub async fn call(&self, mut operation: Operation) -> Result<Value, Error> {
        let _slot = match self.admit(&mut operation) {
            Ok(slot) => slot,
            Err(error) => {
                // The refusal stands whether or not it could be written down.
                let outcome = match error.code.as_ref() {
                    "node.unavailable" | "node.busy" => Outcome::Failed,
                    _ => Outcome::Denied,
                };
                if let Err(unwritten) = self.refuse(&operation, outcome, &error.code) {
                    tracing::error!("audit of a refusal failed: {}", unwritten.code);
                }
                return Err(error);
            }
        };
        // Written first: nothing runs that cannot be recorded.
        self.record(&operation, Outcome::Requested, None)?;
        let result = match timeout(self.limits.time, self.engine.run(&operation)).await {
            Ok(result) => result.map_err(|error| self.attributed(error)),
            Err(_) => Err(self.unavailable()),
        };
        {
            let mut breaker = self.breaker.lock().expect("no holder of the lock panics");
            match result {
                Ok(_) => *breaker = Breaker::default(),
                Err(_) => {
                    breaker.failures = breaker.failures.saturating_add(1);
                    if breaker.failures >= self.limits.failures {
                        breaker.retry_at = Some(Instant::now() + self.limits.cooldown);
                    }
                }
            }
        }
        match &result {
            Ok(_) => self.record(&operation, Outcome::Ok, None)?,
            Err(error) => self.record(&operation, Outcome::Failed, Some(&error.code))?,
        }
        result
    }

    /// Everything that is decided before the engine runs. Holds the returned slot while it does.
    fn admit(&self, operation: &mut Operation) -> Result<tokio::sync::SemaphorePermit<'_>, Error> {
        let risk = self.engine.risk(&operation.name);
        // An operation the module does not have is judged as the riskiest.
        operation.risk = risk.unwrap_or(Risk::Execute);
        if risk.is_none() {
            return Err(Error::new("node.unknown_operation").affects(self.module));
        }
        // The Node has no per-call mode: the roles' ceiling is the mode. It has no consent step either.
        match self.policy.decide(operation, Some(self.grants.ceiling(&operation.subject))) {
            Decision::Allow => {}
            Decision::NeedsConsent => return Err(Error::new("node.consent_required").affects(self.module)),
            Decision::Deny(why) => return Err(Error::new("node.denied").cause(why.as_str()).affects(self.module)),
        }
        if operation.args.to_string().len() > MAX_MESSAGE_BYTES {
            return Err(Error::new("node.input_too_large").affects(self.module));
        }
        self.engine.check(operation).map_err(|error| self.attributed(error))?;
        let slot = self.slots.try_acquire().map_err(|_| Error::new("node.busy").affects(self.module))?;
        // Last, so the one trial after a cooldown is not used up by a call that is refused anyway.
        let mut breaker = self.breaker.lock().expect("no holder of the lock panics");
        if let Some(retry_at) = breaker.retry_at {
            if Instant::now() < retry_at {
                return Err(self.unavailable());
            }
            breaker.retry_at = Some(Instant::now() + self.limits.cooldown);
        }
        Ok(slot)
    }

    fn attributed(&self, error: Error) -> Error {
        if error.affects.is_empty() { error.affects(self.module) } else { error }
    }

    fn unavailable(&self) -> Error {
        Error::new("node.unavailable").affects(self.module).fix("node.try_later")
    }

    fn record(&self, operation: &Operation, outcome: Outcome, code: Option<&str>) -> Result<(), Error> {
        append(&self.log, &operation.subject, &operation.name, outcome, payload(operation, code))
    }

    fn refuse(&self, operation: &Operation, outcome: Outcome, code: &str) -> Result<(), Error> {
        let subject = &operation.subject;
        let payload = payload(operation, Some(code));
        self.refusals.append(&subject.label(), subject, &operation.name, outcome, payload)
    }
}

/// Only the code of an error: its cause can repeat input or a secret.
fn payload(operation: &Operation, code: Option<&str>) -> Value {
    let subject = &operation.subject;
    json!({
        "subject": subject.label(),
        "on_behalf_of": subject.on_behalf_of,
        "device": subject.device,
        "resource": operation.resource,
        "code": code,
    })
}

/// shortcut: appends block on `fsync`; move them off the runtime once one Node serves enough calls to notice.
pub(crate) fn append(
    log: &AuditLog, subject: &Subject, action: &str, outcome: Outcome, payload: Value,
) -> Result<(), Error> {
    // The log knows no API client; the payload's `subject` keeps the true kind.
    let actor = match subject.kind {
        SubjectKind::User => Actor::User,
        SubjectKind::System => Actor::System,
        SubjectKind::Agent | SubjectKind::ApiClient => Actor::Agent(subject.id.clone()),
    };
    log.append(Entry::new(actor, action, outcome).with_payload(payload))?;
    Ok(())
}
