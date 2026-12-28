use std::{
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};

use porthmos_audit::{AuditLog, Outcome, Record, read};
use porthmos_error::Error;
use porthmos_node::handler::{Engine, Handler, Limits};
use porthmos_ops::{CommandRules, Grant, Grants, Mode, Operation, Policy, Risk, Subject, Tier};
use serde_json::{Value, json};

const LIMITS: Limits =
    Limits { time: Duration::from_millis(100), concurrent: 2, failures: 2, cooldown: Duration::from_millis(300) };

#[derive(Default)]
struct Logs {
    runs: AtomicUsize,
}

impl Engine for Logs {
    fn risk(&self, operation: &str) -> Option<Risk> {
        match operation {
            "logs.search" | "logs.slow" | "logs.broken" => Some(Risk::Read),
            "logs.delete" => Some(Risk::Execute),
            _ => None,
        }
    }

    fn check(&self, operation: &Operation) -> Result<(), Error> {
        if operation.args["bad"] == true { Err(Error::new("logs.bad_query")) } else { Ok(()) }
    }

    async fn run(&self, operation: &Operation) -> Result<Value, Error> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        match operation.name.as_str() {
            "logs.slow" => std::future::pending().await,
            "logs.broken" => Err(Error::new("logs.disk_failed").cause("sector 7")),
            _ => Ok(json!("found")),
        }
    }
}

struct Node {
    dir: tempfile::TempDir,
    handler: Handler<Logs>,
}

fn node(policy: Policy) -> Node {
    let dir = tempfile::tempdir().unwrap();
    let log = AuditLog::open(&dir.path().join("audit.jsonl"), chrono::Utc::now).unwrap();
    let grant = |mode| Grant { mode, rules: CommandRules::default() };
    let grants = Grants([("admin".to_string(), grant(Mode::Allow)), ("careful".to_string(), grant(Mode::Ask))].into());
    Node { handler: Handler::new("logs", Logs::default(), grants, policy, LIMITS, log), dir }
}

impl Node {
    async fn call(&self, operation: Operation) -> Result<Value, String> {
        self.handler.call(operation).await.map_err(|error| error.code.into_owned())
    }

    fn runs(&self) -> usize {
        self.handler.engine().runs.load(Ordering::SeqCst)
    }

    fn records(&self) -> Vec<Record> {
        // `read` gives the newest first.
        let mut records = read(&self.dir.path().join("audit.jsonl"), 100).unwrap().0;
        records.reverse();
        records
    }
}

/// The caller claims the operation only reads; the handler must not believe it.
fn operation(name: &str, roles: &[&str]) -> Operation {
    let subject = Subject::user("ann").with_roles(roles.iter().copied());
    Operation::new(subject, name, "server:web-1", Risk::Read)
}

fn outcomes(records: &[Record]) -> Vec<Outcome> {
    records.iter().map(|record| record.outcome).collect()
}

#[tokio::test]
async fn an_unauthorised_caller_is_refused_and_audited() {
    let node = node(Policy::default());
    assert_eq!(node.call(operation("logs.delete", &[])).await, Err("node.denied".into()));
    assert_eq!(node.runs(), 0);
    let records = node.records();
    assert_eq!(outcomes(&records), [Outcome::Denied]);
    assert_eq!(records[0].action, "logs.delete");
    assert_eq!(records[0].payload["subject"], "user:ann");
    assert_eq!(records[0].payload["resource"], "server:web-1");
    assert_eq!(records[0].payload["code"], "node.denied");
}

#[tokio::test]
async fn a_denied_tool_and_a_call_needing_consent_are_refused() {
    let denied = node(Policy { deny: ["logs.search".to_string()].into(), ..Policy::default() });
    assert_eq!(denied.call(operation("logs.search", &["admin"])).await, Err("node.denied".into()));
    let node = node(Policy::default());
    assert_eq!(node.call(operation("logs.delete", &["careful"])).await, Err("node.consent_required".into()));
    let mut on_prod = operation("logs.search", &["admin"]);
    on_prod.tier = Some(Tier::Prod);
    assert_eq!(node.call(on_prod).await, Err("node.consent_required".into()));
    assert_eq!(denied.runs() + node.runs(), 0);
    assert_eq!(outcomes(&node.records()), [Outcome::Denied, Outcome::Denied]);
}

#[tokio::test]
async fn what_the_module_does_not_accept_never_reaches_it() {
    let node = node(Policy::default());
    assert_eq!(node.call(operation("logs.format_disk", &["admin"])).await, Err("node.unknown_operation".into()));
    let mut bad = operation("logs.search", &["admin"]);
    bad.args = json!({ "bad": true });
    assert_eq!(node.call(bad).await, Err("logs.bad_query".into()));
    let mut huge = operation("logs.search", &["admin"]);
    huge.args = json!("x".repeat(porthmos_api::MAX_MESSAGE_BYTES));
    assert_eq!(node.call(huge).await, Err("node.input_too_large".into()));
    assert_eq!(node.runs(), 0);
    assert_eq!(outcomes(&node.records()), [Outcome::Denied; 3]);
}

#[tokio::test]
async fn an_allowed_call_is_audited_before_and_after() {
    let node = node(Policy::default());
    assert_eq!(node.call(operation("logs.search", &[])).await, Ok(json!("found")));
    assert_eq!(outcomes(&node.records()), [Outcome::Requested, Outcome::Ok]);
}

#[tokio::test]
async fn nothing_runs_when_the_audit_cannot_be_written() {
    let node = node(Policy::default());
    std::fs::create_dir(node.dir.path().join("audit.jsonl")).unwrap();
    assert_eq!(node.call(operation("logs.search", &[])).await, Err("audit.io".into()));
    assert_eq!(node.runs(), 0);
}

#[tokio::test]
async fn a_slow_module_is_unavailable_instead_of_hanging() {
    let node = node(Policy::default());
    let slow = tokio::time::timeout(Duration::from_secs(5), node.call(operation("logs.slow", &[]))).await.unwrap();
    assert_eq!(slow, Err("node.unavailable".into()));
    assert_eq!(outcomes(&node.records()), [Outcome::Requested, Outcome::Failed]);
}

#[tokio::test]
async fn a_module_that_keeps_failing_is_left_alone_until_the_cooldown_passes() {
    let node = node(Policy::default());
    let broken = node.handler.call(operation("logs.broken", &[])).await.unwrap_err();
    assert_eq!((broken.code.as_ref(), broken.affects.as_str()), ("logs.disk_failed", "logs"));
    assert_eq!(node.call(operation("logs.slow", &[])).await, Err("node.unavailable".into()));
    assert_eq!(node.call(operation("logs.search", &[])).await, Err("node.unavailable".into()));
    assert_eq!(node.runs(), 2);

    // One trial after the cooldown; its failure opens the circuit again.
    tokio::time::sleep(LIMITS.cooldown).await;
    assert_eq!(node.call(operation("logs.broken", &[])).await, Err("logs.disk_failed".into()));
    assert_eq!(node.call(operation("logs.search", &[])).await, Err("node.unavailable".into()));
    tokio::time::sleep(LIMITS.cooldown).await;
    assert!(node.call(operation("logs.search", &[])).await.is_ok());
    assert!(node.call(operation("logs.search", &[])).await.is_ok());
}

#[tokio::test]
async fn calls_over_the_concurrency_limit_are_refused() {
    let node = node(Policy::default());
    let slow = || node.call(operation("logs.slow", &[]));
    let (first, second, third) = tokio::join!(slow(), slow(), slow());
    assert_eq!((first, second), (Err("node.unavailable".into()), Err("node.unavailable".into())));
    assert_eq!(third, Err("node.busy".into()));
    assert_eq!(node.runs(), 2);
}

#[tokio::test]
async fn repeated_refusals_of_one_subject_are_held_back() {
    let node = node(Policy::default());
    for _ in 0..30 {
        assert_eq!(node.call(operation("logs.delete", &[])).await, Err("node.denied".into()));
    }
    assert_eq!(node.records().len(), 10);
    // What it may do is still run and recorded.
    node.call(operation("logs.search", &["admin"])).await.unwrap();
    assert_eq!(node.records().len(), 12);
}
