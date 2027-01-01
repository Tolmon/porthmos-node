//! Builds the images that approved apps are still missing, one at a time, in a task of its own: a long build holds
//! up no route, removal or other app.
//!
//! `porthmos-build` runs what a repository says, so what it answers is taken as a code from a short list of
//! characters, a log that is only kept, and bytes that go to `porthmos-deploy` unread.

use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use porthmos_error::Error;
use porthmos_module_repo::Build;
use rusqlite::Connection;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::{sleep, timeout},
};

use super::{
    apps::{self, Failure, Step},
    failed, load,
};
use crate::{
    build::{self, Answer},
    bus::{Bus, Event},
    deploy::{self, Reply, Request},
};

const EVERY: Duration = Duration::from_secs(2);
const AGAIN: Duration = Duration::from_secs(30);
/// Longer than the builder's unit lets a build run.
const ANSWER_TIME: Duration = Duration::from_secs(50 * 60);
/// The logs kept of each app.
const LOGS: usize = 5;

struct Job {
    project: String,
    plan: String,
    environment: String,
    name: String,
    source: Build,
}

fn next(db: &Connection) -> Result<Option<Job>, Error> {
    for project in apps::projects(db)? {
        let Some(approved) = load(db, &project)?.and_then(|state| state.approved) else { continue };
        let job = approved.apps.into_iter().flatten().find_map(|(name, one)| {
            (one.state == Step::Building).then_some(one.app.build).flatten().map(|source| (name, source))
        });
        if let Some((name, source)) = job {
            let (plan, environment) = (approved.plan, approved.environment);
            return Ok(Some(Job { project, plan, environment, name, source }));
        }
    }
    Ok(None)
}

/// A code as ours are written; anything else the builder says is not repeated.
fn code(said: &str) -> String {
    let ours = said.len() <= 64 && said.bytes().all(|b| b.is_ascii_lowercase() || b == b'_' || b == b'.');
    if ours && !said.is_empty() { said.into() } else { "build.failed".into() }
}

/// Where the logs of one app are, under `folder`.
fn logs(folder: &Path, job: &Job) -> PathBuf {
    folder.join(format!("{}.{}.{}", job.project, job.environment, job.name))
}

/// Writes the log of the build for `plan` and keeps the newest of the app's.
fn keep(folder: &Path, plan: &str, text: &[u8]) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(folder)?;
    let path = folder.join(format!("{plan}.log"));
    let mut file = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
    file.write_all(text)?;
    let mut kept: Vec<(SystemTime, PathBuf)> = fs::read_dir(folder)?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            Some((entry.metadata().ok()?.modified().ok()?, entry.path()))
        })
        .collect();
    kept.sort();
    for (_, old) in kept.iter().rev().skip(LOGS) {
        fs::remove_file(old)?;
    }
    Ok(())
}

/// The newest log kept of `app` of `project`, without control characters but for lines and tabs: it is text that a
/// stranger wrote.
pub fn build_log(folder: &Path, project: &str, app: &str) -> Option<String> {
    if !deploy::name(project) || !deploy::name(app) {
        return None;
    }
    let of_app = |name: &str| {
        let mut parts = name.split('.');
        (parts.next(), parts.next().is_some(), parts.next(), parts.next()) == (Some(project), true, Some(app), None)
    };
    let newest = fs::read_dir(folder)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| entry.file_name().to_str().is_some_and(of_app))
        .flat_map(|entry| fs::read_dir(entry.path()).into_iter().flatten())
        .filter_map(|entry| {
            let entry = entry.ok()?;
            Some((entry.metadata().ok()?.modified().ok()?, entry.path()))
        })
        .max()?;
    let text = fs::read(newest.1).ok()?;
    let text = String::from_utf8_lossy(&text);
    Some(text.chars().filter(|&c| !c.is_control() || c == '\n' || c == '\t').collect())
}

/// What became of a build: loaded, failed for good with a code, or to be tried again.
enum Outcome {
    Loaded,
    Failed(String),
    Away(String),
}

async fn built(job: &Job, builder: &Path, service: &Path, folder: &Path) -> Outcome {
    let unavailable = || Outcome::Away("build.unavailable".into());
    let Ok(mut stream) = UnixStream::connect(builder).await else { return unavailable() };
    let request = build::Request::Build {
        project: job.project.clone(),
        environment: job.environment.clone(),
        name: job.name.clone(),
        build: job.source.clone(),
    };
    let mut line = serde_json::to_vec(&request).expect("text always serializes");
    line.push(b'\n');
    if stream.write_all(&line).await.is_err() {
        return unavailable();
    }
    let mut stream = BufReader::new(stream);
    line.clear();
    let mut text = Vec::new();
    let answer = timeout(ANSWER_TIME, async {
        (&mut stream).take(4096).read_until(b'\n', &mut line).await.ok()?;
        let answer: Answer = serde_json::from_slice(&line).ok()?;
        (answer.log <= build::LOG_BYTES).then_some(())?;
        (&mut stream).take(answer.log).read_to_end(&mut text).await.ok()?;
        Some(answer)
    })
    .await;
    // The builder was there and did not say what came of it: its unit ended it. Not asked again by itself.
    let Ok(Some(answer)) = answer else { return Outcome::Failed("build.lost".into()) };
    if !text.is_empty()
        && let Err(why) = keep(&logs(folder, job), &job.plan, &text)
    {
        tracing::warn!("cannot keep the build log: {why}");
    }
    match answer.error.as_deref().map(code) {
        Some(said) if said == "build.unavailable" => return Outcome::Away(said),
        Some(said) => return Outcome::Failed(said),
        None if !(1..=deploy::IMAGE_BYTES).contains(&answer.image) => return Outcome::Failed("build.failed".into()),
        None => {}
    }
    let request = Request::Load {
        project: job.project.clone(),
        environment: job.environment.clone(),
        name: job.name.clone(),
        build: job.source.clone(),
        bytes: answer.image,
    };
    match deploy::send(service, &request, &mut stream.take(answer.image)).await {
        Ok(Reply::Done(_)) => Outcome::Loaded,
        Ok(Reply::Error(said)) if said != "deploy.docker_unavailable" => Outcome::Failed(said),
        Ok(Reply::Error(said)) => Outcome::Away(said),
        _ => Outcome::Away("deploy.unavailable".into()),
    }
}

/// Builds and loads the next missing image. `Ok(false)` when none is.
pub(super) async fn turn(
    database: &Arc<Mutex<Connection>>, builder: &Path, service: &Path, folder: &Path,
    send: &(dyn Fn(Event) + Send + Sync),
) -> Result<bool, Failure> {
    let locked = || database.lock().expect("no holder of the lock panics");
    let found = next(&locked())?;
    let Some(job) = found else { return Ok(false) };
    let outcome = built(&job, builder, service, folder).await;
    let (step, error) = match &outcome {
        Outcome::Loaded => (Step::Pending, None),
        Outcome::Failed(said) => (Step::Failed, Some(said.clone())),
        Outcome::Away(said) => (Step::Building, Some(said.clone())),
    };
    // A newer approval meanwhile: this answer is not its, and is dropped.
    apps::record(&mut locked(), &job.project, &job.plan, |state| {
        let apps = state.approved.as_mut().and_then(|approved| approved.apps.as_mut());
        if let Some(one) = apps.and_then(|apps| apps.get_mut(&job.name))
            && one.state == Step::Building
        {
            (one.state, one.error, one.built) = (step, error.clone(), matches!(outcome, Outcome::Loaded));
        }
    })?;
    match outcome {
        Outcome::Away(_) => Err(Failure::Away),
        Outcome::Loaded => Ok(true),
        Outcome::Failed(said) => {
            send(apps::event("deploy.failed", format!("{} {} {said}", job.project, job.name)));
            Ok(true)
        }
    }
}

/// Runs for as long as the Node does.
pub async fn run(database: Arc<Mutex<Connection>>, bus: Bus, builder: PathBuf, service: PathBuf, folder: PathBuf) {
    // Nobody listening is not a failure.
    let send = move |event| drop(bus.send(event));
    loop {
        match turn(&database, &builder, &service, &folder, &send).await {
            Ok(true) => {}
            Ok(false) => sleep(EVERY).await,
            Err(Failure::Away) => sleep(AGAIN).await,
            Err(Failure::Store(error)) => {
                tracing::warn!("cannot build: {}", failed(error));
                sleep(AGAIN).await;
            }
        }
    }
}
