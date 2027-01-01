use std::{fs, io::Write, os::unix::fs::PermissionsExt, path::Path};

use super::*;
use crate::{Listed, Named};

fn rule(text: &str, file: Option<&str>) -> Rule {
    Rule { name: "errors".into(), text: text.into(), file: file.map(Into::into), above: 0, interval: 1 }
}

fn listed(path: &Path) -> Config {
    let file = Listed { path: path.to_str().unwrap().into() };
    Config { files: vec![Named { name: "app".into(), file }], rules: Vec::new() }
}

fn append(path: &Path, text: &str) {
    fs::File::options().append(true).create(true).open(path).unwrap().write_all(text.as_bytes()).unwrap();
}

/// Only what is added is counted, whole lines, after secrets are removed, and a new file from its start.
#[tokio::test]
async fn a_file_rule_counts_the_lines_added_since_it_last_looked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    let places = Places { root: dir.path().into(), ..Places::default() };
    let config = listed(&path);
    let rule = rule("boom", Some("app"));
    let mut mark = Mark::new(&rule, 0);
    append(&path, "boom before the rule\nand half a bo");
    assert_eq!(count(&rule, &mut mark, &config, &places, 0).await, None, "the first look only marks the place");

    // The line that was half written when we first looked is left out: a piece of it may be a secret.
    append(&path, "om\nboom one\nfine\nboom password=boomboom\nboo");
    assert_eq!(count(&rule, &mut mark, &config, &places, 0).await, Some(Some(2)));
    append(&path, "m two\n");
    assert_eq!(count(&rule, &mut mark, &config, &places, 0).await, Some(Some(1)), "once it is whole");
    assert_eq!(count(&rule, &mut mark, &config, &places, 0).await, Some(Some(0)));

    // What was removed cannot be guessed at.
    let secret = self::rule("hunter2", Some("app"));
    append(&path, "password=hunter2\n");
    assert_eq!(count(&secret, &mut mark, &config, &places, 0).await, Some(Some(0)));

    fs::rename(&path, dir.path().join("app.log.1")).unwrap();
    append(&path, "boom in the new one\n");
    assert_eq!(count(&rule, &mut mark, &config, &places, 0).await, Some(Some(1)));

    let unlisted = self::rule("boom", Some("other"));
    assert_eq!(count(&unlisted, &mut mark, &config, &places, 0).await, Some(None));
}

#[tokio::test]
async fn too_much_to_read_is_told_only_when_what_was_read_is_over_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    let places = Places { root: dir.path().into(), ..Places::default() };
    let config = listed(&path);
    let rule = rule("boom", Some("app"));
    let mut mark = Mark::new(&rule, 0);
    append(&path, "");
    count(&rule, &mut mark, &config, &places, 0).await;
    let long = "x".repeat(1023) + "\n";
    append(&path, &("boom\n".to_owned() + &long.repeat(MAX_NEW as usize / 1024 + 1)));
    assert_eq!(count(&rule, &mut mark, &config, &places, 0).await, Some(None), "the match was in the part passed over");
    append(&path, &(long.repeat(MAX_NEW as usize / 1024 + 1) + "boom\n"));
    assert_eq!(count(&rule, &mut mark, &config, &places, 0).await, Some(Some(1)));
}

/// `journalctl` is asked for the time since the last look, and only the count comes back.
#[tokio::test]
async fn a_journal_rule_counts_the_entries_of_the_time_since_it_last_looked() {
    let dir = tempfile::tempdir().unwrap();
    let journalctl = dir.path().join("journalctl");
    let entry =
        |at: u64, text: &str| format!(r#"{{"__CURSOR":"s={at}","__REALTIME_TIMESTAMP":"{at}000","MESSAGE":"{text}"}}"#);
    let lines = [entry(30_000, "boom late"), entry(20_000, "boom"), entry(15_000, "fine"), entry(5_000, "boom")];
    fs::write(&journalctl, format!("#!/bin/sh\ncat <<'END'\n{}\nEND\n", lines.join("\n"))).unwrap();
    fs::set_permissions(&journalctl, fs::Permissions::from_mode(0o700)).unwrap();
    let places = Places { journalctl, root: dir.path().into() };
    let rule = rule("boom", None);
    let mut mark = Mark::new(&rule, 10_000);
    let config = Config::default();
    assert_eq!(count(&rule, &mut mark, &config, &places, 25_000).await, Some(Some(1)), "after 10 s, up to 24 s");
    assert_eq!(count(&rule, &mut mark, &config, &places, 31_000).await, Some(Some(1)), "the late one, once");
}

#[tokio::test]
async fn each_rule_is_counted_at_its_interval_and_only_name_and_number_are_told() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    append(&path, "");
    let places = Places { root: dir.path().into(), ..Places::default() };
    let mut config = listed(&path);
    // More rules than are taken.
    config.rules = (0..=MAX_RULES).map(|n| Rule { name: format!("r{n}"), ..rule("boom", Some("app")) }).collect();
    let (_configs, newest) = watch::channel(config);
    let (said, mut heard) = tokio::sync::mpsc::unbounded_channel();
    let test = async {
        sleep(Duration::from_millis(500)).await;
        append(&path, "boom secretword\n");
        let mut names = Vec::new();
        while names.len() < MAX_RULES {
            let told: Count = heard.recv().await.unwrap();
            if told.count == Some(1) {
                let told = serde_json::to_string(&told).unwrap();
                assert!(!told.contains("boom") && !told.contains("secretword"), "{told}");
                names.push(told);
            }
        }
        sleep(Duration::from_millis(1500)).await;
        while let Ok(told) = heard.try_recv() {
            assert!(told.name != format!("r{MAX_RULES}"));
        }
    };
    tokio::select! {
        () = watch(&places, newest, |count| drop(said.send(count))) => panic!("it stopped"),
        done = tokio::time::timeout(Duration::from_secs(10), test) => done.unwrap(),
    }
}

/// A source that cannot be read is told as such: silence would leave the check as it last was.
#[tokio::test]
async fn a_file_that_cannot_be_opened_is_told_as_not_counted() {
    let dir = tempfile::tempdir().unwrap();
    let places = Places { root: dir.path().into(), ..Places::default() };
    let mut config = listed(&dir.path().join("gone.log"));
    config.rules = vec![rule("boom", Some("app"))];
    let (_configs, newest) = watch::channel(config);
    let (said, mut heard) = tokio::sync::mpsc::unbounded_channel();
    tokio::select! {
        () = watch(&places, newest, |count| drop(said.send(count))) => panic!("it stopped"),
        told = tokio::time::timeout(Duration::from_secs(5), heard.recv()) => {
            let told = serde_json::to_string(&told.expect("told").unwrap()).unwrap();
            assert_eq!(told, r#"{"name":"errors","count":null}"#);
        }
    }
}

#[tokio::test]
async fn a_journal_that_cannot_be_searched_is_searched_again_for_the_same_time() {
    let dir = tempfile::tempdir().unwrap();
    let places = Places { journalctl: dir.path().join("no-journalctl"), root: dir.path().into() };
    let rule = rule("boom", None);
    let mut mark = Mark::new(&rule, 10_000);
    count(&rule, &mut mark, &Config::default(), &places, 25_000).await;
    assert!(matches!(mark, Mark::Journal(10_000)));
}
