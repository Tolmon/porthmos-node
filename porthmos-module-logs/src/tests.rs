use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use porthmos_api::logs::{Line, Message, Source, encode};
use porthmos_ops::{Subject, SubjectKind};

use super::*;

struct Docker {
    lines: Vec<String>,
    asked: Vec<(String, u64)>,
}

impl Containers for Docker {
    async fn logs(&mut self, name: &str, _: u64, until_ns: u64, lines: u16) -> Result<Vec<String>, &'static str> {
        if name != "web" {
            return Err("logs.unknown_source");
        }
        self.asked.push((name.into(), until_ns));
        let older: Vec<_> =
            self.lines.iter().filter(|l| line::timed(l).is_none_or(|(at, _)| at <= until_ns)).cloned().collect();
        Ok(older[older.len().saturating_sub(lines.into())..].to_vec())
    }
}

fn none() -> Docker {
    Docker { lines: Vec::new(), asked: Vec::new() }
}

/// 2026-12-31T10:00:00Z, in milliseconds.
const TEN: u64 = 1_798_711_200_000;

fn question(source: Source, contains: &str, cursor: Option<String>) -> Message {
    let subject = Subject::new(SubjectKind::User, "ann");
    Message::Logs { subject, source, from: TEN, to: TEN + 3_600_000, contains: contains.into(), cursor }
}

/// Asks until there is no more, and checks that every page can be sent.
async fn all(
    source: Source, contains: &str, config: &Config, places: &Places, docker: &mut Docker,
) -> (Vec<Line>, usize) {
    let (mut found, mut pages, mut cursor) = (Vec::new(), 0, None);
    loop {
        let asked = question(source.clone(), contains, cursor);
        let page = answer(&asked, config, places, docker).await.unwrap();
        encode(&page).unwrap();
        let Message::LogsPage { lines, next, problem } = page else { panic!() };
        assert_eq!(problem, None);
        found.extend(lines);
        pages += 1;
        assert!(pages < 100, "it goes on for ever");
        cursor = next;
        if cursor.is_none() {
            return (found, pages);
        }
    }
}

async fn problem(source: Source, cursor: Option<&str>, config: &Config, places: &Places) -> Option<String> {
    let asked = question(source, "", cursor.map(Into::into));
    let Some(Message::LogsPage { problem, .. }) = answer(&asked, config, places, &mut none()).await else { panic!() };
    problem
}

fn listed(name: &str, path: &Path) -> Config {
    Config {
        files: vec![Named { name: name.into(), file: Listed { path: path.to_str().unwrap().into() } }],
        ..Config::default()
    }
}

/// As if written within the hours asked about, whatever the clock says.
fn write(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
    let at = std::time::UNIX_EPOCH + std::time::Duration::from_millis(TEN + 1);
    fs::File::options().write(true).open(path).unwrap().set_modified(at).unwrap();
}

fn file(name: &str) -> Source {
    Source::File { name: name.into() }
}

#[tokio::test]
async fn a_file_is_read_newest_first_a_page_at_a_time_and_nothing_older_than_asked() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    let mut text = String::from("2026-12-31T09:59:59Z needle too old\n");
    for n in 0..1200 {
        text += &format!("2026-12-31T10:00:{:02}Z needle {n}\n", n / 60);
        text += "something else\n";
    }
    // Longer than one chunk, and newer than asked.
    text += &format!("2026-12-31T10:30:00Z {} needle\n", "x".repeat(200_000));
    text += "2026-12-31T12:00:00Z needle too new\n";
    write(&path, &text);
    let places = Places { root: dir.path().into(), ..Places::default() };
    let config = listed("app", &path);

    let (found, pages) = all(file("app"), "needle", &config, &places, &mut none()).await;
    // The long line's `needle` is past what is looked at of a line.
    assert_eq!(found.len(), 1200);
    assert!(pages >= 3, "{pages}");
    assert!(found[0].text.ends_with("needle 1199") && found[1199].text.ends_with("needle 0"));
    assert_eq!(found[1199].at, Some(TEN));
}

#[tokio::test]
async fn what_is_secret_or_drives_a_terminal_does_not_leave_and_cannot_be_searched_for() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    let key = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
    let text = format!("DB_PASSWORD=hunter2\npass\u{1b}[0mword=hunter3\n\u{1b}]0;title\u{7}red\u{8}\u{9b}\n{key}\n");
    write(&path, &text);
    let places = Places { root: dir.path().into(), ..Places::default() };
    let config = listed("app", &path);
    // Lines without a time are as new as the file.
    let asked = |contains: &str| {
        let mut asked = question(file("app"), contains, None);
        let Message::Logs { to, .. } = &mut asked else { panic!() };
        *to = u64::MAX;
        asked
    };
    let lines = async |contains| {
        let page = answer(&asked(contains), &config, &places, &mut none()).await.unwrap();
        let Message::LogsPage { lines, .. } = page else { panic!() };
        lines.into_iter().map(|line| line.text).collect::<Vec<_>>()
    };
    assert_eq!(
        lines("").await,
        [
            "[REDACTED:base64_line]",
            "red\u{fffd}\u{fffd}",
            "password=[REDACTED:secret_value]",
            "DB_PASSWORD=[REDACTED:secret_value]"
        ]
    );
    for guess in ["hunter2", "hunter3", &key[..20]] {
        assert!(lines(guess).await.is_empty(), "{guess}");
    }
}

#[tokio::test]
async fn only_a_listed_plain_file_under_the_root_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("secret"), "x\n").unwrap();
    let link = dir.path().join("link.log");
    std::os::unix::fs::symlink(outside.path().join("secret"), &link).unwrap();
    let pipe = dir.path().join("pipe.log");
    nix::unistd::mkfifo(&pipe, nix::sys::stat::Mode::S_IRWXU).unwrap();
    let places = Places { root: dir.path().into(), ..Places::default() };

    for path in [&link, &pipe, &dir.path().join("gone.log")] {
        let code = problem(file("a"), None, &listed("a", path), &places).await;
        assert_eq!(code.as_deref(), Some("logs.unavailable"), "{path:?}");
    }
    let real = dir.path().join("a.log");
    write(&real, "x\n");
    let config = listed("a", &real);
    assert_eq!(problem(file("b"), None, &config, &places).await.as_deref(), Some("logs.unknown_source"));
    assert_eq!(problem(file("a"), Some("junk"), &config, &places).await.as_deref(), Some("logs.bad_cursor"));
    assert_eq!(problem(file("a"), Some("1:0"), &config, &places).await.as_deref(), Some("logs.stale_cursor"));

    for bad in ["/etc/shadow", "/var/log", "/var/log/../../etc/shadow", "relative", "/var/log/a\nb", "/var/logs/a"] {
        assert!(Listed { path: bad.into() }.check().is_err(), "{bad:?}");
    }
    assert!(Listed { path: "/var/log/nginx/error.log".into() }.check().is_ok());
}

#[tokio::test]
async fn a_containers_lines_are_paged_backwards_by_their_times() {
    let lines = (0..1300).map(|n| format!("2026-12-31T10:00:00.{n:09}Z line {n}")).collect();
    let mut docker = Docker { lines, asked: Vec::new() };
    let web = Source::Container { name: "web".into() };
    let (found, _) = all(web, "line", &Config::default(), &Places::default(), &mut docker).await;
    assert_eq!(found.len(), 1300);
    assert!(found[0].text == "line 1299" && found[1299].text == "line 0");
    assert!(docker.asked.windows(2).all(|pair| pair[1].1 < pair[0].1), "{:?}", docker.asked);
    let gone = Source::Container { name: "gone".into() };
    let code = problem(gone, None, &Config::default(), &Places::default()).await;
    assert_eq!(code.as_deref(), Some("logs.unknown_source"));
}

/// A `journalctl` that writes `out`, whatever it is asked, and notes its arguments.
fn journalctl(dir: &Path, out: &str) -> Places {
    let script = dir.join("journalctl");
    fs::write(dir.join("out"), out).unwrap();
    let text = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {0}/args\ncat {0}/out\n", dir.display());
    fs::write(&script, text).unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700)).unwrap();
    Places { journalctl: script, root: dir.into() }
}

#[tokio::test]
async fn the_journal_is_read_as_journalctl_writes_it() {
    let dir = tempfile::tempdir().unwrap();
    let entry = |i: u64, seconds: u64, message: &str| {
        let us = (TEN / 1000 + seconds) * 1_000_000;
        format!(
            "{{\"__CURSOR\":\"s=ab;i={i}\",\"__REALTIME_TIMESTAMP\":\"{us}\",\"_SYSTEMD_UNIT\":\"ssh.service\",\"MESSAGE\":{message}}}\n"
        )
    };
    let out = [
        entry(4, 3, "\"needle four\""),
        // Bytes, as a message that is not UTF-8 comes, and one too long to be sent.
        entry(3, 2, "[110,101,101,100,108,101,255]"),
        entry(2, 1, "null"),
        "not json\n".into(),
        entry(1, 0, &format!("\"{}\"", "y".repeat(LONG_ENTRY_BYTES))),
        entry(0, 0, "\"needle zero\""),
    ]
    .concat();
    let places = journalctl(dir.path(), &out);
    let (found, pages) = all(Source::Journal, "needle", &Config::default(), &places, &mut none()).await;
    let texts: Vec<_> = found.iter().map(|line| line.text.as_str()).collect();
    assert_eq!((texts, pages), (vec!["needle four", "needle\u{fffd}", "needle zero"], 1));
    assert_eq!(found[0].origin, "ssh.service");
    let args = fs::read_to_string(dir.path().join("args")).unwrap();
    assert!(args.contains("--since=@1798711200\n--until=@1798714801\n") && !args.contains("needle"), "{args}");

    // A cursor goes back as one argument, and only if it looks like one.
    let after = question(Source::Journal, "", Some("s=ab;i=3".into()));
    answer(&after, &Config::default(), &places, &mut none()).await.unwrap();
    let args = fs::read_to_string(dir.path().join("args")).unwrap();
    assert!(args.ends_with("--after-cursor=s=ab;i=3\n"), "{args}");
    let bad = problem(Source::Journal, Some("s=ab --file=/etc/shadow"), &Config::default(), &places).await;
    assert_eq!(bad.as_deref(), Some("logs.bad_cursor"));
}

/// Longer than an entry is read.
const LONG_ENTRY_BYTES: usize = 100_000;

#[tokio::test]
async fn a_journal_that_never_ends_is_left_when_the_time_is_up() {
    let dir = tempfile::tempdir().unwrap();
    let mut places = journalctl(dir.path(), "");
    let entry = r#"{"__CURSOR":"s=ab;i=1","__REALTIME_TIMESTAMP":"1798711200000000","MESSAGE":"other"}"#;
    fs::write(&places.journalctl, format!("#!/bin/sh\nexec yes '{entry}'\n")).unwrap();
    places.root = dir.path().into();
    let mut page = line::Page::new(TEN, TEN + 1, "needle");
    let until = Instant::now() + Duration::from_millis(200);
    let next = journal::search(&mut page, &places.journalctl, None, until).await;
    assert_eq!(next, Ok(Some("s=ab;i=1".into())));
    assert!(page.lines.is_empty() && Instant::now() < until + Duration::from_secs(2));
}

#[tokio::test]
async fn a_cursor_into_the_middle_of_a_line_shows_no_piece_of_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("app.log");
    let first = "2026-12-31T10:00:00Z older\n";
    let secret = "2026-12-31T10:00:01Z password=hunter2\n";
    write(&path, &format!("{first}{secret}2026-12-31T10:00:02Z newer\n"));
    let places = Places { root: dir.path().into(), ..Places::default() };
    let config = listed("app", &path);
    let inode = std::os::unix::fs::MetadataExt::ino(&fs::metadata(&path).unwrap());
    // Just after `password=`, and just before the newline.
    for at in [first.len() + secret.find("hunter").unwrap(), first.len() + secret.len() - 1] {
        let asked = question(file("app"), "", Some(format!("{inode}:{at}")));
        let page = answer(&asked, &config, &places, &mut none()).await.unwrap();
        let Message::LogsPage { lines, .. } = page else { panic!() };
        let texts: Vec<_> = lines.into_iter().map(|line| line.text).collect();
        assert_eq!(texts, ["2026-12-31T10:00:00Z older"], "{at}");
    }
}

#[tokio::test]
async fn a_containers_cursor_does_not_reach_past_the_time_asked_about() {
    let lines = vec!["2026-12-31T10:00:00Z inside".into(), "2026-12-31T12:00:00Z later".into()];
    let mut docker = Docker { lines, asked: Vec::new() };
    let asked = question(Source::Container { name: "web".into() }, "", Some(u64::MAX.to_string()));
    let page = answer(&asked, &Config::default(), &Places::default(), &mut docker).await.unwrap();
    let Message::LogsPage { lines, .. } = page else { panic!() };
    assert_eq!(lines.iter().map(|line| line.text.as_str()).collect::<Vec<_>>(), ["inside"]);
}

#[tokio::test]
async fn a_token_cut_in_two_by_the_length_of_a_line_is_not_shown() {
    let start = "2026-12-31T10:00:00Z ";
    let token = "ghp_0123456789abcdef";
    let filler = "x ".repeat((CONTAINER_LINE_BYTES - start.len() - token.len()) / 2);
    let line = format!("{start}{filler:>width$}{token}", width = CONTAINER_LINE_BYTES - start.len() - token.len());
    assert_eq!(line.len(), CONTAINER_LINE_BYTES);
    let mut docker = Docker { lines: vec![line], asked: Vec::new() };
    let web = Source::Container { name: "web".into() };
    let (found, _) = all(web, "", &Config::default(), &Places::default(), &mut docker).await;
    assert!(found.len() == 1 && !found[0].text.contains("ghp_"), "{:?}", found[0].text);
}

#[test]
fn a_keys_line_after_a_time_or_among_others_goes_and_so_does_what_reorders_text() {
    let key = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
    let mut page = line::Page::new(0, u64::MAX, "");
    for raw in [format!("2026-12-31T10:00:00Z {key}"), format!("dump:\n{key}\nend"), "a\u{202e}b\u{2028}c".into()] {
        assert!(page.add(None, "", &raw));
    }
    let texts: Vec<_> = page.lines.iter().map(|line| line.text.as_str()).collect();
    assert!(texts.iter().all(|text| !text.contains(key)), "{texts:?}");
    assert_eq!(texts[2], "a\u{fffd}b\u{fffd}c");
}
