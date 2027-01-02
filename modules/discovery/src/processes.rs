//! The process list, with secrets removed from the command lines before they leave the module.

use std::{io, sync::LazyLock};

use porthmos_api::{
    discovery::MAX_NAME_BYTES,
    processes::{MAX_COMMAND_BYTES, MAX_PROCESSES, Message, Process, encode},
};
use porthmos_monitor::{Section, Snapshot};
use porthmos_redact::Redactor;
use regex::Regex;

/// Of one page's processes, encoded: leaves room in a message for the names of users, which the Node adds.
const PAGE_BYTES: usize = 48 * 1024;
/// The length the monitor's parser cuts a command line to.
const PARSER_LIMIT: usize = 512;

/// Each keeps its first group and loses the rest of the line: where the value ends is not known, as the command
/// line has lost where its arguments began.
static AFTER: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let secret = r"pass|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential";
    [
        // `--password x`, `--client-secret=x`, `PGPASSWORD=x`.
        format!(
            r"(?i)((?:^|\s)(?:-{{1,2}}[\w.\-]*(?:{secret}|auth)[\w.\-]*(?:=|\s+)|[\w.\-]*(?:{secret})[\w.\-]*=))\S.*$"
        ),
        r"(\b(?:mysql|mariadb)[\w\-]*\s(?:.*?\s)?-p)\S.*$".into(),
        r"(\bsshpass\s(?:.*?\s)?-p\s*)\S.*$".into(),
        r"(\bredis-cli\s(?:.*?\s)?-a\s+)\S.*$".into(),
        r"(\b(?:docker|podman)\s+login\s(?:.*?\s)?-p\s*)\S.*$".into(),
        r"(\bcurl\s(?:.*?\s)?(?:-u|--user)[\s=]*[^\s:]+:)\S.*$".into(),
    ]
    .map(|pattern| Regex::new(&pattern).expect("the pattern is valid"))
    .into()
});

/// The start of a token or of a URL's password at the end of a cut line: too short for the patterns to know.
static CUT: LazyLock<Regex> = LazyLock::new(|| {
    let token = r"\b(?:AKIA|ASIA|gh[pousr]_|github_pat_|glpat-|npm_|sk-|xox[abprs]-|[sr]k_live_|AIza|eyJ)[\w.\-]*";
    Regex::new(&format!(r"(?:{token}|://[^\s/@]+:[^\s/@]*)$")).expect("the pattern is valid")
});

/// The text without the secrets seen in it, at most `max` bytes, and whether any was removed.
fn redact(raw: &str, max: usize) -> (String, bool) {
    let mut text = raw.to_owned();
    if raw.chars().count() >= PARSER_LIMIT {
        text = CUT.replace(&text, "[REDACTED:cut]").into_owned();
    }
    for pattern in AFTER.iter() {
        text = pattern.replace(&text, "${1}[REDACTED:secret_value]").into_owned();
    }
    let mut text = Redactor::new().text(&text).text;
    let redacted = text != raw;
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    (text, redacted)
}

fn wire(process: &porthmos_monitor::Process) -> Process {
    let (name, named) = redact(&process.name, MAX_NAME_BYTES);
    let (command, commanded) = redact(&process.command, MAX_COMMAND_BYTES);
    Process {
        pid: process.pid,
        uid: process.uid,
        // The Node adds it: this module may not read `/etc/passwd`.
        user: None,
        name,
        command,
        cpu_percent: process.cpu_percent,
        memory_percent: process.memory_percent,
        nice: process.nice,
        redacted: named || commanded,
    }
}

/// The list as the pages it is sent in. `visible` says other users' processes could be seen: without that, what
/// was read is not the server's list and none is given.
pub(crate) fn pages(at: u64, seen: &Snapshot, visible: bool) -> io::Result<Vec<Vec<u8>>> {
    let problem = if !visible {
        Some("processes.hidden")
    } else if seen.problems.contains(&Section::Processes) {
        Some("processes.unavailable")
    } else {
        None
    };
    let mut listed = vec![Vec::new()];
    let mut bytes = 0;
    let all = seen.processes.len();
    for process in seen.processes.iter().take(if problem.is_some() { 0 } else { MAX_PROCESSES }) {
        let process = wire(process);
        let size = serde_json::to_vec(&process)?.len();
        if bytes + size > PAGE_BYTES {
            listed.push(Vec::new());
            bytes = 0;
        }
        bytes += size;
        listed.last_mut().expect("never empty").push(process);
    }
    let count = listed.len();
    listed
        .into_iter()
        .enumerate()
        .map(|(index, processes)| {
            let page = Message::ProcessesPage {
                at,
                uid: 0,
                processes,
                more: index + 1 < count,
                truncated: all > MAX_PROCESSES,
                problem: problem.map(String::from),
            };
            encode(&page).map_err(|error| io::Error::other(error.code.to_string()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use porthmos_api::processes::decode;

    use super::*;

    #[test]
    fn secrets_leave_command_lines_and_say_so() {
        for line in [
            "app --password hunter2",
            "app --token=hunter2 --other",
            "app --client-secret 'hunter2 and more'",
            "app -api_key hunter2",
            "env PGPASSWORD=hunter2 psql",
            "env DB_PASSWORD=correct hunter2",
            "mysql -u root -phunter2 shop",
            "/usr/bin/mariadb-dump -phunter2",
            "sshpass -p hunter2 ssh a@b",
            "redis-cli -a hunter2 ping",
            "docker login -u me -p hunter2",
            "curl -u me:hunter2 http://x",
            "git clone https://me:hunter2@host/r",
            "curl -H Authorization: Bearer hunter2",
        ] {
            let (text, redacted) = redact(line, MAX_COMMAND_BYTES);
            assert!(redacted && !text.contains("hunter2"), "{line}: {text}");
        }
        assert_eq!(redact("app --password hunter2", MAX_COMMAND_BYTES).0, "app --password [REDACTED:secret_value]");
        for line in ["sshd -D", "mysqld --port=3306", "nginx: worker process", "cp -p a b", "ssh -p 22 host"] {
            assert_eq!(redact(line, MAX_COMMAND_BYTES), (line.into(), false));
        }
    }

    #[test]
    fn what_the_cut_leaves_of_a_secret_goes_too() {
        for tail in ["ghp_abc123", "https://me:hunt"] {
            let line = format!("{} {tail}", "a".repeat(PARSER_LIMIT - tail.len() - 1));
            let (text, redacted) = redact(&line, MAX_COMMAND_BYTES);
            assert!(redacted && text.ends_with("[REDACTED:cut]"), "{text}");
        }
    }

    #[test]
    fn a_long_list_is_split_into_pages_and_a_hidden_one_is_empty() {
        let process = porthmos_monitor::Process {
            pid: 1,
            uid: 0,
            user: None,
            name: "a".into(),
            command: "\"".repeat(PARSER_LIMIT),
            cpu_percent: None,
            memory_percent: 0.0,
            nice: 0,
        };
        let seen = Snapshot {
            host: Default::default(),
            cpu: porthmos_monitor::Cpu { cores: None, percent: None },
            load: None,
            memory: None,
            disks: Vec::new(),
            interfaces: Vec::new(),
            processes: vec![process; 400],
            uid: 0,
            problems: Vec::new(),
        };
        let read = |visible| {
            let pages = pages(1, &seen, visible).unwrap();
            pages.iter().map(|page| decode(page).unwrap()).collect::<Vec<_>>()
        };
        let all = read(true);
        let counted: usize = all
            .iter()
            .map(|page| match page {
                Message::ProcessesPage { processes, .. } => processes.len(),
                Message::Processes { .. } => 0,
            })
            .sum();
        assert!(all.len() > 1 && counted == 400);
        assert!(
            matches!(&read(false)[..], [Message::ProcessesPage { processes, problem: Some(_), .. }] if processes.is_empty())
        );
    }
}
