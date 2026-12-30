//! A server's figures over time, one sample a minute, kept for a week in the module's own folder.
//!
//! It reads nothing from the server: it records the reports the discovery module made, which the Node passes on.
//!
//! One file a day, `<days since the Unix epoch>.jsonl`, one sample a line. Only this crate reads them.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use porthmos_api::{
    MAX_MESSAGE_BYTES,
    discovery::Report,
    metrics::{
        ContainerState, MAX_SAMPLE_CONTAINERS, MAX_SAMPLE_DISKS, MAX_SAMPLE_INTERFACES, MAX_SAMPLES, Message, Sample,
        Traffic,
    },
};

/// The stretch one sample covers.
pub const RESOLUTION_MS: u64 = 60_000;
/// The days kept before today.
pub const KEPT_DAYS: u64 = 7;
/// The most the files take; past it the oldest day goes, though it is not a week old.
pub const MAX_BYTES: u64 = 64 << 20;
const DAY_MS: u64 = 86_400_000;
/// Room for the samples of a page, and so the longest one, leaving the rest of the message for its frame.
const PAGE_BYTES: usize = MAX_MESSAGE_BYTES - 1024;
/// The most readings averaged into one sample.
const MAX_READINGS: usize = 60;

pub struct Recorder {
    folder: PathBuf,
    max_bytes: u64,
    /// The stretch being read, not yet written: a restart loses it.
    open: Option<Open>,
}

struct Open {
    /// As the last report said; `cpu_percent` and `interfaces` are made when it is written.
    sample: Sample,
    cpu: Vec<f32>,
    interfaces: Vec<Traffic>,
}

impl Recorder {
    pub fn new(folder: PathBuf) -> Self {
        Self { folder, max_bytes: MAX_BYTES, open: None }
    }

    /// Takes a reading made at `now`, writing the stretch before it once `now` is past it.
    pub fn record(&mut self, now: u64, report: &Report) -> io::Result<()> {
        let at = now - now % RESOLUTION_MS;
        let done = self.open.take_if(|open| open.sample.at != at);
        let open = self.open.get_or_insert_with(|| Open { sample: Sample::default(), cpu: vec![], interfaces: vec![] });
        let (sample, truncated) = latest(at, report);
        open.sample = Sample { truncated: truncated || open.sample.truncated, ..sample };
        if open.cpu.len() < MAX_READINGS {
            open.cpu.extend(report.cpu.as_ref().and_then(|cpu| cpu.percent));
        }
        // Loopback says nothing, and containers' interfaces come and go with them.
        let real = report.interfaces.iter().filter(|i| i.name != "lo" && !i.name.starts_with("veth"));
        for interface in real {
            if open.interfaces.len() < MAX_SAMPLE_INTERFACES * MAX_READINGS {
                open.interfaces.push(Traffic {
                    name: interface.name.clone(),
                    rx_per_second: interface.rx_per_second,
                    tx_per_second: interface.tx_per_second,
                });
            }
        }
        done.map_or(Ok(()), |done| self.write(finish(done)))
    }

    fn write(&self, mut sample: Sample) -> io::Result<()> {
        let mut line = serde_json::to_vec(&sample)?;
        while line.len() >= PAGE_BYTES {
            let Some(containers) = sample.containers.as_mut().filter(|all| !all.is_empty()) else {
                return Err(io::Error::other("a sample is too long to keep"));
            };
            containers.truncate(containers.len() / 2);
            sample.truncated = true;
            line = serde_json::to_vec(&sample)?;
        }
        line.push(b'\n');
        let today = sample.at / DAY_MS;
        let mut file = OpenOptions::new().create(true).append(true).read(true).open(self.file(today))?;
        // A write cut short by a crash must not swallow this one.
        if file.seek(SeekFrom::End(0))? > 0 {
            let mut last = [0];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last != *b"\n" {
                file.write_all(b"\n")?;
            }
        }
        file.write_all(&line)?;
        self.prune(today)
    }

    /// shortcut: a clock set far ahead by mistake removes the history; needs a second opinion on the time.
    fn prune(&self, today: u64) -> io::Result<()> {
        let mut days = self.days()?;
        let mut total: u64 = days.iter().map(|(_, size)| size).sum();
        days.retain(|(day, size)| {
            let old = *day < today.saturating_sub(KEPT_DAYS);
            if old {
                total -= size;
                let _ = fs::remove_file(self.file(*day));
            }
            !old
        });
        for (day, size) in days {
            if total <= self.max_bytes || day == today {
                break;
            }
            fs::remove_file(self.file(day))?;
            total -= size;
        }
        Ok(())
    }

    fn file(&self, day: u64) -> PathBuf {
        self.folder.join(format!("{day}.jsonl"))
    }

    /// The days kept and their sizes, oldest first. Other files are not ours to touch.
    fn days(&self) -> io::Result<Vec<(u64, u64)>> {
        let mut days = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            let name = entry.file_name();
            let day = name.to_str().and_then(|name| name.strip_suffix(".jsonl")).and_then(|day| day.parse().ok());
            if let Some(day) = day {
                days.push((day, entry.metadata()?.len()));
            }
        }
        days.sort_unstable();
        Ok(days)
    }

    /// The `metrics_page` of the samples from `from` to `to`. Samples written after the clock was set back are
    /// left out until it has passed the ones before them.
    pub fn page(&self, from: u64, to: u64) -> io::Result<Message> {
        let (mut samples, mut bytes): (Vec<Sample>, usize) = (Vec::new(), 0);
        for (day, _) in self.days()? {
            if day < from / DAY_MS || day > to / DAY_MS {
                continue;
            }
            for line in lines(&self.file(day))? {
                let line = line?;
                let Ok(sample) = serde_json::from_slice::<Sample>(&line) else { continue };
                let past = samples.last().is_some_and(|last| sample.at <= last.at);
                if sample.at < from || sample.at > to || past {
                    continue;
                }
                bytes += line.len() + 1;
                if samples.len() == MAX_SAMPLES || bytes > PAGE_BYTES {
                    return Ok(Message::MetricsPage { next: Some(sample.at), samples });
                }
                samples.push(sample);
            }
        }
        Ok(Message::MetricsPage { samples, next: None })
    }
}

fn lines(file: &Path) -> io::Result<io::Split<BufReader<File>>> {
    Ok(BufReader::new(File::open(file)?).split(b'\n'))
}

/// What a report says of the things that are not averaged, and whether some did not fit.
fn latest(at: u64, report: &Report) -> (Sample, bool) {
    let mut disks = report.disks.clone();
    let mut truncated = disks.len() > MAX_SAMPLE_DISKS;
    disks.truncate(MAX_SAMPLE_DISKS);
    let containers = report.containers.as_ref().map(|all| {
        let mut all: Vec<ContainerState> =
            all.iter().map(|c| ContainerState { name: c.name.clone(), state: c.state.clone() }).collect();
        // The running ones are the ones to keep.
        all.sort_by_key(|container| container.state != "running");
        truncated |= all.len() > MAX_SAMPLE_CONTAINERS;
        all.truncate(MAX_SAMPLE_CONTAINERS);
        all
    });
    let load = report.load.map(|load| load.one);
    (Sample { at, load, memory: report.memory, disks, containers, ..Sample::default() }, truncated)
}

/// The sample of a stretch: its averages filled in.
fn finish(open: Open) -> Sample {
    let Open { mut sample, cpu, interfaces } = open;
    sample.cpu_percent = (!cpu.is_empty()).then(|| cpu.iter().sum::<f32>() / cpu.len() as f32);
    let average = |rates: Vec<u64>| {
        let sum: u128 = rates.iter().map(|rate| u128::from(*rate)).sum();
        (!rates.is_empty()).then(|| (sum / rates.len() as u128) as u64)
    };
    let mut names: Vec<&str> = Vec::new();
    for interface in &interfaces {
        if !names.contains(&interface.name.as_str()) {
            names.push(&interface.name);
        }
    }
    sample.truncated |= names.len() > MAX_SAMPLE_INTERFACES;
    sample.interfaces = names
        .into_iter()
        .take(MAX_SAMPLE_INTERFACES)
        .map(|name| {
            let of = || interfaces.iter().filter(|i| i.name == name);
            Traffic {
                name: name.to_owned(),
                rx_per_second: average(of().filter_map(|i| i.rx_per_second).collect()),
                tx_per_second: average(of().filter_map(|i| i.tx_per_second).collect()),
            }
        })
        .collect();
    sample
}

#[cfg(test)]
mod tests {
    use porthmos_api::{
        discovery::{Container, Cpu, Interface},
        metrics::{decode, encode},
    };

    use super::*;

    const NOW: u64 = 20_000 * DAY_MS;

    fn report(cpu: f32, rx: u64) -> Report {
        let interface = |name: &str| Interface {
            name: name.into(),
            up: None,
            mac: None,
            mtu: None,
            addresses: Default::default(),
            rx_bytes: 0,
            tx_bytes: 0,
            rx_per_second: Some(rx),
            tx_per_second: None,
        };
        let container =
            |name: &str, state: &str| Container { name: name.into(), state: state.into(), ..Container::default() };
        Report {
            cpu: Some(Cpu { cores: None, percent: Some(cpu) }),
            interfaces: vec![interface("lo"), interface("veth1"), interface("eth0")],
            containers: Some(vec![container("idle", "exited"), container("web", "running")]),
            ..Report::default()
        }
    }

    fn read(recorder: &Recorder, from: u64, to: u64) -> (Vec<Sample>, Option<u64>) {
        let page = recorder.page(from, to).unwrap();
        // It goes on the wire as it is.
        assert_eq!(decode(&encode(&page).unwrap()).unwrap(), page);
        let Message::MetricsPage { samples, next } = page else { panic!("{page:?}") };
        (samples, next)
    }

    #[test]
    fn a_minute_is_one_sample_of_its_averages() {
        let folder = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        recorder.record(NOW + 1, &report(10.0, 100)).unwrap();
        recorder.record(NOW + 5_000, &report(30.0, 300)).unwrap();
        assert_eq!(read(&recorder, 0, u64::MAX), (vec![], None), "the minute is not over");
        recorder.record(NOW + RESOLUTION_MS, &report(0.0, 0)).unwrap();

        let (samples, next) = read(&recorder, 0, u64::MAX);
        let [sample] = &samples[..] else { panic!("{samples:?}") };
        assert_eq!((sample.at, sample.cpu_percent, next), (NOW, Some(20.0), None));
        assert_eq!(sample.interfaces, [Traffic { name: "eth0".into(), rx_per_second: Some(200), tx_per_second: None }]);
        let names: Vec<_> = sample.containers.iter().flatten().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["web", "idle"]);
    }

    #[test]
    fn a_range_is_read_in_pages_across_days_and_a_restart() {
        let folder = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        let start = NOW + DAY_MS - 700 * RESOLUTION_MS;
        for minute in 0..=1_400 {
            recorder.record(start + minute * RESOLUTION_MS, &report(1.0, 1)).unwrap();
        }
        // A line cut short by a crash is skipped, and the next one is whole.
        let last = recorder.file((start + 1_399 * RESOLUTION_MS) / DAY_MS);
        OpenOptions::new().append(true).open(last).unwrap().write_all(b"{\"at\":").unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        recorder.record(start + 1_401 * RESOLUTION_MS, &report(1.0, 1)).unwrap();
        recorder.record(start + 1_402 * RESOLUTION_MS, &report(1.0, 1)).unwrap();

        let (mut from, mut seen) = (start + RESOLUTION_MS, Vec::new());
        let to = start + 1_401 * RESOLUTION_MS;
        loop {
            let (samples, next) = read(&recorder, from, to);
            seen.extend(samples.iter().map(|sample| (sample.at - start) / RESOLUTION_MS));
            let Some(next) = next else { break };
            from = next;
        }
        // Minute 1400 was still open at the restart.
        assert_eq!(seen, (1..1_400).chain([1_401]).collect::<Vec<_>>());
    }

    #[test]
    fn old_days_go_and_so_do_the_oldest_past_the_size_cap() {
        let folder = tempfile::tempdir().unwrap();
        let other = folder.path().join("notes");
        fs::write(&other, "").unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        for day in 0..=9 {
            recorder.record(NOW + day * DAY_MS, &report(1.0, 1)).unwrap();
        }
        let kept = |recorder: &Recorder| recorder.days().unwrap().iter().map(|d| d.0 - 20_000).collect::<Vec<_>>();
        // Day 9 is still open; day 8 is the newest written.
        assert_eq!(kept(&recorder), (1..=8).collect::<Vec<_>>());

        recorder.max_bytes = recorder.days().unwrap()[0].1 * 3;
        recorder.record(NOW + 10 * DAY_MS, &report(1.0, 1)).unwrap();
        assert_eq!(kept(&recorder), [7, 8, 9]);
        assert!(other.exists());
    }

    #[test]
    fn a_sample_too_long_for_a_page_loses_containers_and_says_so() {
        let folder = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        let long = Container { name: "\"".repeat(256), state: "\"".repeat(256), ..Container::default() };
        let report = Report { containers: Some(vec![long; MAX_SAMPLE_CONTAINERS]), ..Report::default() };
        recorder.record(NOW, &report).unwrap();
        recorder.record(NOW + RESOLUTION_MS, &report).unwrap();
        let (samples, _) = read(&recorder, NOW, NOW);
        assert!(samples[0].truncated && samples[0].containers.as_ref().is_some_and(|all| !all.is_empty()));
    }
}
