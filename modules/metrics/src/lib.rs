//! A server's figures over time, kept in the module's own folder: one sample a minute for a week, then one an
//! hour for a year.
//!
//! It reads nothing from the server: it records the reports the discovery module made, which the Node passes on.
//!
//! One file a day, `<days since the Unix epoch>.jsonl`, one sample a line. Before it is removed, the day is
//! averaged into `<day>.hours.jsonl`. Only this crate reads them.

use std::{
    collections::{BTreeSet, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use porthmos_api::{
    MAX_MESSAGE_BYTES,
    discovery::Report,
    metrics::{
        ContainerState, MAX_SAMPLE_CONTAINERS, MAX_SAMPLE_DISKS, MAX_SAMPLE_INTERFACES, MAX_SAMPLES, Message, Sample,
        Scrape, Traffic,
    },
};

/// The stretch one sample covers.
pub const RESOLUTION_MS: u64 = 60_000;
/// The days of minutes kept before today.
pub const KEPT_DAYS: u64 = 7;
/// The days of hours kept before today.
pub const KEPT_HOURLY_DAYS: u64 = 365;
/// The most the files take; past it the oldest day of minutes goes, though it is not a week old.
pub const MAX_BYTES: u64 = 64 << 20;
/// Of `MAX_BYTES`, the part the hours may take is one in this many; past it the oldest of them go.
const HOURS_SHARE: u64 = 8;
const HOUR_MS: u64 = 3_600_000;
const MINUTES: &str = ".jsonl";
const HOURS: &str = ".hours.jsonl";
const DAY_MS: u64 = 86_400_000;
/// Room for the samples of a page, and so the longest one, leaving the rest of the message for its frame.
const PAGE_BYTES: usize = MAX_MESSAGE_BYTES - 1024;

pub struct Recorder {
    folder: PathBuf,
    max_bytes: u64,
    /// The stretch being read, not yet written: a restart loses it.
    open: Option<Open>,
    /// The newest scrape not yet in a sample.
    scraped: Option<Scrape>,
}

/// Readings, or samples, being averaged into one.
struct Open {
    /// As the last one said, but for `at`, the stretch's start; `cpu_percent` and `interfaces` are made at the end.
    sample: Sample,
    cpu: Mean,
    interfaces: Vec<(String, Mean, Mean)>,
    /// By name, for the containers of the last one.
    containers: HashMap<String, ContainerMeans>,
}

/// What of a container is averaged; the rest is as last read.
#[derive(Default)]
struct ContainerMeans {
    cpu: Mean,
    rx: Mean,
    tx: Mean,
}

#[derive(Default)]
struct Mean {
    sum: f64,
    count: u32,
}

impl Mean {
    fn add(&mut self, value: Option<f64>) {
        if let Some(value) = value {
            self.sum += value;
            self.count += 1;
        }
    }

    fn get(&self) -> Option<f64> {
        (self.count > 0).then(|| self.sum / f64::from(self.count))
    }
}

impl Open {
    fn new(at: u64) -> Self {
        let sample = Sample { at, ..Sample::default() };
        Self { sample, cpu: Mean::default(), interfaces: Vec::new(), containers: HashMap::new() }
    }

    fn add(&mut self, mut next: Sample) {
        next.at = self.sample.at;
        // A scrape comes less often than a report: the last one stands.
        if next.series.is_empty() {
            next.series = std::mem::take(&mut self.sample.series);
        }
        next.truncated |= self.sample.truncated;
        self.cpu.add(next.cpu_percent.take().map(f64::from));
        for container in next.containers.iter().flatten() {
            // shortcut: names that have gone are kept until the stretch ends, so a long one under churn holds
            // many; bound it if that shows.
            let means = self.containers.entry(container.name.clone()).or_default();
            means.cpu.add(container.cpu_millicores.map(f64::from));
            means.rx.add(container.rx_per_second.map(|rate| rate as f64));
            means.tx.add(container.tx_per_second.map(|rate| rate as f64));
        }
        for interface in std::mem::take(&mut next.interfaces) {
            let found = self.interfaces.iter().position(|(name, ..)| *name == interface.name);
            let index = match found {
                Some(index) => index,
                None if self.interfaces.len() < MAX_SAMPLE_INTERFACES => {
                    self.interfaces.push((interface.name, Mean::default(), Mean::default()));
                    self.interfaces.len() - 1
                }
                None => {
                    next.truncated = true;
                    continue;
                }
            };
            let (_, rx, tx) = &mut self.interfaces[index];
            rx.add(interface.rx_per_second.map(|rate| rate as f64));
            tx.add(interface.tx_per_second.map(|rate| rate as f64));
        }
        self.sample = next;
    }

    fn finish(self) -> Sample {
        let interfaces = self.interfaces.into_iter().map(|(name, rx, tx)| Traffic {
            name,
            rx_per_second: rx.get().map(|rate| rate as u64),
            tx_per_second: tx.get().map(|rate| rate as u64),
        });
        let mut sample = self.sample;
        for container in sample.containers.iter_mut().flatten() {
            let means = self.containers.get(&container.name);
            let cpu = means.and_then(|means| means.cpu.get());
            container.cpu_millicores = cpu.map(|millicores| millicores.round() as u32);
            container.rx_per_second = means.and_then(|means| means.rx.get()).map(|rate| rate as u64);
            container.tx_per_second = means.and_then(|means| means.tx.get()).map(|rate| rate as u64);
        }
        Sample { cpu_percent: self.cpu.get().map(|cpu| cpu as f32), interfaces: interfaces.collect(), ..sample }
    }
}

impl Recorder {
    pub fn new(folder: PathBuf) -> Self {
        Self { folder, max_bytes: MAX_BYTES, open: None, scraped: None }
    }

    /// Takes a reading of the Prometheus endpoints, for the stretch of the next report.
    pub fn scraped(&mut self, scrape: Scrape) {
        self.scraped = Some(scrape);
    }

    /// Takes a reading made at `now`, writing the stretch before it once `now` is past it.
    pub fn record(&mut self, now: u64, report: &Report) -> io::Result<()> {
        let at = now - now % RESOLUTION_MS;
        let done = self.open.take_if(|open| open.sample.at != at);
        let mut sample = reading(at, report);
        if let Some(scrape) = self.scraped.take() {
            sample.series = scrape.series;
            sample.truncated |= scrape.truncated;
        }
        self.open.get_or_insert_with(|| Open::new(at)).add(sample);
        done.map_or(Ok(()), |done| self.write(done.finish()))
    }

    fn write(&self, mut sample: Sample) -> io::Result<()> {
        let mut line = fit(&mut sample)?;
        line.push(b'\n');
        let today = sample.at / DAY_MS;
        let mut file = OpenOptions::new().create(true).append(true).read(true).open(self.file(today, MINUTES))?;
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
        let mut failed = Ok(());
        let mut minutes = Vec::new();
        for (day, size) in self.days(MINUTES)? {
            if day >= today.saturating_sub(KEPT_DAYS) {
                minutes.push((day, size));
            } else if let Err(error) = self.roll_up(day) {
                // Kept to be tried again; the size cap below still holds.
                minutes.push((day, size));
                failed = Err(error);
            } else {
                fs::remove_file(self.file(day, MINUTES))?;
            }
        }
        let share = self.max_bytes / HOURS_SHARE;
        let mut hours = self.prune_hours(today)?;
        let mut total: u64 = minutes.iter().map(|(_, size)| size).sum();
        for (day, size) in minutes {
            // What the hours hold over their share is removed below.
            if total + hours.min(share) <= self.max_bytes || day == today {
                break;
            }
            // Here the bound matters more than the day's hours.
            if let Err(error) = self.roll_up(day) {
                failed = Err(error);
            }
            fs::remove_file(self.file(day, MINUTES))?;
            total -= size;
            hours = self.days(HOURS)?.iter().map(|(_, size)| size).sum();
        }
        self.prune_hours(today)?;
        failed
    }

    /// Removes the hours too old or past their share, and gives the bytes of the rest.
    fn prune_hours(&self, today: u64) -> io::Result<u64> {
        let days = self.days(HOURS)?;
        let mut total: u64 = days.iter().map(|(_, size)| size).sum();
        for (day, size) in days {
            if day >= today.saturating_sub(KEPT_HOURLY_DAYS) && total <= self.max_bytes / HOURS_SHARE {
                break;
            }
            fs::remove_file(self.file(day, HOURS))?;
            total -= size;
        }
        Ok(total)
    }

    /// Writes the hours of a day whose minutes are about to go, whole or not at all. Hours already there are
    /// left: after a crash they are whole, and minutes written since the clock was set back hold less.
    fn roll_up(&self, day: u64) -> io::Result<()> {
        let hours = self.file(day, HOURS);
        if hours.try_exists()? {
            return Ok(());
        }
        let new = self.folder.join("hours.tmp");
        let mut file = File::create(&new)?;
        let mut keep = |open: Open| -> io::Result<()> {
            let mut line = fit(&mut open.finish())?;
            line.push(b'\n');
            file.write_all(&line)
        };
        let (mut open, mut last): (Option<Open>, Option<u64>) = (None, None);
        for sample in samples(&self.file(day, MINUTES))? {
            let sample = sample?;
            if last.is_some_and(|last| sample.at <= last) {
                continue;
            }
            last = Some(sample.at);
            let at = sample.at - sample.at % HOUR_MS;
            if let Some(done) = open.take_if(|open| open.sample.at != at) {
                keep(done)?;
            }
            open.get_or_insert_with(|| Open::new(at)).add(sample);
        }
        open.map(keep).transpose()?;
        file.sync_all()?;
        fs::rename(&new, hours)?;
        File::open(&self.folder)?.sync_all()
    }

    fn file(&self, day: u64, kind: &str) -> PathBuf {
        self.folder.join(format!("{day}{kind}"))
    }

    /// The days that have a file of this kind and its size, oldest first. Other files are not ours to touch.
    fn days(&self, kind: &str) -> io::Result<Vec<(u64, u64)>> {
        let mut days = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            let name = entry.file_name();
            let day = name.to_str().and_then(|name| name.strip_suffix(kind)).and_then(|day| day.parse().ok());
            if let Some(day) = day {
                days.push((day, entry.metadata()?.len()));
            }
        }
        days.sort_unstable();
        Ok(days)
    }

    /// The `metrics_page` of the samples from `from` to `to`, averaged over stretches of `step` milliseconds if
    /// one is asked for, rounded up to whole minutes. A day whose minutes are gone gives its hours. Samples
    /// written after the clock was set back are left out until it has passed the ones before them.
    ///
    /// shortcut: a stretch over a day that holds both weighs an hour as one minute; weigh them if a chart shows it.
    pub fn page(&self, from: u64, to: u64, step: Option<u64>) -> io::Result<Message> {
        // As narrow as this, every sample is a stretch of its own.
        let width = step.map_or(1, |step| step.div_ceil(RESOLUTION_MS).max(1).saturating_mul(RESOLUTION_MS));
        let mut page = Page { samples: Vec::new(), bytes: 0 };
        let (mut open, mut last): (Option<Open>, Option<u64>) = (None, None);
        let days: BTreeSet<u64> =
            [self.days(HOURS)?, self.days(MINUTES)?].into_iter().flatten().map(|(day, _)| day).collect();
        for day in days.range(from / DAY_MS..=to / DAY_MS) {
            let minutes = self.file(*day, MINUTES);
            let file = if minutes.try_exists()? { minutes } else { self.file(*day, HOURS) };
            for sample in samples(&file)? {
                let sample = sample?;
                if sample.at < from || sample.at > to || last.is_some_and(|last| sample.at <= last) {
                    continue;
                }
                last = Some(sample.at);
                let at = sample.at - sample.at % width;
                if let Some(done) = open.take_if(|open| open.sample.at != at)
                    && let Some(next) = page.push(done.finish())?
                {
                    return Ok(Message::MetricsPage { samples: page.samples, next: Some(next) });
                }
                open.get_or_insert_with(|| Open::new(at)).add(sample);
            }
        }
        let next = open.map(|open| page.push(open.finish())).transpose()?.flatten();
        Ok(Message::MetricsPage { samples: page.samples, next })
    }
}

struct Page {
    samples: Vec<Sample>,
    bytes: usize,
}

impl Page {
    /// Adds `sample`, or gives its `at` back as the cursor when there is no room.
    fn push(&mut self, mut sample: Sample) -> io::Result<Option<u64>> {
        self.bytes += fit(&mut sample)?.len() + 1;
        if self.samples.len() == MAX_SAMPLES || self.bytes > PAGE_BYTES {
            return Ok(Some(sample.at));
        }
        self.samples.push(sample);
        Ok(None)
    }
}

/// The sample as written, with containers and then series left out until a page can hold it.
fn fit(sample: &mut Sample) -> io::Result<Vec<u8>> {
    let mut line = serde_json::to_vec(sample)?;
    while line.len() >= PAGE_BYTES {
        match sample.containers.as_mut().filter(|all| !all.is_empty()) {
            Some(containers) => containers.truncate(containers.len() / 2),
            None if !sample.series.is_empty() => sample.series.truncate(sample.series.len() / 2),
            None => return Err(io::Error::other("a sample is too long to keep")),
        }
        sample.truncated = true;
        line = serde_json::to_vec(sample)?;
    }
    Ok(line)
}

/// The samples of a file, but for lines that are not one, as a crash leaves.
fn samples(file: &Path) -> io::Result<impl Iterator<Item = io::Result<Sample>>> {
    let lines = BufReader::new(File::open(file)?).split(b'\n');
    Ok(lines.filter_map(|line| line.map(|line| serde_json::from_slice(&line).ok()).transpose()))
}

/// A report as a sample of its own.
fn reading(at: u64, report: &Report) -> Sample {
    let mut disks = report.disks.clone();
    let mut truncated = disks.len() > MAX_SAMPLE_DISKS;
    disks.truncate(MAX_SAMPLE_DISKS);
    let containers = report.containers.as_ref().map(|all| {
        let state = |c: &porthmos_api::discovery::Container| ContainerState {
            name: c.name.clone(),
            state: c.state.clone(),
            cpu_millicores: c.cpu_millicores,
            memory_bytes: c.memory_bytes,
            rx_per_second: c.rx_per_second,
            tx_per_second: c.tx_per_second,
        };
        let mut all: Vec<ContainerState> = all.iter().map(state).collect();
        // The running ones are the ones to keep.
        all.sort_by_key(|container| container.state != "running");
        truncated |= all.len() > MAX_SAMPLE_CONTAINERS;
        all.truncate(MAX_SAMPLE_CONTAINERS);
        all
    });
    // Loopback says nothing, and containers' interfaces come and go with them.
    let interfaces = report
        .interfaces
        .iter()
        .filter(|i| i.name != "lo" && !i.name.starts_with("veth"))
        .map(|i| Traffic { name: i.name.clone(), rx_per_second: i.rx_per_second, tx_per_second: i.tx_per_second })
        .collect();
    let cpu_percent = report.cpu.as_ref().and_then(|cpu| cpu.percent);
    let load = report.load.map(|load| load.one);
    Sample {
        at,
        cpu_percent,
        load,
        memory: report.memory,
        disks,
        interfaces,
        containers,
        truncated,
        ..Sample::default()
    }
}

#[cfg(test)]
mod tests {
    use porthmos_api::{
        discovery::{Container, Cpu, Interface},
        metrics::{Series, decode, encode},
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
        read_by(recorder, from, to, None)
    }

    fn read_by(recorder: &Recorder, from: u64, to: u64, step: Option<u64>) -> (Vec<Sample>, Option<u64>) {
        let page = recorder.page(from, to, step).unwrap();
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
        let last = recorder.file((start + 1_399 * RESOLUTION_MS) / DAY_MS, MINUTES);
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
    fn a_containers_rates_are_averaged_and_its_memory_is_the_last() {
        let folder = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        for (second, cpu, memory) in [(1, None, 10), (5, Some(1000), 20), (10, Some(2000), 30), (70, Some(0), 40)] {
            let web = Container {
                name: "web".into(),
                state: "running".into(),
                cpu_millicores: cpu,
                memory_bytes: Some(memory),
                rx_per_second: cpu.map(u64::from),
                tx_per_second: cpu.map(|cpu| u64::from(cpu) * 2),
                ..Container::default()
            };
            let report = Report { containers: Some(vec![web]), ..Report::default() };
            recorder.record(NOW + second * 1000, &report).unwrap();
        }
        let (samples, _) = read(&recorder, 0, u64::MAX);
        let web = &samples[0].containers.as_ref().unwrap()[0];
        assert_eq!((web.cpu_millicores, web.memory_bytes), (Some(1500), Some(30)));
        assert_eq!((web.rx_per_second, web.tx_per_second), (Some(1500), Some(3000)));
    }

    #[test]
    fn the_last_scrape_of_a_stretch_is_kept_as_it_was() {
        let folder = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        let scrape = |value| Scrape {
            series: vec![Series { endpoint: "e".into(), name: "up".into(), value }],
            truncated: false,
        };
        for (second, value) in [(1, Some(1.0)), (20, None), (40, Some(5.0)), (50, None), (70, None), (130, None)] {
            if let Some(value) = value {
                recorder.scraped(scrape(value));
            }
            recorder.record(NOW + second * 1000, &Report::default()).unwrap();
        }
        let (samples, _) = read(&recorder, 0, u64::MAX);
        let values: Vec<Vec<f64>> = samples.iter().map(|s| s.series.iter().map(|s| s.value).collect()).collect();
        // Not averaged, and not carried into a minute that had none.
        assert_eq!(values, [vec![5.0], vec![]]);
        let (hour, _) = read_by(&recorder, 0, u64::MAX, Some(3_600_000));
        assert_eq!(hour[0].series[0].value, 5.0);
    }

    #[test]
    fn a_step_averages_the_samples_of_each_stretch() {
        let folder = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        for minute in 0..=1_200_u16 {
            let report = report(f32::from(minute % 2) * 10.0, u64::from(minute % 2) * 100);
            recorder.record(NOW + u64::from(minute) * RESOLUTION_MS, &report).unwrap();
        }
        // Two minutes, however the step is short of them; the stretches are whole multiples of it.
        let (samples, next) = read_by(&recorder, NOW + RESOLUTION_MS, u64::MAX, Some(RESOLUTION_MS + 1));
        assert_eq!((samples[0].at, samples[0].cpu_percent), (NOW, Some(10.0)));
        assert_eq!((samples[1].at, samples[1].cpu_percent), (NOW + 2 * RESOLUTION_MS, Some(5.0)));
        assert_eq!(samples[1].interfaces[0].rx_per_second, Some(50));
        // Past a page, the cursor carries on at the next stretch.
        let next = next.unwrap();
        assert_eq!(next, samples.last().unwrap().at + 2 * RESOLUTION_MS);
        let (rest, _) = read_by(&recorder, next, u64::MAX, Some(2 * RESOLUTION_MS));
        assert_eq!(rest[0].at, next);
        // One stretch for all of it.
        let (all, next) = read_by(&recorder, 0, u64::MAX, Some(u64::MAX));
        assert_eq!((all.len(), all[0].cpu_percent, next), (1, Some(5.0), None));
    }

    /// The days kept as files of this kind, counted from `NOW`'s.
    fn kept(recorder: &Recorder, kind: &str) -> Vec<u64> {
        recorder.days(kind).unwrap().iter().map(|d| d.0 - 20_000).collect()
    }

    /// Minute files as they were before there were hours.
    fn write_day(folder: &Path, day: u64, minutes: &[(u64, f32)]) {
        let line = |(minute, cpu): &(u64, f32)| {
            let at = NOW + day * DAY_MS + minute * RESOLUTION_MS;
            serde_json::to_string(&Sample { at, cpu_percent: Some(*cpu), ..Sample::default() }).unwrap() + "\n"
        };
        let text: String = minutes.iter().map(line).collect();
        fs::write(folder.join(format!("{}.jsonl", 20_000 + day)), text).unwrap();
    }

    fn cpu_by_minute(samples: &[Sample]) -> Vec<(u64, f32)> {
        samples.iter().map(|s| ((s.at - NOW) / RESOLUTION_MS, s.cpu_percent.unwrap())).collect()
    }

    #[test]
    fn a_day_past_the_week_is_read_by_the_hour() {
        let folder = tempfile::tempdir().unwrap();
        let other = folder.path().join("notes");
        fs::write(&other, "").unwrap();
        write_day(folder.path(), 0, &[(0, 10.0), (59, 30.0), (60, 50.0)]);
        write_day(folder.path(), 1, &[(0, 1.0), (1, 3.0)]);
        let mut recorder = Recorder::new(folder.path().into());
        // Day 8 is the first to be more than a week after day 0.
        recorder.record(NOW + 8 * DAY_MS, &report(5.0, 1)).unwrap();
        recorder.record(NOW + 8 * DAY_MS + RESOLUTION_MS, &report(5.0, 1)).unwrap();

        assert_eq!((kept(&recorder, MINUTES), kept(&recorder, HOURS)), (vec![1, 8], vec![0]));
        let day = DAY_MS / RESOLUTION_MS;
        let (samples, next) = read(&recorder, 0, u64::MAX);
        let expected = [(0, 20.0), (60, 50.0), (day, 1.0), (day + 1, 3.0), (8 * day, 5.0)];
        assert_eq!((cpu_by_minute(&samples), next), (expected.to_vec(), None));
        let (by_day, _) = read_by(&recorder, 0, u64::MAX, Some(DAY_MS));
        assert_eq!(cpu_by_minute(&by_day)[..2], [(0, 35.0), (day, 2.0)]);
        assert!(other.exists());
    }

    #[test]
    fn hours_once_written_are_kept_and_go_after_a_year() {
        let folder = tempfile::tempdir().unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        write_day(folder.path(), 0, &[(0, 10.0)]);
        recorder.roll_up(20_000).unwrap();
        // As after a crash between the two, or the clock set back.
        write_day(folder.path(), 0, &[(0, 90.0)]);
        recorder.record(NOW + 20 * DAY_MS, &report(1.0, 1)).unwrap();
        recorder.record(NOW + 20 * DAY_MS + RESOLUTION_MS, &report(1.0, 1)).unwrap();
        assert_eq!(cpu_by_minute(&read(&recorder, 0, NOW).0), [(0, 10.0)]);

        recorder.record(NOW + (KEPT_HOURLY_DAYS + 1) * DAY_MS, &report(1.0, 1)).unwrap();
        recorder.record(NOW + (KEPT_HOURLY_DAYS + 2) * DAY_MS, &report(1.0, 1)).unwrap();
        assert_eq!(kept(&recorder, HOURS), [20]);
    }

    #[test]
    fn past_the_size_cap_the_oldest_minutes_become_hours_and_the_oldest_hours_go() {
        let folder = tempfile::tempdir().unwrap();
        let hour: Vec<(u64, f32)> = (0..60).map(|minute| (minute, 1.0)).collect();
        for day in 0..6 {
            write_day(folder.path(), day, &hour);
        }
        let mut recorder = Recorder::new(folder.path().into());
        let one = recorder.days(MINUTES).unwrap()[0].1;
        // Three days of minutes and a little, of which the hours may take an eighth.
        recorder.max_bytes = one * 7 / 2;
        recorder.record(NOW + 6 * DAY_MS, &report(1.0, 1)).unwrap();
        recorder.record(NOW + 6 * DAY_MS + RESOLUTION_MS, &report(1.0, 1)).unwrap();

        assert_eq!(kept(&recorder, MINUTES), [3, 4, 5, 6]);
        assert_eq!(kept(&recorder, HOURS), [0, 1, 2]);
        let total = |recorder: &Recorder| -> u64 {
            [MINUTES, HOURS].iter().flat_map(|kind| recorder.days(kind).unwrap()).map(|d| d.1).sum()
        };
        assert!(total(&recorder) <= recorder.max_bytes);

        recorder.max_bytes = one;
        recorder.record(NOW + 6 * DAY_MS + 2 * RESOLUTION_MS, &report(1.0, 1)).unwrap();
        assert_eq!(kept(&recorder, MINUTES), [6]);
        let hours: u64 = recorder.days(HOURS).unwrap().iter().map(|d| d.1).sum();
        assert!(total(&recorder) <= recorder.max_bytes && hours <= recorder.max_bytes / HOURS_SHARE);
    }

    #[test]
    fn minutes_are_not_removed_for_age_until_their_hours_are_written() {
        let folder = tempfile::tempdir().unwrap();
        write_day(folder.path(), 0, &[(0, 10.0)]);
        // Nothing can be written where the hours are made.
        fs::create_dir(folder.path().join("hours.tmp")).unwrap();
        let mut recorder = Recorder::new(folder.path().into());
        recorder.record(NOW + 8 * DAY_MS, &report(1.0, 1)).unwrap();
        recorder.record(NOW + 8 * DAY_MS + RESOLUTION_MS, &report(1.0, 1)).unwrap_err();
        assert_eq!((kept(&recorder, MINUTES), kept(&recorder, HOURS)), (vec![0, 8], vec![]));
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
