//! How each check stands and which groups have been told of as failing. Written to the module's folder, so
//! that a restart tells nothing again.

use std::{
    collections::{BTreeMap, BTreeSet},
    hash::{DefaultHasher, Hash, Hasher},
};

use porthmos_api::checks::{Report, State as Stands};
use serde::{Deserialize, Serialize};

use crate::check::Named;

/// The misses in a row that make a check failing.
pub(crate) const MISSES: u32 = 3;
/// The pause before news is sent again, and how old it may get, in milliseconds.
const AGAIN: u64 = 300_000;
const KEPT_FOR: u64 = 86_400_000;

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct State {
    checks: BTreeMap<String, One>,
    /// The groups told of as failing and not yet as recovered.
    told: BTreeSet<String>,
    /// What was told and notify has not yet said it kept, oldest first.
    #[serde(default)]
    unkept: Vec<News>,
}

#[derive(Serialize, Deserialize)]
struct News {
    failed: bool,
    group: String,
    at: u64,
    /// Not written down, so that a restart sends it at once.
    #[serde(skip)]
    sent: Option<u64>,
}

impl News {
    fn kind(&self) -> &'static str {
        if self.failed { "check.failed" } else { "check.recovered" }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct One {
    /// Of what it tries. Another target is another check, and starts over.
    tries: u64,
    misses: u32,
    #[serde(default)]
    passes: u32,
    /// `None` until a success, or enough misses.
    failing: Option<bool>,
    why: Option<String>,
    since: Option<u64>,
}

fn tries(named: &Named) -> u64 {
    let mut hash = DefaultHasher::new();
    (named.check.kind, &named.check.target, named.check.status, named.check.above).hash(&mut hash);
    // Only where there is one, so that the checks kept from before it keep their state.
    if let Some(source) = &named.check.source {
        source.hash(&mut hash);
    }
    hash.finish()
}

fn group(named: &Named) -> &str {
    named.check.group.as_deref().unwrap_or(&named.name)
}

impl State {
    /// Forgets what is no longer configured.
    pub fn configure(&mut self, checks: &[Named]) {
        let mut old = std::mem::take(&mut self.checks);
        for named in checks {
            let tries = tries(named);
            let one = old.remove(&named.name).filter(|one| one.tries == tries);
            self.checks.insert(named.name.clone(), one.unwrap_or(One { tries, ..One::default() }));
        }
        self.told.retain(|told| checks.iter().any(|named| group(named) == told));
        self.unkept.retain(|news| checks.iter().any(|named| group(named) == news.group));
    }

    /// Takes the outcome of one try of `name`. `misses` in a row make it failing, `again` successes end that.
    pub fn tried(&mut self, name: &str, misses: u32, again: u32, outcome: Result<(), String>, now: u64) {
        let Some(one) = self.checks.get_mut(name) else { return };
        let failing = match outcome {
            Ok(()) => {
                (one.misses, one.why) = (0, None);
                one.passes = one.passes.saturating_add(1);
                if one.failing == Some(true) && one.passes < again { one.failing } else { Some(false) }
            }
            Err(why) => {
                one.passes = 0;
                one.misses = one.misses.saturating_add(1);
                one.why = Some(why);
                if one.misses >= misses { Some(true) } else { one.failing }
            }
        };
        if failing != one.failing {
            (one.failing, one.since) = (failing, Some(now));
        }
    }

    /// A try of `name` that found nothing out: it no longer passes, and `MISSES` in a row make it failing.
    pub fn unread(&mut self, name: &str, now: u64) {
        self.tried(name, MISSES, MISSES, Err("could not be counted".into()), now);
        if let Some(one) = self.checks.get_mut(name).filter(|one| one.failing == Some(false)) {
            (one.failing, one.since) = (None, Some(now));
        }
    }

    /// What is to be told now, as `(kind, group)`; each only once. A group fails with its first member that is
    /// not silenced, and recovers when all pass. A silenced member causes neither: what still holds when its
    /// silence ends is told then.
    pub fn tell(&mut self, checks: &[Named], now: u64) -> Vec<(&'static str, String)> {
        #[derive(Default)]
        struct Group {
            alerting: bool,
            heard: bool,
            unsettled: bool,
        }
        let mut groups = BTreeMap::<&str, Group>::new();
        for named in checks {
            let failing = self.checks.get(&named.name).and_then(|one| one.failing);
            let silenced = named.check.silenced_until().is_some_and(|until| now < until);
            let of = groups.entry(group(named)).or_default();
            of.alerting |= failing == Some(true) && !silenced;
            of.heard |= !silenced;
            of.unsettled |= failing != Some(false);
        }
        let mut news: Vec<(&'static str, String)> = Vec::new();
        for (group, of) in groups {
            if of.alerting && self.told.insert(group.into()) {
                news.push(("check.failed", group.into()));
            } else if of.heard && !of.unsettled && self.told.remove(group) {
                news.push(("check.recovered", group.into()));
            }
        }
        for (kind, group) in &news {
            let failed = *kind == "check.failed";
            self.unkept.push(News { failed, group: group.clone(), at: now, sent: None });
        }
        news
    }

    /// What is to be sent now: of each group the oldest not yet kept, so that a recovery never overtakes its
    /// failure.
    pub fn due(&mut self, now: u64) -> Vec<(&'static str, String)> {
        self.unkept.retain(|news| now.saturating_sub(news.at) <= KEPT_FOR);
        let mut seen = BTreeSet::new();
        let mut due = Vec::new();
        for news in &mut self.unkept {
            if seen.insert(news.group.clone()) && news.sent.is_none_or(|sent| now.saturating_sub(sent) >= AGAIN) {
                news.sent = Some(now);
                due.push((news.kind(), news.group.clone()));
            }
        }
        due
    }

    /// notify has `kind` of `group`.
    pub fn kept(&mut self, kind: &str, group: &str) {
        if let Some(at) = self.unkept.iter().position(|news| news.kind() == kind && news.group == group) {
            self.unkept.remove(at);
        }
    }

    pub fn report(&self, checks: &[Named]) -> Report {
        let checks = checks.iter().filter_map(|named| {
            let one = self.checks.get(&named.name)?;
            Some(porthmos_api::checks::Check {
                name: named.name.clone(),
                group: group(named).into(),
                state: match one.failing {
                    None => Stands::Unknown,
                    Some(false) => Stands::Passing,
                    Some(true) => Stands::Failing,
                },
                why: one.why.clone(),
                since: one.since,
                silenced_until: named.check.silenced_until(),
            })
        });
        Report { checks: checks.collect(), truncated: false }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::Check;

    fn named(name: &str, group: Option<&str>, silence_until: Option<&str>) -> Named {
        let check = serde_json::from_value::<Check>(serde_json::json!({
            "type": "tcp", "target": format!("{name}.example:1"), "group": group, "silence_until": silence_until,
        }));
        Named { name: name.into(), check: check.unwrap() }
    }

    fn miss(state: &mut State, name: &str, times: u32) {
        for _ in 0..times {
            state.tried(name, MISSES, 1, Err("cannot connect".into()), 1);
        }
    }

    fn kinds(news: Vec<(&str, String)>) -> Vec<String> {
        news.into_iter().map(|(kind, group)| format!("{kind} {group}")).collect()
    }

    #[test]
    fn a_group_is_told_of_once_when_it_fails_and_once_when_all_pass_again() {
        let checks = [named("web", Some("shop"), None), named("db", Some("shop"), None), named("mail", None, None)];
        let mut state = State::default();
        state.configure(&checks);
        miss(&mut state, "web", 2);
        assert!(state.tell(&checks, 0).is_empty(), "two misses are not enough");
        miss(&mut state, "web", 1);
        assert_eq!(kinds(state.tell(&checks, 0)), ["check.failed shop"]);
        miss(&mut state, "db", 3);
        miss(&mut state, "mail", 3);
        assert_eq!(kinds(state.tell(&checks, 0)), ["check.failed mail"]);
        state.tried("web", MISSES, 1, Ok(()), 2);
        assert!(state.tell(&checks, 0).is_empty(), "db still fails");

        // After a restart nothing is told again.
        let mut state: State = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        state.configure(&checks);
        assert!(state.tell(&checks, 0).is_empty());
        state.tried("db", MISSES, 1, Ok(()), 3);
        assert_eq!(kinds(state.tell(&checks, 0)), ["check.recovered shop"]);
    }

    #[test]
    fn a_silenced_check_tells_what_still_holds_when_the_silence_ends() {
        let quiet = [named("web", None, Some("1970-01-01T00:00:10Z"))];
        let mut state = State::default();
        state.configure(&quiet);
        miss(&mut state, "web", 3);
        assert!(state.tell(&quiet, 9_999).is_empty());
        assert_eq!(state.report(&quiet).checks[0].state, Stands::Failing, "it still shows");
        assert_eq!(kinds(state.tell(&quiet, 10_000)), ["check.failed web"]);
        state.tried("web", MISSES, 1, Ok(()), 2);
        assert!(state.tell(&quiet, 0).is_empty(), "silenced again, the recovery waits");
        assert_eq!(kinds(state.tell(&quiet, 10_000)), ["check.recovered web"]);
    }

    #[test]
    fn a_figure_recovers_only_after_as_many_passes_as_it_takes_to_fail() {
        let checks = [named("cpu", None, None)];
        let mut state = State::default();
        state.configure(&checks);
        miss(&mut state, "cpu", 3);
        assert_eq!(state.tell(&checks, 0).len(), 1);
        for _ in 0..2 {
            state.tried("cpu", MISSES, MISSES, Ok(()), 2);
        }
        miss(&mut state, "cpu", 1);
        state.tried("cpu", MISSES, MISSES, Ok(()), 2);
        assert!(state.tell(&checks, 0).is_empty(), "the passes were not in a row");
        for _ in 0..2 {
            state.tried("cpu", MISSES, MISSES, Ok(()), 2);
        }
        assert_eq!(kinds(state.tell(&checks, 0)), ["check.recovered cpu"]);
    }

    #[test]
    fn a_new_target_starts_over_and_an_untried_member_holds_the_recovery() {
        let mut checks = vec![named("web", Some("shop"), None), named("db", Some("shop"), None)];
        let mut state = State::default();
        state.configure(&checks);
        miss(&mut state, "web", 3);
        state.tried("db", MISSES, 1, Ok(()), 1);
        assert_eq!(state.tell(&checks, 0).len(), 1);
        checks[0].check.target = "new.example:1".into();
        state.configure(&checks);
        assert!(state.tell(&checks, 0).is_empty(), "nothing is known of the new target");
        state.tried("web", MISSES, 1, Ok(()), 2);
        assert_eq!(kinds(state.tell(&checks, 0)), ["check.recovered shop"]);
    }

    #[test]
    fn news_is_due_again_until_notify_has_kept_it_and_in_order() {
        let checks = [named("web", None, None)];
        let mut state = State::default();
        state.configure(&checks);
        miss(&mut state, "web", 3);
        state.tell(&checks, 0);
        assert_eq!(kinds(state.due(0)), ["check.failed web"]);
        assert!(state.due(AGAIN - 1).is_empty(), "not so soon again");
        state.tried("web", MISSES, 1, Ok(()), 2);
        state.tell(&checks, 2);
        assert_eq!(kinds(state.due(AGAIN)), ["check.failed web"], "the recovery waits behind it");

        // A restart sends it at once.
        let mut state: State = serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();
        state.configure(&checks);
        assert_eq!(kinds(state.due(AGAIN + 1)), ["check.failed web"]);
        state.kept("check.failed", "web");
        assert_eq!(kinds(state.due(AGAIN + 2)), ["check.recovered web"]);
        state.kept("check.recovered", "web");
        assert!(state.due(3 * AGAIN).is_empty());
    }

    #[test]
    fn news_nobody_keeps_is_given_up_after_a_day() {
        let checks = [named("web", None, None)];
        let mut state = State::default();
        state.configure(&checks);
        miss(&mut state, "web", 3);
        state.tell(&checks, 0);
        assert_eq!(state.due(KEPT_FOR).len(), 1);
        assert!(state.due(KEPT_FOR + AGAIN).is_empty());
    }
}
