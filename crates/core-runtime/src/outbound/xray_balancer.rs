//! Xray provider balancing over the ordinary Xrust outbound table.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use core_config::xray_balancer::{Cost, LeastLoad, Options, Strategy};
use regex::{Regex, RegexBuilder};
use serde_json::Value;

use super::xray_observatory::Observation;
use crate::route::RouterInner;

tokio::task_local! {
    /// Delay probes use the live policy without consuming a traffic selection.
    pub(crate) static MANUAL_PROBE: ();
}

pub struct XrayBalancer {
    options: Options,
    members: Vec<Member>,
    by_index: HashMap<usize, usize>,
    fallback: Option<usize>,
    picker: Mutex<Picker>,
    last: AtomicUsize,
}

#[cfg(any(feature = "clash-api", test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Available,
    Unverified,
    Fallback(usize),
    Unavailable,
}

struct Member {
    index: usize,
    original: String,
    cost_scale: f64,
}

#[derive(Default)]
struct Picker {
    snapshot: Option<Arc<[Observation]>>,
    pool: Vec<usize>,
    cursor: usize,
}

impl XrayBalancer {
    pub fn build(value: &Value, at: &str) -> anyhow::Result<Self> {
        Ok(Self {
            options: Options::parse(value, at).map_err(anyhow::Error::msg)?,
            members: Vec::new(),
            by_index: HashMap::new(),
            fallback: None,
            picker: Mutex::new(Picker::default()),
            last: AtomicUsize::new(usize::MAX),
        })
    }

    pub fn resolve(
        &mut self,
        tags: &HashMap<String, usize>,
        default: Option<usize>,
    ) -> anyhow::Result<()> {
        let originals = self
            .options
            .outbound_names
            .as_ref()
            .unwrap_or(&self.options.outbounds);
        let costs = match &self.options.strategy {
            Strategy::LeastLoad(settings) => {
                settings.costs.iter().filter_map(Weight::compile).collect()
            }
            _ => Vec::new(),
        };
        let resolve = |tag: &str| {
            tags.get(tag)
                .copied()
                .ok_or_else(|| anyhow::anyhow!("xray_balancer references unknown outbound {tag:?}"))
        };
        for (tag, original) in self.options.outbounds.iter().zip(originals) {
            self.members.push(Member {
                index: resolve(tag)?,
                original: original.clone(),
                cost_scale: costs
                    .iter()
                    .find_map(|rule| rule.value(original))
                    .unwrap_or(1.0)
                    .sqrt(),
            });
        }
        self.members
            .sort_by(|left, right| left.original.cmp(&right.original));
        self.by_index.extend(
            self.members
                .iter()
                .enumerate()
                .map(|(position, member)| (member.index, position)),
        );
        self.fallback = self
            .options
            .fallback
            .as_deref()
            .or(self.options.default.as_deref())
            .map(resolve)
            .transpose()?
            .or(default);
        let pool = self.build_pool(&[]);
        self.picker.get_mut().expect("xray balancer picker").pool = pool;
        Ok(())
    }

    pub fn observer_tag(&self) -> Option<&str> {
        self.options.observatory.as_deref()
    }

    pub fn all(&self) -> &[String] {
        &self.options.outbounds
    }

    pub fn now(&self) -> Option<usize> {
        let index = self.last.load(Ordering::Relaxed);
        (index != usize::MAX).then_some(index)
    }

    pub fn pick(&self, router: &RouterInner) -> io::Result<usize> {
        self.pick_from(self.observations(router))?
            .ok_or_else(|| io::Error::other("xray_balancer has no qualified or fallback outbound"))
    }

    #[cfg(feature = "clash-api")]
    pub(crate) fn status(&self, router: &RouterInner) -> Status {
        self.status_from(self.observations(router))
    }

    fn observations(&self, router: &RouterInner) -> Option<Arc<[Observation]>> {
        self.observer_tag()
            .filter(|_| self.uses_observation())
            .and_then(|tag| router.xray_observatories.get(tag))
            .map(|observer| observer.snapshot())
    }

    fn uses_observation(&self) -> bool {
        match self.options.strategy {
            Strategy::Random | Strategy::RoundRobin => self.options.fallback.is_some(),
            Strategy::LeastPing | Strategy::LeastLoad(_) => true,
        }
    }

    #[cfg(any(feature = "clash-api", test))]
    fn status_from(&self, snapshot: Option<Arc<[Observation]>>) -> Status {
        let snapshot = snapshot.filter(|_| self.uses_observation());
        let observations = snapshot.as_deref().unwrap_or_default();
        if self.build_pool(observations).is_empty() {
            return self.fallback.map_or(Status::Unavailable, Status::Fallback);
        }
        if observations
            .iter()
            .any(|record| record.alive && self.by_index.contains_key(&record.index))
        {
            Status::Available
        } else {
            Status::Unverified
        }
    }

    fn pick_from(&self, snapshot: Option<Arc<[Observation]>>) -> io::Result<Option<usize>> {
        let snapshot = snapshot.filter(|_| self.uses_observation());
        let advance = MANUAL_PROBE.try_with(|_| ()).is_err();
        let mut picker = self.picker.lock().expect("xray balancer picker");
        let changed = match (&picker.snapshot, &snapshot) {
            (Some(old), Some(new)) => !Arc::ptr_eq(old, new),
            (None, None) => false,
            _ => true,
        };
        if changed {
            picker.pool = self.build_pool(snapshot.as_deref().unwrap_or_default());
            picker.snapshot = snapshot;
        }
        let count = picker.pool.len();
        let index = if count == 0 {
            self.fallback
        } else {
            let position = match self.options.strategy {
                Strategy::RoundRobin => {
                    let cursor = picker.cursor % count;
                    if advance {
                        picker.cursor = (cursor + 1) % count;
                    }
                    cursor
                }
                Strategy::LeastPing => 0,
                _ => random_index(count)?,
            };
            Some(picker.pool[position])
        };
        if advance && let Some(index) = index {
            self.last.store(index, Ordering::Relaxed);
        }
        Ok(index)
    }

    fn build_pool(&self, observations: &[Observation]) -> Vec<usize> {
        match &self.options.strategy {
            Strategy::Random | Strategy::RoundRobin => {
                let dead: HashSet<_> = observations
                    .iter()
                    .filter(|record| !record.alive)
                    .map(|record| record.index)
                    .collect();
                self.members
                    .iter()
                    .map(|member| member.index)
                    .filter(|index| !dead.contains(index))
                    .collect()
            }
            Strategy::LeastPing => observations
                .iter()
                .filter(|record| {
                    record.alive
                        && record.delay_ms < 99_999_999
                        && self.by_index.contains_key(&record.index)
                })
                .min_by_key(|record| record.delay_ms)
                .map(|record| vec![record.index])
                .unwrap_or_default(),
            Strategy::LeastLoad(settings) => self.least_load_pool(observations, settings),
        }
    }

    fn least_load_pool(&self, observations: &[Observation], settings: &LeastLoad) -> Vec<usize> {
        let mut qualified: Vec<_> = observations
            .iter()
            .filter_map(|record| {
                let member = &self.members[*self.by_index.get(&record.index)?];
                if !record.alive
                    || (settings.max_rtt_ns != 0
                        && record.delay_ms >= settings.max_rtt_ns / 1_000_000)
                {
                    return None;
                }
                let delay = record.delay_ms.saturating_mul(1_000_000);
                let stats = record.health.as_ref();
                if let Some(stats) = stats
                    && settings.tolerance > 0.0
                    && stats.all > 0
                    && f64::from(stats.fail) / f64::from(stats.all) > f64::from(settings.tolerance)
                {
                    return None;
                }
                let (mean, deviation, all, fail) = stats
                    .map(|stats| (stats.average_ns, stats.deviation_ns, stats.all, stats.fail))
                    .unwrap_or((delay, delay, 1, 1));
                let weighted = deviation as f64 * member.cost_scale;
                // Go's conversion to a signed nanosecond duration truncates.
                let rank = (
                    weighted as i64,
                    mean,
                    fail,
                    Reverse(all),
                    member.original.as_str(),
                );
                Some((rank, member.index))
            })
            .collect();
        qualified.sort_unstable_by_key(|(rank, _)| *rank);

        let available = qualified.len();
        let expected = settings.expected.max(1).min(available);
        let mut count = 0;
        if settings.expected > available || settings.baselines_ns.is_empty() {
            count = expected;
        } else {
            for baseline in &settings.baselines_ns {
                count += qualified[count..].partition_point(|(rank, _)| rank.0 < *baseline);
                if count >= expected {
                    break;
                }
            }
            if settings.expected > 0 {
                count = count.max(expected);
            }
        }
        qualified
            .into_iter()
            .take(count)
            .map(|(_, index)| index)
            .collect()
    }
}

fn random_index(count: usize) -> io::Result<usize> {
    if count == 1 {
        return Ok(0);
    }
    let count = count as u64;
    let discard = count.wrapping_neg() % count;
    loop {
        let mut bytes = [0; 8];
        crate::util::random_bytes(&mut bytes)?;
        let value = u64::from_ne_bytes(bytes);
        if value >= discard {
            return Ok((value % count) as usize);
        }
    }
}

enum WeightMatch {
    Literal(String),
    Regexp(Regex),
}

struct Weight {
    pattern: WeightMatch,
    value: Option<f64>,
}

impl Weight {
    fn compile(weight: &Cost) -> Option<Self> {
        let text = weight.pattern.as_deref().unwrap_or_default();
        let pattern = if weight.regexp.unwrap_or_default() {
            let pattern = core_config::go_regex::translate_for_weight(text);
            let regex = match RegexBuilder::new(&pattern).octal(true).build() {
                Ok(regex) => regex,
                Err(error) => {
                    crate::logging::warn(format_args!(
                        "xray leastLoad cost regexp ignored: {error}"
                    ));
                    return None;
                }
            };
            WeightMatch::Regexp(regex)
        } else {
            WeightMatch::Literal(text.to_owned())
        };
        Some(Self {
            pattern,
            value: weight.value.filter(|value| *value > 0.0).map(f64::from),
        })
    }

    fn value(&self, tag: &str) -> Option<f64> {
        let matched = match &self.pattern {
            WeightMatch::Literal(pattern) => tag.contains(pattern).then_some(pattern.as_str())?,
            WeightMatch::Regexp(regex) => regex.find(tag)?.as_str(),
        };
        if matched.is_empty() {
            return None;
        }
        Some(
            self.value
                .unwrap_or_else(|| first_decimal(matched).unwrap_or(1.0)),
        )
    }
}

/// Xray's `\d+(\.\d+)?` applies to the whole first cost match.
fn first_decimal(matched: &str) -> Option<f64> {
    let start = matched.find(|character: char| character.is_ascii_digit())?;
    let number = &matched[start..];
    let whole = number.bytes().take_while(u8::is_ascii_digit).count();
    let fraction = number[whole..].strip_prefix('.').map_or(0, |rest| {
        rest.bytes().take_while(u8::is_ascii_digit).count()
    });
    let end = if fraction == 0 {
        whole
    } else {
        whole + 1 + fraction
    };
    number[..end]
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::outbound::xray_observatory::HealthStats;
    use serde_json::json;

    fn group(strategy: Value, fallback: Option<&str>) -> XrayBalancer {
        let value = json!({
            "type": "xray_balancer", "tag": "provider",
            "outbounds": ["third", "first", "second", "fourth", "fifth"],
            "outbound_names": ["c-9", "a", "b-4.0", "d", "e"],
            "fallback": fallback, "default": "default",
            "strategy": strategy
        });
        let mut group = XrayBalancer::build(&value, "provider").unwrap();
        let tags = [
            "first", "second", "third", "fourth", "fifth", "fallback", "default",
        ]
        .into_iter()
        .enumerate()
        .map(|(index, tag)| (tag.to_owned(), index))
        .collect();
        group.resolve(&tags, None).unwrap();
        group
    }

    fn simple(index: usize, alive: bool, delay_ms: i64) -> Observation {
        Observation {
            index,
            alive,
            delay_ms,
            health: None,
        }
    }

    fn burst(index: usize, mean: i64, deviation: i64, all: u32, fail: u32) -> Observation {
        Observation {
            index,
            alive: all != fail,
            delay_ms: mean / 1_000_000,
            health: Some(HealthStats {
                all,
                fail,
                average_ns: mean,
                deviation_ns: deviation,
            }),
        }
    }

    #[test]
    fn status_uses_the_qualified_pool_without_changing_the_last_pick() {
        let mut group = group(
            json!({"type":"leastLoad", "settings":{"maxRTT":"800ms", "tolerance":0.2}}),
            Some("fallback"),
        );
        let known = Arc::from([
            burst(0, 800_000_000, 1, 7, 0),
            burst(1, 200_000_000, 1, 7, 2),
        ]);
        assert_eq!(group.status_from(None), Status::Fallback(5));
        assert_eq!(group.status_from(Some(known)), Status::Fallback(5));
        let healthy = Arc::from([burst(2, 200_000_000, 1, 7, 1)]);
        assert_eq!(group.status_from(Some(healthy)), Status::Available);
        assert_eq!(group.now(), None);
        group.fallback = None;
        assert_eq!(group.status_from(None), Status::Unavailable);
    }

    #[test]
    fn polling_unverified_round_robin_does_not_consume_a_pick() {
        let group = group(json!({"type":"roundRobin"}), Some("fallback"));
        assert_eq!(group.pick_from(None).unwrap(), Some(0));
        assert_eq!(group.status_from(None), Status::Unverified);
        assert_eq!(group.now(), Some(0));
        assert_eq!(group.pick_from(None).unwrap(), Some(1));
    }

    #[test]
    fn round_robin_uses_original_tag_order_and_only_explicit_fallback_filters_health() {
        let observations = Arc::from([
            simple(1, false, 0),
            simple(3, false, 0),
            simple(4, false, 0),
        ]);
        let unfiltered = group(json!({"type":"roundRobin"}), None);
        for expected in [0, 1, 2, 3, 4, 0] {
            assert_eq!(
                unfiltered
                    .pick_from(Some(Arc::clone(&observations)))
                    .unwrap(),
                Some(expected)
            );
        }

        let filtered = group(json!({"type":"roundRobin"}), Some("fallback"));
        assert_eq!(filtered.pick_from(None).unwrap(), Some(0));
        assert_eq!(
            filtered.pick_from(Some(Arc::clone(&observations))).unwrap(),
            Some(2)
        );
        assert_eq!(filtered.pick_from(Some(observations)).unwrap(), Some(0));
        let all_dead = Arc::from((0..5).map(|id| simple(id, false, 0)).collect::<Vec<_>>());
        assert_eq!(
            filtered.pick_from(Some(Arc::clone(&all_dead))).unwrap(),
            Some(5)
        );
        let random = group(json!({"type":"random"}), Some("fallback"));
        assert_eq!(random.pick_from(Some(all_dead)).unwrap(), Some(5));
    }

    #[test]
    fn least_ping_picks_first_equal_observation_then_uses_source_default() {
        let group = group(json!({"type":"leastPing"}), None);
        assert_eq!(group.pick_from(None).unwrap(), Some(6));
        let observed = Arc::from([
            simple(5, true, 1),
            simple(4, false, 2),
            simple(2, true, 5),
            simple(0, true, 5),
        ]);
        assert_eq!(group.pick_from(Some(observed)).unwrap(), Some(2));
    }

    #[test]
    fn least_load_uses_cost_and_qualification_before_baseline_expansion() {
        let group = group(
            json!({"type":"leastLoad", "settings":{
                "costs":[{"match":"b-\\d+(\\.\\d+)?", "regexp":true}, {"match":"c-", "value":4}],
                "maxRTT":"20ms", "tolerance":0.25, "expected":2, "baselines":["10ns", "21ns"]
            }}),
            Some("fallback"),
        );
        let observations = [
            burst(4, 1_000_000, 1, 4, 2),  // failure fraction exceeds tolerance
            burst(3, 20_999_999, 1, 4, 0), // delay in milliseconds equals maxRTT
            burst(2, 3_000_000, 5, 4, 1),
            burst(1, 9_000_000, 5, 4, 0),
            burst(0, 15_000_000, 5, 4, 0),
        ];
        // The first baseline excludes both 10 ns scores. The second expands
        // the pool to all three remaining nodes, sorted by weighted deviation
        // then by mean RTT.
        let Strategy::LeastLoad(settings) = &group.options.strategy else {
            panic!()
        };
        assert_eq!(group.least_load_pool(&observations, settings), [0, 2, 1]);
        assert!(
            [0, 2, 1].contains(
                &group
                    .pick_from(Some(Arc::from(observations)))
                    .unwrap()
                    .unwrap()
            )
        );
        assert_eq!(
            group
                .pick_from(Some(Arc::from(&observations[..2])))
                .unwrap(),
            Some(5)
        );
    }

    #[test]
    fn least_load_orders_failures_sample_counts_and_names_for_equal_scores() {
        let group = group(
            json!({"type":"leastLoad", "settings":{"expected":10}}),
            None,
        );
        let observed = [
            burst(4, 1, 1, 20, 1),
            burst(3, 1, 1, 2, 0),
            burst(2, 1, 1, 10, 0),
            burst(1, 1, 1, 10, 0),
            burst(0, 1, 1, 5, 0),
        ];
        let Strategy::LeastLoad(settings) = &group.options.strategy else {
            panic!()
        };
        assert_eq!(group.least_load_pool(&observed, settings), [1, 2, 0, 3, 4]);
    }

    #[test]
    fn least_load_baselines_can_send_alive_nodes_to_fallback() {
        let group = group(
            json!({"type":"leastLoad", "settings":{
                "baselines":["12ms"], "tolerance":0.001
            }}),
            Some("fallback"),
        );
        // Simple observations use delay for both metrics and have no loss ratio.
        let good = Arc::from([simple(0, true, 11), simple(1, true, 12)]);
        assert_eq!(group.pick_from(Some(good)).unwrap(), Some(0));
        let bad = Arc::from([simple(1, true, 12)]);
        assert_eq!(group.pick_from(Some(bad)).unwrap(), Some(5));
    }

    #[test]
    fn cost_matches_use_go_ascii_and_keep_first_nonempty_match() {
        let cases = [
            (r"edge[\d.]+", true, "edge12.5-extra", Some(12.5)),
            (r"edge\d+", true, "edge１２", None),
            (r"é\b\w+", true, "éedge4", Some(4.0)),
            (r"\Q[edge]\E\d+", true, "[edge]100", Some(100.0)),
            ("edge", false, "edge100-extra", Some(1.0)),
            ("edge-0", false, "edge-0-extra", Some(0.0)),
            (r"^", true, "edge4", None),
        ];
        for (pattern, regexp, tag, expected) in cases {
            let cost = Cost {
                pattern: Some(pattern.into()),
                regexp: Some(regexp),
                value: None,
            };
            assert_eq!(
                Weight::compile(&cost).unwrap().value(tag),
                expected,
                "{pattern:?}: {tag:?}"
            );
        }
    }

    #[test]
    fn cost_character_classes_use_go_literals_and_ranges() {
        let cases: [(&str, &[&str], &[&str]); 7] = [
            (r"^[AB&&B]$", &["A", "B", "&"], &["C"]),
            (r"^[a-g~~b-h]$", &["a", "b", "h", "~"], &["i"]),
            (r"^[a-z--]$", &["a", "z", "-"], &["0", "]"]),
            (r"^[+--]$", &["+", ",", "-"], &["."]),
            (r"^[][\d[:alpha:]]$", &["[", "]", "3", "a"], &["é", "３"]),
            (r"^[\x2b-\x{2d}]$", &["+", ",", "-"], &["."]),
            (r"^[\p{Greek}--]$", &["λ", "-"], &["a"]),
        ];
        for (pattern, matching, nonmatching) in cases {
            let weight = Weight::compile(&Cost {
                pattern: Some(pattern.into()),
                regexp: Some(true),
                value: Some(4.0),
            })
            .unwrap_or_else(|| panic!("failed to compile {pattern:?}"));
            for tag in matching {
                assert_eq!(weight.value(tag), Some(4.0), "{pattern:?}: {tag:?}");
            }
            for tag in nonmatching {
                assert_eq!(weight.value(tag), None, "{pattern:?}: {tag:?}");
            }
        }
    }
}
