//! Local cgroup-v2 memory events. Keep lifetime counters separate from increases
//! observed between two consecutive samples of the same physical cgroup.

use std::collections::BTreeMap;

pub type MemoryEventCounts = BTreeMap<String, u64>;

/// The kernel may add keys over time. An absent key is an unobserved counter.
pub fn parse_local_memory_events(text: &str) -> Result<MemoryEventCounts, String> {
    let mut counts = MemoryEventCounts::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let Some(name) = fields.next() else { continue };
        let value = fields.next().ok_or("missing memory event count")?;
        if fields.next().is_some() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("invalid memory event counter".into());
        }
        if matches!(
            name,
            "low" | "high" | "max" | "oom" | "oom_kill" | "oom_group_kill" | "sock_throttled"
        ) {
            let value = value
                .parse::<u64>()
                .map_err(|_| "memory event count exceeds u64")?;
            if counts.insert(name.to_string(), value).is_some() {
                return Err(format!("duplicate memory event counter {name}"));
            }
        }
    }
    if counts.is_empty() {
        return Err("no recognized local memory event counters".into());
    }
    Ok(counts)
}

/// One scope can be observed via several responsible units sharing an ancestor.
pub struct MemoryEventObservation<'a> {
    pub scope_id: String,
    pub path: &'a str,
    pub counts: Option<&'a MemoryEventCounts>,
}

pub struct MemoryEventIncrease {
    pub scope_id: String,
    pub path: String,
    pub increases: MemoryEventCounts,
}

#[derive(Default)]
pub struct MemoryEventHistory {
    previous: BTreeMap<String, MemoryEventCounts>,
}

impl MemoryEventHistory {
    pub fn observe<'a>(
        &mut self,
        observations: impl IntoIterator<Item = MemoryEventObservation<'a>>,
    ) -> Vec<MemoryEventIncrease> {
        let mut current: BTreeMap<String, (&str, Option<&MemoryEventCounts>)> = BTreeMap::new();
        for observation in observations {
            let (_, counts) = current
                .entry(observation.scope_id)
                .or_insert((observation.path, observation.counts));
            if *counts != observation.counts {
                // A disagreement in this census cannot establish a baseline.
                *counts = None;
            }
        }
        let mut increases = Vec::new();
        let mut next = BTreeMap::new();
        for (scope_id, (path, counts)) in current {
            let Some(counts) = counts else { continue };
            if let Some(before) = self.previous.get(&scope_id) {
                // Any observed decrease interrupts the entire scope's series.
                let reset = counts
                    .iter()
                    .any(|(k, n)| before.get(k).is_some_and(|old| n < old));
                if !reset {
                    let changed: MemoryEventCounts = counts
                        .iter()
                        .filter_map(|(k, n)| {
                            let delta = n.checked_sub(*before.get(k)?)?;
                            (delta > 0).then(|| (k.clone(), delta))
                        })
                        .collect();
                    if !changed.is_empty() {
                        increases.push(MemoryEventIncrease {
                            scope_id: scope_id.clone(),
                            path: path.to_string(),
                            increases: changed,
                        });
                    }
                }
            }
            next.insert(scope_id, counts.clone());
        }
        self.previous = next;
        increases
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_fields_are_order_independent_optional_and_bounded() {
        assert_eq!(
            parse_local_memory_events("new_counter 4\noom_kill 0\nhigh 8\n").unwrap(),
            BTreeMap::from([("high".into(), 8), ("oom_kill".into(), 0)]),
        );
        for invalid in [
            "no_known 1",
            "oom 1\noom 2",
            "high -1",
            "max 2 7",
            "oom_kill 18446744073709551616",
            "high",
            "",
        ] {
            assert!(parse_local_memory_events(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn deltas_require_consecutive_matching_scopes_and_known_counters() {
        let mut state = MemoryEventHistory::default();
        let mut observe = |scope: &str, rows: &[&str]| {
            let samples: Vec<_> = rows
                .iter()
                .map(|text| parse_local_memory_events(text).ok())
                .collect();
            state.observe(samples.iter().map(|sample| MemoryEventObservation {
                scope_id: scope.into(),
                path: "/jobs",
                counts: sample.as_ref(),
            }))
        };
        assert!(observe("a", &["high 40\noom_kill 3"]).is_empty());
        let both = "high 42\noom_kill 4\noom_group_kill 7";
        let changes = observe("a", &[both, both]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path, "/jobs");
        assert_eq!(changes[0].scope_id, "a");
        assert_eq!(
            changes[0].increases,
            BTreeMap::from([("high".into(), 2), ("oom_kill".into(), 1)])
        );
        assert!(observe("a", &[both]).is_empty());
        assert!(observe("a", &["high 1\noom_kill 8"]).is_empty()); // Reset.
        assert!(observe("b", &["high 90"]).is_empty()); // Replacement.
        assert!(observe("b", &["high 91", "high 92"]).is_empty()); // Ambiguous.
        assert!(observe("b", &["high 93"]).is_empty());
        assert!(observe("b", &["unreadable"]).is_empty());
        assert!(observe("b", &["high 94"]).is_empty());
        assert!(observe("b", &[]).is_empty());
        assert!(observe("b", &["high 100"]).is_empty());
    }
}
