//! Live admission for actions selected by a bounded host swap goal.

use crate::decision::goal_parser::{parse_goal, Goal, PressureTarget};
use crate::decision::Action;
use crate::plan::{ActionRouting, Plan};
use pt_common::ProcessIdentity;
use serde_json::Value;
use std::collections::{HashMap, HashSet};

#[derive(Debug)]
pub struct SavedSwapRelief {
    target: PressureTarget,
    read_used: fn() -> Option<u64>,
    action_ids: HashSet<String>,
}

impl SavedSwapRelief {
    /// Bind both the request and its exact staged remedies from the saved plan.
    pub fn from_document(document: &Value, plan: &Plan) -> Result<Option<Self>, String> {
        let goals = [
            "/goal",
            "/args/goal",
            "/goal_summary/goal",
            "/goal_summary/parsed",
        ]
        .into_iter()
        .filter_map(|path| document.pointer(path).filter(|value| !value.is_null()))
        .map(|value| value.as_str().and_then(|text| parse_goal(text).ok()))
        .collect::<Vec<_>>();
        let Some(target) = goals.iter().find_map(|goal| match goal {
            Some(Goal::PressureBelow(target @ PressureTarget::SwapUsed { .. })) => Some(*target),
            _ => None,
        }) else {
            return Ok(None);
        };
        if goals
            .iter()
            .any(|goal| goal.as_ref() != Some(&Goal::PressureBelow(target)))
        {
            return Err("saved goals disagree about the host swap target".into());
        }
        let summary = &document["goal_summary"];
        let ids = |value: &Value| -> Result<Vec<String>, String> {
            serde_json::from_value(value.clone())
                .map_err(|_| "missing or invalid saved swap remedy action IDs".into())
        };
        let selected = ids(&summary["selected_action_ids"])?;
        let action_ids: HashSet<_> = selected.iter().cloned().collect();
        let ladder = summary["remediation_ladder"]
            .as_array()
            .ok_or("missing saved swap remedy ladder")?;
        let mut staged = Vec::new();
        for step in ladder {
            staged.extend(ids(&step["action_ids"])?);
        }
        if action_ids.len() != selected.len() || staged != selected {
            return Err("saved swap remedy selection and staged actions disagree".into());
        }
        if action_ids.is_empty() {
            let empty_status = matches!(
                summary["status"].as_str(),
                Some("already_satisfied" | "no_eligible_remedies" | "budget_exhausted")
            );
            let names_targets = ["selected_targets", "selected_pids"].iter().any(|key| {
                summary
                    .get(*key)
                    .is_some_and(|values| values.as_array().is_none_or(|values| !values.is_empty()))
            });
            let selected_row = document["candidates"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["goal_selected"] == true));
            if !empty_status || !ladder.is_empty() || names_targets || selected_row {
                return Err("saved swap review cannot establish an empty remedy set".into());
            }
            return Ok(None);
        }

        let targets: HashSet<_> = plan
            .actions
            .iter()
            .filter(|action| action_ids.contains(&action.action_id))
            .map(|action| &action.target)
            .collect();
        let mut bound = HashMap::new();
        let mut stages = HashMap::<_, Vec<_>>::new();
        for action in plan
            .actions
            .iter()
            .filter(|action| targets.contains(&action.target))
        {
            if !action_ids.contains(&action.action_id)
                || action.routing != ActionRouting::Direct
                || bound
                    .insert(action.action_id.as_str(), &action.target)
                    .is_some()
            {
                return Err(
                    "saved swap remedies omit a stage or contain an ambiguous action".into(),
                );
            }
            stages
                .entry(&action.target)
                .or_default()
                .push((action.stage, action.action));
        }
        if bound.len() != action_ids.len() {
            return Err("a saved swap remedy is missing from the executable plan".into());
        }
        for sequence in stages.values_mut() {
            sequence.sort_by_key(|(stage, _)| *stage);
            if !matches!(
                sequence.as_slice(),
                [(0, Action::Kill)] | [(0, Action::Pause), (1, Action::Kill)]
            ) {
                return Err(
                    "saved swap remedy is not a direct kill or complete staged kill".into(),
                );
            }
        }
        corroborate_swap_targets(document, &targets, &bound)?;
        Ok(Some(Self {
            target,
            action_ids,
            read_used: live_swap_used,
        }))
    }

    pub fn includes(&self, action_id: &str) -> bool {
        self.action_ids.contains(action_id)
    }

    #[cfg(test)]
    pub(super) fn for_signal_test(id: &str, read_used: fn() -> Option<u64>) -> Self {
        Self {
            target: PressureTarget::SwapUsed {
                bytes: 0,
                inclusive: true,
            },
            action_ids: HashSet::from([id.to_string()]),
            read_used,
        }
    }

    pub fn check(&self, action_id: &str) -> Result<(), String> {
        if !self.includes(action_id) {
            return Ok(());
        }
        let used = (self.read_used)()
            .filter(|used| *used < 1_u64 << 53)
            .ok_or("current host swap usage is unavailable")?;
        if self.target.meets(used as f64) {
            return Err(format!(
                "host swap goal is already satisfied ({used} bytes {} {} bytes)",
                self.target.comparison(),
                self.target.limit()
            ));
        }
        Ok(())
    }
}

/// The planner records the same selection on the relief summary and on each
/// candidate. An omitted whole target must not turn into an unrelated action.
fn corroborate_swap_targets(
    document: &Value,
    targets: &HashSet<&ProcessIdentity>,
    bound: &HashMap<&str, &ProcessIdentity>,
) -> Result<(), String> {
    let summary = &document["goal_summary"];
    if let Some(raw) = summary.get("selected_targets") {
        let recorded: Vec<ProcessIdentity> = serde_json::from_value(raw.clone())
            .map_err(|_| "invalid saved swap target identities")?;
        if recorded.len() != targets.len() || recorded.iter().collect::<HashSet<_>>() != *targets {
            return Err("saved swap target identities disagree with the staged remedies".into());
        }
    }
    if let Some(raw) = summary.get("selected_pids") {
        let recorded: Vec<u32> =
            serde_json::from_value(raw.clone()).map_err(|_| "invalid saved swap target PIDs")?;
        let expected: HashSet<_> = targets.iter().map(|target| target.pid.0).collect();
        if recorded.len() != expected.len()
            || recorded.into_iter().collect::<HashSet<_>>() != expected
        {
            return Err("saved swap PIDs disagree with the staged remedies".into());
        }
    }
    let Some(raw) = document.get("candidates") else {
        return Ok(());
    };
    let rows = raw
        .as_array()
        .ok_or("invalid saved swap candidate evidence")?;
    let mut observed = HashSet::new();
    let mut identities = HashSet::new();
    let mut has_selection = false;
    for row in rows {
        let Some(flag) = row.get("goal_selected") else {
            continue;
        };
        let selected = flag
            .as_bool()
            .ok_or("invalid saved swap candidate selection")?;
        has_selection = true;
        if !selected && row.get("plan_action_ids").is_none() {
            continue;
        }
        let ids: Vec<String> = serde_json::from_value(row["plan_action_ids"].clone())
            .map_err(|_| "invalid saved swap candidate action IDs")?;
        if !selected {
            if ids.iter().any(|id| bound.contains_key(id.as_str())) {
                return Err("unselected candidate names a selected swap remedy".into());
            }
            continue;
        }
        let identity: ProcessIdentity = serde_json::from_value(row["action_target"].clone())
            .map_err(|_| "invalid selected swap candidate identity")?;
        if row["pid"].as_u64() != Some(u64::from(identity.pid.0))
            || !targets.contains(&identity)
            || !identities.insert(identity.clone())
            || ids.is_empty()
        {
            return Err("saved swap candidate identity disagrees with the staged remedies".into());
        }
        for id in ids {
            if bound.get(id.as_str()).copied() != Some(&identity) || !observed.insert(id) {
                return Err("saved swap candidate references a missing or ambiguous remedy".into());
            }
        }
    }
    if has_selection && observed.len() != bound.len() {
        return Err("saved swap candidate evidence omits a selected remedy".into());
    }
    Ok(())
}

fn live_swap_used() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/meminfo").ok()?;
        crate::collect::pressure::parse_meminfo(&text)?.swap_used()
    }
    #[cfg(not(target_os = "linux"))]
    {
        crate::collect::pressure::read_pressure_snapshot()
            .meminfo?
            .swap_used()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_swap_bound_respects_strictness_missing_evidence_and_unrelated_actions() {
        let mut gate = SavedSwapRelief::for_signal_test("kill", || Some(4096));
        gate.target = PressureTarget::SwapUsed {
            bytes: 4096,
            inclusive: false,
        };
        assert!(gate.check("kill").is_ok());
        gate.target = PressureTarget::SwapUsed {
            bytes: 4096,
            inclusive: true,
        };
        assert!(gate
            .check("kill")
            .unwrap_err()
            .contains("already satisfied"));
        let unavailable: [fn() -> Option<u64>; 2] = [|| None, || Some(1_u64 << 53)];
        for read in unavailable {
            gate.read_used = read;
            assert!(gate.check("kill").unwrap_err().contains("unavailable"));
        }
        gate.read_used = || panic!("an unrelated action does not require live swap evidence");
        assert!(gate.check("other").is_ok());
    }
}
