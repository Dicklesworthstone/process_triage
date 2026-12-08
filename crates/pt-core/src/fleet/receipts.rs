//! Read durable coordinator receipts without connecting to any fleet host.
use super::apply::{ApplyBindingReceipt, HostApplyStatus, RemoteControlEvidence};
use crate::decision::Action;
use pt_common::ProcessIdentity;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct IntentHost {
    host: String,
    request: Option<Request>,
}

#[derive(Debug, Deserialize)]
struct Request {
    host: String,
    binding: ApplyBindingReceipt,
    targets: Vec<ProcessIdentity>,
    actions: Vec<ApprovedAction>,
}

#[derive(Debug, Deserialize)]
struct ApprovedAction {
    action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Observation {
    host: String,
    binding: Option<ApplyBindingReceipt>,
    selected_targets: Vec<ProcessIdentity>,
    status: HostApplyStatus,
    attempted: bool,
    successful_actions: usize,
    #[serde(default)]
    already_completed_actions: usize,
    kill_signals_delivered: usize,
    #[serde(
        default,
        rename = "remote_response",
        deserialize_with = "inspect_remote_response"
    )]
    controls: ControlSummary,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ControlSummary {
    uncertain: bool,
    successes: usize,
    historical: usize,
    signals: usize,
}

impl ControlSummary {
    fn uncertain() -> Self {
        Self {
            uncertain: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy)]
enum ControlFields {
    Response,
    Outcomes { historical: bool },
}

impl<'de> serde::de::DeserializeSeed<'de> for ControlFields {
    type Value = ControlSummary;

    fn deserialize<D: serde::Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

// Other remote response fields can contain large scans or arbitrary diagnostics.
// Discard them while streaming. Only one outcome is inspected at a time.
impl<'de> serde::de::Visitor<'de> for ControlFields {
    type Value = ControlSummary;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a remote response or action outcome array")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut summary = ControlSummary::default();
        while let Some(key) = map.next_key::<String>()? {
            if matches!(self, Self::Response)
                && matches!(key.as_str(), "outcomes" | "resumed_outcomes")
            {
                let counts = map.next_value_seed(Self::Outcomes {
                    historical: key == "resumed_outcomes",
                })?;
                summary.uncertain |= counts.uncertain;
                summary.successes += counts.successes;
                summary.historical += counts.historical;
                summary.signals += counts.signals;
            } else {
                map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        summary.uncertain |= !matches!(self, Self::Response);
        Ok(summary)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut rows: A) -> Result<Self::Value, A::Error> {
        let Self::Outcomes { historical } = self else {
            while rows.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            return Ok(ControlSummary::uncertain());
        };
        let mut summary = ControlSummary::default();
        while let Some(row) = rows.next_element::<serde_json::Value>()? {
            match RemoteControlEvidence::deserialize(&row) {
                Ok(control) if control.can_confirm(None) => {
                    if control.successful() {
                        if historical {
                            summary.historical += 1;
                        } else {
                            summary.successes += 1;
                        }
                    }
                    if !historical && control.signaled() {
                        summary.signals += 1;
                    }
                }
                _ => summary.uncertain = true,
            }
        }
        Ok(summary)
    }

    fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
        // A transport error with no parsed response is a legitimate local outcome.
        Ok(if matches!(self, Self::Response) {
            ControlSummary::default()
        } else {
            ControlSummary::uncertain()
        })
    }

    fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(ControlSummary::uncertain())
    }
    fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(ControlSummary::uncertain())
    }
    fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(ControlSummary::uncertain())
    }
    fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(ControlSummary::uncertain())
    }
    fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(ControlSummary::uncertain())
    }
}

fn inspect_remote_response<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<ControlSummary, D::Error> {
    serde::de::DeserializeSeed::deserialize(ControlFields::Response, deserializer)
}

#[derive(Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum Event {
    Intent {
        attempt_id: String,
        fleet_session_id: String,
        created_at: String,
        #[serde(default)]
        batch_admission_version: Option<u32>,
        hosts: Vec<IntentHost>,
    },
    BatchAdmitted {
        attempt_id: String,
        hosts: Vec<String>,
    },
    HostResult {
        attempt_id: String,
        result: Observation,
    },
    Finished {
        attempt_id: String,
        report: FinalReport,
    },
}

#[derive(Deserialize)]
struct FinalReport {
    hosts: Vec<Observation>,
    persistence_error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HostStatus {
    pub host: String,
    pub remote_session_id: Option<String>,
    pub status: HostApplyStatus,
    pub attempted: Option<bool>,
    pub successful_actions: Option<usize>,
    pub already_completed_actions: Option<usize>,
    pub kill_signals_delivered: Option<usize>,
}

#[derive(Debug, Serialize)]
pub struct AttemptStatus {
    pub attempt_id: String,
    pub created_at: Option<String>,
    pub finished: bool,
    pub hosts: Vec<HostStatus>,
    pub receipt_error: Option<String>,
}

fn record_matches(request: Option<&Request>, result: &Observation) -> bool {
    let actions = request.map_or(&[][..], |r| r.actions.as_slice());
    let targets = request.map_or(&[][..], |r| r.targets.as_slice());
    let approved_kills = actions.iter().filter(|a| a.action == Action::Kill).count();
    let has_new_effect = result.successful_actions > 0 || result.kill_signals_delivered > 0;
    let has_effect = has_new_effect || result.already_completed_actions > 0;
    result.binding.as_ref() == request.map(|r| &r.binding)
        && result.selected_targets.as_slice() == targets
        && result.successful_actions <= actions.len()
        && result.already_completed_actions
            <= actions.len().saturating_sub(result.successful_actions)
        && result.kill_signals_delivered <= approved_kills
        && result.kill_signals_delivered
            <= actions
                .len()
                .saturating_sub(result.already_completed_actions)
        && (!has_effect || result.attempted && !targets.is_empty())
        && match result.status {
            HostApplyStatus::Preview => false,
            HostApplyStatus::Applied => {
                result.successful_actions > 0
                    && result.already_completed_actions
                        == actions.len().saturating_sub(result.successful_actions)
            }
            HostApplyStatus::AlreadyApplied => {
                result.attempted
                    && !actions.is_empty()
                    && result.already_completed_actions == actions.len()
                    && !has_new_effect
            }
            HostApplyStatus::Partial => has_effect,
            // A malformed new receipt cannot erase independently validated
            // history, but it cannot establish a new effect either.
            HostApplyStatus::Unknown => result.attempted && !has_new_effect,
            HostApplyStatus::NotStarted => !result.attempted && !has_effect,
            HostApplyStatus::NoActions => {
                request.is_some() && result.attempted != targets.is_empty() && !has_effect
            }
            HostApplyStatus::Blocked => !has_effect,
        }
}

/// Expose exactly one JSONL record to serde without buffering remote output or
/// imposing a size limit that the coordinator's writer does not have.
struct ReceiptLine<'a, R> {
    reader: &'a mut R,
    terminated: bool,
}

impl<R: BufRead> Read for ReceiptLine<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.terminated || out.is_empty() {
            return Ok(0);
        }
        let available = self.reader.fill_buf()?;
        let window = &available[..available.len().min(out.len())];
        let n = match window.iter().position(|&b| b == b'\n') {
            Some(end) => {
                self.terminated = true;
                end + 1
            }
            None => window.len(),
        };
        out[..n].copy_from_slice(&window[..n]);
        self.reader.consume(n);
        Ok(n)
    }
}

fn read_attempt(path: &Path, attempt_id: &str, session: &str) -> AttemptStatus {
    let mut attempt = AttemptStatus {
        attempt_id: attempt_id.into(),
        created_at: None,
        finished: false,
        hosts: Vec::new(),
        receipt_error: None,
    };
    let mut tracks_admission = false;
    let mut admitted = BTreeSet::new();
    let mut expected = BTreeMap::new();
    let mut seen = BTreeMap::new();
    let read = (|| -> Result<(), String> {
        // Never follow a link or block opening a FIFO in the session directory.
        let mut options = fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = options.open(path).map_err(|e| e.to_string())?;
        if !file.metadata().map_err(|e| e.to_string())?.is_file() {
            return Err("receipt is not a regular file".into());
        }
        let mut reader = BufReader::new(file);
        while !reader.fill_buf().map_err(|e| e.to_string())?.is_empty() {
            let mut line = ReceiptLine {
                reader: &mut reader,
                terminated: false,
            };
            let event = serde_json::from_reader::<_, Event>(BufReader::new(&mut line));
            if attempt.finished {
                match event {
                    Ok(Event::HostResult { result, .. })
                        if line.terminated && seen.contains_key(&result.host) =>
                    {
                        seen.remove(&result.host);
                    }
                    _ => seen.clear(),
                }
                return Err("unexpected record after finished report".into());
            }
            let event = event.map_err(|e| format!("invalid receipt record: {e}"))?;
            if !line.terminated {
                return Err("incomplete final receipt record".into());
            }
            match event {
                Event::Intent {
                    attempt_id: id,
                    fleet_session_id,
                    created_at,
                    batch_admission_version,
                    hosts,
                } if id == attempt_id
                    && fleet_session_id == session
                    && attempt.created_at.is_none() =>
                {
                    tracks_admission = match batch_admission_version {
                        None => false,
                        Some(1) => true,
                        Some(_) => return Err("unknown fleet batch admission version".into()),
                    };
                    let mut names = BTreeMap::new();
                    for h in hosts {
                        if h.host.is_empty()
                            || h.request.as_ref().is_some_and(|r| r.host != h.host)
                            || names.insert(h.host, h.request).is_some()
                        {
                            return Err("duplicate or mismatched host in execution intent".into());
                        }
                    }
                    expected = names;
                    attempt.created_at = Some(created_at);
                }
                Event::BatchAdmitted {
                    attempt_id: id,
                    hosts,
                } if id == attempt_id && tracks_admission && attempt.created_at.is_some() => {
                    if hosts.is_empty() {
                        return Err("empty fleet batch admission".into());
                    }
                    for host in hosts {
                        if !expected
                            .get(&host)
                            .and_then(Option::as_ref)
                            .is_some_and(|r| !r.targets.is_empty())
                            || seen.contains_key(&host)
                            || !admitted.insert(host)
                        {
                            return Err("duplicate or unbound fleet batch admission".into());
                        }
                    }
                }
                Event::HostResult {
                    attempt_id: id,
                    result,
                } if id == attempt_id && attempt.created_at.is_some() => {
                    if !expected
                        .get(&result.host)
                        .is_some_and(|r| record_matches(r.as_ref(), &result))
                        || (tracks_admission
                            && result.attempted
                            && !admitted.contains(&result.host))
                        || seen.contains_key(&result.host)
                    {
                        seen.remove(&result.host);
                        return Err("duplicate or unbound host result".into());
                    }
                    seen.insert(result.host.clone(), result);
                }
                Event::Finished {
                    attempt_id: id,
                    report,
                } if id == attempt_id && attempt.created_at.is_some() => {
                    let mut terminal = BTreeMap::new();
                    for result in report.hosts {
                        if !expected
                            .get(&result.host)
                            .is_some_and(|r| record_matches(r.as_ref(), &result))
                            || seen
                                .get(&result.host)
                                .is_some_and(|earlier| earlier != &result)
                            || (tracks_admission
                                && result.attempted
                                && !admitted.contains(&result.host))
                            || terminal.contains_key(&result.host)
                        {
                            seen.remove(&result.host);
                            return Err("inconsistent final host report".into());
                        }
                        terminal.insert(result.host.clone(), result);
                    }
                    if terminal.len() != expected.len() {
                        return Err("final report omitted an intended host".into());
                    }
                    seen = terminal;
                    attempt.finished = true;
                    attempt.receipt_error = report.persistence_error;
                }
                _ => {
                    return Err(
                        "mismatched execution attempt, fleet session, or record order".into(),
                    )
                }
            }
        }
        if attempt.created_at.is_none() {
            return Err("missing execution intent".into());
        }
        Ok(())
    })();
    if let Err(error) = read {
        attempt.finished = false;
        attempt.receipt_error = Some(error);
    }
    for (host, request) in expected {
        let result = seen.get(&host);
        // Legacy intents predate the admission barrier. A torn or invalid
        // record also prevents proving that a missing host was never admitted.
        let never_admitted =
            tracks_admission && !admitted.contains(&host) && attempt.receipt_error.is_none();
        // Reinterpret the two misleading dispositions older coordinators could
        // publish. Keep their original journal and independently verified hosts.
        let uncertain = result.is_some_and(|r| {
            (r.status == HostApplyStatus::NoActions
                && (r.attempted
                    || request
                        .as_ref()
                        .is_some_and(|approved| !approved.actions.is_empty())))
                || (r.controls.uncertain
                    && (matches!(
                        r.status,
                        HostApplyStatus::Applied
                            | HostApplyStatus::AlreadyApplied
                            | HostApplyStatus::Blocked
                    ) || r.successful_actions > r.controls.successes
                        || r.kill_signals_delivered > r.controls.signals
                        || r.already_completed_actions > r.controls.historical))
        });
        let confirmed = result.filter(|_| !uncertain);
        attempt.hosts.push(HostStatus {
            remote_session_id: request.map(|r| r.binding.session_id),
            status: confirmed.map(|r| r.status).unwrap_or(if never_admitted {
                HostApplyStatus::NotStarted
            } else {
                HostApplyStatus::Unknown
            }),
            attempted: result
                .map(|r| r.attempted)
                .or(never_admitted.then_some(false)),
            successful_actions: confirmed
                .map(|r| r.successful_actions)
                .or(never_admitted.then_some(0)),
            already_completed_actions: confirmed
                .map(|r| r.already_completed_actions)
                .or(never_admitted.then_some(0)),
            kill_signals_delivered: confirmed
                .map(|r| r.kill_signals_delivered)
                .or(never_admitted.then_some(0)),
            host,
        });
    }
    attempt
}

pub fn apply_history(dir: &Path, session: &str) -> io::Result<Vec<AttemptStatus>> {
    let mut attempts = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|s| s.strip_prefix("fleet-apply-"))
            .and_then(|s| s.strip_suffix(".jsonl"))
        else {
            continue;
        };
        attempts.push(read_attempt(&entry.path(), id, session));
    }
    attempts.sort_by(|a, b| {
        a.created_at
            .cmp(&b.created_at)
            .then_with(|| a.attempt_id.cmp(&b.attempt_id))
    });
    Ok(attempts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::io::Write;

    fn target() -> ProcessIdentity {
        ProcessIdentity::new(42, pt_common::StartId::from_linux("boot", 180, 42), 1000)
    }

    fn request(host: &str) -> Value {
        json!({"host":host, "binding":{"host_id":host, "session_id": "remote", "plan_sha256": "digest"},
            "targets":[target()], "actions":[{"action": "kill"}]})
    }

    fn intent() -> Value {
        let hosts = ["a", "b"].map(|h| json!({"host":h, "request":request(h)}));
        json!({"event": "intent", "attempt_id": "one", "fleet_session_id": "session", "created_at": "2026-11-26T00:00:00Z",
            "hosts":hosts})
    }

    fn observation(host: &str, status: &str, successes: usize, signals: usize) -> Value {
        json!({"host":host, "binding":request(host)["binding"], "selected_targets":[target()],
            "status":status, "attempted":true, "successful_actions":successes, "kill_signals_delivered":signals})
    }

    fn result(o: &Value) -> Value {
        json!({"event": "host_result", "attempt_id": "one", "result":o})
    }

    fn replay(events: &[Value], suffix: &[u8]) -> AttemptStatus {
        let dir = tempfile::tempdir().unwrap();
        let mut f = fs::File::create(dir.path().join("fleet-apply-one.jsonl")).unwrap();
        for e in events {
            writeln!(f, "{e}").unwrap();
        }
        f.write_all(suffix).unwrap();
        apply_history(dir.path(), "session").unwrap().pop().unwrap()
    }

    #[test]
    fn durable_resume_status_separates_previous_completion_from_new_execution() {
        let mut start = intent();
        start["hosts"][0]["request"]["actions"] = json!([
            {"action": "renice"}, {"action": "renice"}
        ]);
        let mut resumed = observation("a", "applied", 1, 0);
        resumed["already_completed_actions"] = json!(1);
        let mut completed = observation("b", "already_applied", 0, 0);
        completed["already_completed_actions"] = json!(1);
        let end = json!({
            "event": "finished", "attempt_id": "one",
            "report": {"hosts": [resumed, completed], "persistence_error": null}
        });
        let status = replay(&[start, result(&resumed), end], &[]);
        assert!(status.finished, "{status:?}");
        assert!(status.receipt_error.is_none());
        assert_eq!(status.hosts[0].status, HostApplyStatus::Applied);
        assert_eq!(status.hosts[0].successful_actions, Some(1));
        assert_eq!(status.hosts[0].already_completed_actions, Some(1));
        assert_eq!(status.hosts[0].kill_signals_delivered, Some(0));
        assert_eq!(status.hosts[1].status, HostApplyStatus::AlreadyApplied);
        assert_eq!(status.hosts[1].successful_actions, Some(0));
        assert_eq!(status.hosts[1].already_completed_actions, Some(1));
        assert_eq!(status.hosts[1].kill_signals_delivered, Some(0));
    }

    #[test]
    fn durable_history_survives_unknown_current_receipts_without_fabricating_new_effects() {
        let mut start = intent();
        start["hosts"][0]["request"]["actions"] = json!([
            {"action": "pause"}, {"action": "kill"}
        ]);
        for state in ["partial", "unknown"] {
            let mut host = observation("a", state, 0, 0);
            host["already_completed_actions"] = json!(1);
            let status = replay(&[start.clone(), result(&host)], &[]);
            assert!(status.receipt_error.is_none(), "{status:?}");
            assert_eq!(status.hosts[0].already_completed_actions, Some(1));
            assert_eq!(status.hosts[0].successful_actions, Some(0));
        }
        // An earlier pause does not consume the approved kill count.
        let mut mixed = observation("a", "applied", 1, 1);
        mixed["already_completed_actions"] = json!(1);
        let status = replay(&[start, result(&mixed)], &[]);
        assert!(status.receipt_error.is_none(), "{status:?}");
        assert_eq!(status.hosts[0].status, HostApplyStatus::Applied);
        assert_eq!(status.hosts[0].already_completed_actions, Some(1));
        assert_eq!(status.hosts[0].kill_signals_delivered, Some(1));
    }

    #[test]
    fn impossible_resume_counts_do_not_confirm_durable_completion() {
        for (status, successes, historical, signals, attempted) in [
            ("applied", 1, 1, 0, true),
            ("applied", 0, 1, 0, true),
            ("already_applied", 1, 0, 0, true),
            ("already_applied", 0, 0, 0, true),
            ("already_applied", 0, 1, 1, true),
            ("already_applied", 0, 1, 0, false),
            ("no_actions", 0, 1, 0, true),
            ("blocked", 0, 1, 0, true),
            ("unknown", 0, usize::MAX, 0, true),
            ("partial", usize::MAX, usize::MAX, usize::MAX, true),
        ] {
            let mut host = observation("a", status, successes, signals);
            host["already_completed_actions"] = json!(historical);
            host["attempted"] = json!(attempted);
            let replayed = replay(&[intent(), result(&host)], &[]);
            assert!(replayed.receipt_error.is_some(), "{host}: {replayed:?}");
            assert_eq!(replayed.hosts[0].status, HostApplyStatus::Unknown);
            assert_eq!(replayed.hosts[0].successful_actions, None);
            assert_eq!(replayed.hosts[0].already_completed_actions, None);
            assert_eq!(replayed.hosts[0].kill_signals_delivered, None);
        }
    }

    #[test]
    fn legacy_observations_default_only_present_history_counts_to_zero() {
        let old = observation("a", "applied", 1, 1);
        assert!(old.get("already_completed_actions").is_none());
        let status = replay(&[intent(), result(&old)], &[]);
        assert!(status.receipt_error.is_none());
        assert_eq!(status.hosts[0].already_completed_actions, Some(0));
        assert_eq!(status.hosts[0].successful_actions, Some(1));
        assert_eq!(status.hosts[1].already_completed_actions, None);
        assert_eq!(status.hosts[1].successful_actions, None);
    }

    #[test]
    fn interrupted_versioned_attempt_distinguishes_admission_from_execution() {
        let mut start = intent();
        start["batch_admission_version"] = json!(1);
        let admitted = json!({"event":"batch_admitted","attempt_id":"one","hosts":["a"]});
        let status = replay(&[start.clone(), admitted.clone()], &[]);
        assert!(status.receipt_error.is_none());
        assert_eq!(status.hosts[0].status, HostApplyStatus::Unknown);
        assert_eq!(status.hosts[0].attempted, None);
        assert_eq!(status.hosts[1].status, HostApplyStatus::NotStarted);
        assert_eq!(status.hosts[1].attempted, Some(false));
        assert_eq!(status.hosts[1].kill_signals_delivered, Some(0));

        let applied = observation("a", "applied", 1, 1);
        let status = replay(&[start.clone(), admitted, result(&applied)], b"{");
        assert!(status.receipt_error.is_some());
        assert_eq!(status.hosts[0].status, HostApplyStatus::Applied);
        assert_eq!(status.hosts[1].status, HostApplyStatus::Unknown);

        // Neither an isolated result nor a finished summary can claim that
        // a host executed without a preceding durable admission.
        let end = json!({"event":"finished","attempt_id":"one","report":{
            "hosts":[applied,observation("b","applied",1,1)],"persistence_error":null
        }});
        for unbound in [result(&applied), end] {
            let status = replay(&[start.clone(), unbound], &[]);
            assert!(status.receipt_error.is_some());
            assert_eq!(status.hosts[0].successful_actions, None);
        }
    }

    #[test]
    fn interrupted_dispatch_keeps_acknowledged_host_and_leaves_other_counts_unknown() {
        let host = observation("a", "partial", 0, 1);
        for tail in [&[][..], &b"{\"event\": "[..]] {
            let status = replay(&[intent(), result(&host)], tail);
            assert!(!status.finished);
            assert_eq!(status.receipt_error.is_some(), !tail.is_empty());
            assert_eq!(status.hosts[0].status, HostApplyStatus::Partial);
            assert_eq!(status.hosts[0].kill_signals_delivered, Some(1));
            assert_eq!(status.hosts[1].status, HostApplyStatus::Unknown);
            assert_eq!(status.hosts[1].attempted, None);
            assert_eq!(status.hosts[1].successful_actions, None);
        }
    }

    #[test]
    fn final_report_recovers_lost_host_rows_but_not_an_unexplained_remote_noop() {
        let hosts = [
            observation("a", "applied", 1, 1),
            observation("b", "no_actions", 0, 0),
        ];
        let end = json!({"event": "finished", "attempt_id": "one", "report":{"hosts":hosts, "persistence_error": "write failed"}});
        let status = replay(&[intent(), result(&hosts[0]), end], &[]);
        assert!(status.finished);
        assert_eq!(status.receipt_error.as_deref(), Some("write failed"));
        assert_eq!(status.hosts[1].attempted, Some(true));
        assert_eq!(status.hosts[0].status, HostApplyStatus::Applied);
        assert_eq!(status.hosts[1].status, HostApplyStatus::Unknown);
        assert_eq!(status.hosts[1].successful_actions, None);
    }

    #[test]
    fn streamed_records_stop_at_the_newline_including_across_buffer_boundaries() {
        let input = b"{\"long\":\"abcdefghijk\"}\n{}";
        let mut reader = BufReader::with_capacity(3, &input[..]);
        let mut record = ReceiptLine {
            reader: &mut reader,
            terminated: false,
        };
        let parsed: Value = serde_json::from_reader(&mut record).unwrap();
        assert_eq!(parsed["long"], "abcdefghijk");
        assert!(record.terminated);
        let mut last = ReceiptLine {
            reader: &mut reader,
            terminated: false,
        };
        let parsed: Value = serde_json::from_reader(&mut last).unwrap();
        assert_eq!(parsed, json!({}));
        assert!(!last.terminated);
    }

    #[test]
    fn action_counts_and_status_must_be_possible_for_the_approved_remedy() {
        let mut plan = intent();
        plan["hosts"][0]["request"]["actions"][0]["action"] = json!("throttle");
        for observed in [
            observation("a", "applied", 1, 1),
            observation("a", "unknown", 1, 0),
            observation("a", "partial", 0, 0),
        ] {
            let attempt = replay(&[plan.clone(), result(&observed)], &[]);
            assert!(attempt.receipt_error.is_some());
            assert_eq!(attempt.hosts[0].successful_actions, None);
        }
        let valid = observation("a", "applied", 1, 0);
        let attempt = replay(&[plan, result(&valid)], &[]);
        assert!(attempt.receipt_error.is_none());
        assert_eq!(attempt.hosts[0].successful_actions, Some(1));
    }

    #[test]
    fn result_after_finished_invalidates_the_affected_host() {
        let a = observation("a", "applied", 1, 1);
        let b = observation("b", "no_actions", 0, 0);
        let end = json!({"event":"finished", "attempt_id":"one", "report":{"hosts":[a,b]}});
        let contradiction = result(&observation("a", "blocked", 0, 0));
        let attempt = replay(&[intent(), end, contradiction], &[]);
        assert!(attempt.receipt_error.is_some());
        assert!(!attempt.finished);
        assert_eq!(attempt.hosts[0].successful_actions, None);
        assert_eq!(attempt.hosts[1].successful_actions, None);
    }

    #[test]
    fn empty_local_selections_and_unusable_remote_output_remain_distinct() {
        let mut start = intent();
        start["hosts"][0]["request"]["targets"] = json!([]);
        start["hosts"][0]["request"]["actions"] = json!([]);
        let mut empty = observation("a", "no_actions", 0, 0);
        empty["selected_targets"] = json!([]);
        empty["attempted"] = json!(false);
        for response in [
            json!("unrecognized"),
            json!({"outcomes":{"error":"incomplete"}}),
        ] {
            let mut remote = observation("b", "unknown", 0, 0);
            remote["remote_response"] = response;
            let status = replay(&[start.clone(), result(&empty), result(&remote)], &[]);
            assert!(status.receipt_error.is_none());
            assert_eq!(status.hosts[0].status, HostApplyStatus::NoActions);
            assert_eq!(status.hosts[0].attempted, Some(false));
            assert_eq!(status.hosts[1].status, HostApplyStatus::Unknown);
            assert_eq!(status.hosts[1].attempted, Some(true));
        }
    }

    #[test]
    fn old_delivery_contradictions_do_not_confirm_fleet_history() {
        for (status, successes, signals, rows) in [
            (
                "applied",
                1,
                1,
                json!([{"action":"kill","status":"success","kill_signal_delivered":true,"signal_delivery_unknown":true}]),
            ),
            (
                "blocked",
                0,
                0,
                json!([{"status":"precheck_blocked","control_started":true}]),
            ),
            (
                "partial",
                0,
                1,
                json!([{"action":"kill","status":"precheck_blocked","kill_signal_delivered":true}]),
            ),
        ] {
            let mut old = observation("a", status, successes, signals);
            old["remote_response"] = json!({"outcomes":rows});
            let sibling = observation("b", "applied", 1, 1);
            let status = replay(&[intent(), result(&old), result(&sibling)], &[]);
            assert!(status.receipt_error.is_none());
            assert_eq!(status.hosts[0].status, HostApplyStatus::Unknown);
            assert_eq!(status.hosts[0].attempted, Some(true));
            assert_eq!(status.hosts[0].successful_actions, None);
            assert_eq!(status.hosts[1].status, HostApplyStatus::Applied);
        }
    }

    #[test]
    fn wrong_session_binding_and_conflicting_results_do_not_confirm_work() {
        let good = observation("a", "applied", 1, 1);
        let mut wrong = good.clone();
        wrong["binding"]["plan_sha256"] = json!("other");
        for events in [
            vec![intent(), result(&wrong)],
            vec![intent(), result(&good), result(&wrong)],
        ] {
            let status = replay(&events, &[]);
            assert!(status.receipt_error.is_some());
            assert_eq!(status.hosts[0].status, HostApplyStatus::Unknown);
        }
        let mut foreign = intent();
        foreign["fleet_session_id"] = json!("another");
        let status = replay(&[foreign], &[]);
        assert!(status.hosts.is_empty());
        assert!(status.receipt_error.is_some());
    }
}
