//! Exercise real Unix socket ownership through the public action precheck.
#![cfg(target_os = "linux")]

use pt_core::action::prechecks::PreCheckResult;
use pt_core::config::policy::{Guardrails, Policy};
use pt_core::decision::{Action, PolicyEnforcer};
use std::io::{BufRead, BufReader};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::{net::UnixStream, process::CommandExt};
use std::process::{Child, ChildStdin, Command, Stdio};

struct EndpointHolder {
    child: Child,
    _input: ChildStdin,
}

impl EndpointHolder {
    fn spawn(endpoint: UnixStream, name: &str) -> Self {
        let mut child = Command::new("/bin/sh")
            .arg0("peer-holder")
            .args([
                "-c",
                "exec 9<&2; exec 2>/dev/null; \
                 printf '%s' \"$1\" >/proc/self/comm; printf 'ready\\n'; read -r finish",
                "peer-holder",
                name,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(OwnedFd::from(endpoint)))
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let mut holder = Self {
            child,
            _input: input,
        };
        let output = holder.child.stdout.take().unwrap();
        let mut ready = libc::pollfd {
            fd: output.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll receives one valid entry for this owned stdout pipe.
        assert_eq!(unsafe { libc::poll(&mut ready, 1, 5_000) }, 1);
        let mut line = String::new();
        BufReader::new(output).read_line(&mut line).unwrap();
        assert_eq!(line.trim(), "ready");
        holder
    }
}

impl Drop for EndpointHolder {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            // Only this fixture's own child can receive a cleanup signal.
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn native_peer_inspection_available() -> bool {
    // SAFETY: socket takes value arguments and returns a newly owned descriptor.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_SOCK_DIAG,
        )
    };
    if raw < 0 {
        let error = std::io::Error::last_os_error();
        if matches!(
            error.raw_os_error(),
            Some(libc::EPERM | libc::EACCES | libc::EAFNOSUPPORT | libc::EPROTONOSUPPORT)
        ) {
            eprintln!("skipping native Unix peer integration: {error}");
            return false;
        }
        panic!("cannot probe native Unix peer inspection: {error}");
    }
    // SAFETY: this function exclusively owns the successful socket call's FD.
    drop(unsafe { OwnedFd::from_raw_fd(raw) });
    true
}

fn ordinary_policy() -> Policy {
    Policy {
        guardrails: Guardrails {
            builtin_protection: false,
            protected_patterns: Vec::new(),
            force_review_patterns: Vec::new(),
            protected_users: Vec::new(),
            protected_groups: Vec::new(),
            protected_categories: Vec::new(),
            never_kill_pid: Vec::new(),
            never_kill_ppid: Vec::new(),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn local_account_name(file: &str, id: u32) -> String {
    std::fs::read_to_string(file)
        .unwrap()
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split(':').collect();
            (fields.get(2)?.parse::<u32>().ok()? == id).then(|| fields[0].to_string())
        })
        .expect("the integration test's own account must have a local directory record")
}

fn identity_policies() -> Vec<(&'static str, Policy)> {
    // SAFETY: these calls only read this test process's inherited credentials.
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getegid() };
    let mut named_user = ordinary_policy();
    named_user.guardrails.protected_users = vec![local_account_name("/etc/passwd", uid)];
    let mut numeric_user = ordinary_policy();
    numeric_user.guardrails.protected_users = vec![uid.to_string()];
    let mut group = ordinary_policy();
    group.guardrails.protected_groups = vec![local_account_name("/etc/group", gid)];
    let mut parent = ordinary_policy();
    parent.guardrails.never_kill_ppid = vec![std::process::id()];
    vec![
        ("guardrails.protected_users", named_user),
        ("guardrails.protected_users", numeric_user),
        ("guardrails.protected_groups", group),
        ("guardrails.never_kill_ppid", parent),
    ]
}

fn assert_peer_refusal(result: PreCheckResult, owner: u32, rule: &str) {
    match result {
        PreCheckResult::Blocked { reason, .. } => {
            assert!(reason.contains("guardrails.peer_transport"), "{reason}");
            assert!(reason.contains(&format!("PID {owner}")), "{reason}");
            assert!(reason.contains(rule), "{reason}");
        }
        PreCheckResult::Passed => panic!("a verified {rule} owner must protect its helper"),
    }
}

#[test]
fn live_helpers_inherit_user_group_and_parent_rules_with_builtins_disabled() {
    if !native_peer_inspection_available() {
        return;
    }
    let (peer, transport) = UnixStream::pair().unwrap();
    let owner = EndpointHolder::spawn(peer, "peer-holder");
    let helper = EndpointHolder::spawn(transport, "pt-helper");
    for (rule, policy) in identity_policies() {
        let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
        assert!(enforcer.requires_peer_protection());
        enforcer.prepare_planning_fuse_peers([helper.child.id()]);
        for result in [
            enforcer.planning_fuse_target_precheck(
                helper.child.id(),
                "pt-helper",
                None,
                Action::Pause,
            ),
            enforcer.live_fuse_target_precheck(helper.child.id(), "pt-helper", None, Action::Kill),
        ] {
            assert_peer_refusal(result, owner.child.id(), rule);
        }
    }
}

#[test]
fn live_ordinary_peer_remains_actionable_under_unmatched_identity_rules() {
    if !native_peer_inspection_available() {
        return;
    }
    let (peer, transport) = UnixStream::pair().unwrap();
    let _owner = EndpointHolder::spawn(peer, "peer-holder");
    let helper = EndpointHolder::spawn(transport, "pt-helper");
    let mut policy = ordinary_policy();
    policy.guardrails.protected_users = vec!["pt-unrelated-protected-account".into()];
    policy.guardrails.protected_groups = vec!["pt-unrelated-protected-group".into()];
    policy.guardrails.never_kill_ppid = vec![u32::MAX];
    let enforcer = PolicyEnforcer::new(&policy, None).unwrap();
    assert!(enforcer.requires_peer_protection());
    let result =
        enforcer.live_fuse_target_precheck(helper.child.id(), "pt-helper", None, Action::Pause);
    assert!(result.is_passed(), "{result:?}");
}

#[test]
fn live_helpers_preserve_current_and_recorded_owner_rules_in_either_order() {
    if !native_peer_inspection_available() {
        return;
    }
    let (peer, transport) = UnixStream::pair().unwrap();
    let owner = EndpointHolder::spawn(peer, "peer-holder");
    let helper = EndpointHolder::spawn(transport, "pt-helper");
    let ordinary = ordinary_policy();
    for (rule, protected) in identity_policies() {
        for (current, recorded) in [(&ordinary, &protected), (&protected, &ordinary)] {
            let enforcer =
                PolicyEnforcer::new_with_recorded_policy(current, Some(recorded), None).unwrap();
            assert_peer_refusal(
                enforcer.live_fuse_target_precheck(
                    helper.child.id(),
                    "pt-helper",
                    None,
                    Action::Pause,
                ),
                owner.child.id(),
                rule,
            );
        }
    }
}
