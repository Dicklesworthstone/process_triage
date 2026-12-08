//! Actual JSON-RPC -> canonical verification worker, without applying a plan.

#![cfg(unix)]

use assert_cmd::cargo::cargo_bin_cmd;
use serde_json::{json, Value};
use std::path::Path;

struct OwnedChild(std::process::Child);

impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn call(root: &Path, label: &str, tool: &str, arguments: Value) -> Value {
    let request = json!({
        "jsonrpc": "2.0", "id": 71, "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    });
    std::fs::write(
        root.join(format!("{label}.request.json")),
        request.to_string(),
    )
    .unwrap();
    let output = cargo_bin_cmd!("pt-core")
        .arg("--config")
        .arg(root.join("config"))
        .arg("mcp")
        .env_remove("PT_CONFIG_DIR")
        // Worker isolation must preserve explicit config/data paths without
        // inheriting output overrides or the planning lock escape hatch.
        .env("PT_FORMAT", "metrics")
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .env("PROCESS_TRIAGE_CONFIG", root.join("fallback"))
        .env("PROCESS_TRIAGE_DATA", root.join("data"))
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .write_stdin(format!("{request}\n"))
        .timeout(std::time::Duration::from_secs(45))
        .output()
        .expect("run actual MCP server and canonical CLI worker");
    std::fs::write(root.join(format!("{label}.stdout")), &output.stdout).unwrap();
    std::fs::write(root.join(format!("{label}.stderr")), &output.stderr).unwrap();
    assert!(output.status.success(), "{label}: {output:?}");
    let response: Value = serde_json::from_slice(&output.stdout).expect("MCP JSON-RPC response");
    assert_eq!(response["id"], 71);
    assert!(response["error"].is_null(), "{label}: {response}");
    response["result"].clone()
}

fn document(result: &Value) -> Value {
    assert_eq!(result["isError"], false, "{result}");
    serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
}

#[test]
fn actual_mcp_verify_preserves_saved_goal_and_host_binding_without_executing() {
    use std::os::fd::AsRawFd;

    let root = std::env::temp_dir().join(format!("pt-mcp-verify-{}", uuid::Uuid::new_v4()));
    for name in ["config", "fallback", "data"] {
        std::fs::create_dir_all(root.join(name)).unwrap();
    }
    eprintln!("retained MCP verification evidence: {}", root.display());
    std::fs::write(root.join("fallback/priors.json"), b"{malformed").unwrap();
    let mut policy = pt_core::config::Policy::default();
    policy.guardrails.builtin_protection = false;
    policy.guardrails.protected_users.clear();
    policy.guardrails.protected_groups.clear();
    policy.guardrails.protected_patterns.clear();
    policy.guardrails.protected_categories.clear();
    std::fs::write(
        root.join("config/policy.json"),
        serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
    let mut target = OwnedChild(
        std::process::Command::new("sleep")
            .arg("600")
            .spawn()
            .expect("spawn only this test's owned process"),
    );
    let plan = document(&call(
        &root,
        "plan",
        "pt_plan",
        json!({
            "pids": [target.0.id()], "min_age": 0, "min_score": 0,
            "window_ms": 0, "probe_budget_ms": 0, "timeout_secs": 30,
            "goal": "free 1GB RAM", "detail": "full", "max_response_bytes": 8 * 1024 * 1024,
        }),
    ));
    let session = plan["session_id"].as_str().expect("saved plan session");
    let session_dir = root.join("data/sessions").join(session);
    let plan_path = session_dir.join("decision/plan.json");
    let plan_bytes = std::fs::read(&plan_path).expect("plan saved in the server's data directory");
    let saved: Value = serde_json::from_slice(&plan_bytes).unwrap();
    assert_eq!(saved, plan);
    let digest = pt_core::fleet::apply::plan_document_sha256(&saved).unwrap();
    let outcomes_path = session_dir.join("action/outcomes.jsonl");
    let execution_before = std::fs::read(&outcomes_path).ok();
    assert!(execution_before.as_ref().is_none_or(Vec::is_empty));
    let arguments = json!({
        "session": session, "check_respawn": true, "timeout_secs": 30,
        "expected_host_id": saved["host_id"], "expected_plan_sha256": digest,
    });
    let result = call(&root, "verify", "pt_verify", arguments.clone());
    let verified = document(&result);
    assert!(serde_json::to_vec(&result).unwrap().len() <= 65536);
    assert_eq!(verified["command"], "agent verify");
    assert_eq!(verified["session_id"], session);
    assert_eq!(verified["verification_binding"]["plan_sha256"], digest);
    assert_eq!(
        verified["verification_binding"]["host_id"],
        saved["host_id"]
    );
    assert_eq!(verified["verification"]["overall_status"], "success");
    assert_eq!(verified["action_outcomes"], json!([]));
    assert_eq!(verified["respawn_check"]["enabled"], true);
    assert_eq!(verified["goal_attainment"]["goal"], "free 1GB RAM");
    assert_eq!(verified["goal_attainment"]["runs"], json!([]));
    assert_eq!(
        verified["goal_attainment"]["unavailable_reason"],
        "No validated execution windows",
    );
    assert!(verified["goal_attainment"]["met"].is_null());
    assert!(verified["resource_delta"].is_null());
    assert_eq!(
        verified["resource_observation_source"],
        "saved_apply_windows"
    );
    let report_path = session_dir.join("action/verifications.json");
    let report_bytes = std::fs::read(&report_path).expect("canonical verification evidence saved");
    assert_eq!(
        serde_json::from_slice::<Value>(&report_bytes).unwrap(),
        verified
    );
    assert_eq!(std::fs::read(&plan_path).unwrap(), plan_bytes);
    assert_eq!(std::fs::read(&outcomes_path).ok(), execution_before);
    assert!(
        target.0.try_wait().unwrap().is_none(),
        "verification must not execute the plan"
    );

    let mut changed_plan = arguments.clone();
    changed_plan["expected_plan_sha256"] = json!("00".repeat(32));
    let refused = call(&root, "wrong-plan", "pt_verify", changed_plan);
    assert_eq!(refused["isError"], true, "{refused}");
    assert!(refused["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("plan changed"));
    assert_eq!(std::fs::read(&report_path).unwrap(), report_bytes);

    let mut changed_host = arguments.clone();
    changed_host["expected_host_id"] = json!("a-different-verification-host");
    let refused = call(&root, "wrong-host", "pt_verify", changed_host);
    assert_eq!(refused["isError"], true, "{refused}");
    assert_eq!(std::fs::read(&report_path).unwrap(), report_bytes);

    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(root.join("data/.execution-policy-lock"))
        .unwrap();
    // SAFETY: hold only this test's private execution-evidence lock. Closing
    // the owned descriptor releases it; no process/control is modified.
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let refused = call(&root, "busy", "pt_verify", arguments);
    assert_eq!(refused["isError"], true, "{refused}");
    assert!(refused["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("executing or restoring"));
    drop(lock);
    assert_eq!(std::fs::read(&report_path).unwrap(), report_bytes);

    let absent = pt_common::SessionId::new().0;
    let refused = call(&root, "missing", "pt_verify", json!({"session": absent}));
    assert_eq!(refused["isError"], true, "{refused}");
    assert!(!root.join("data/sessions").join(absent).exists());
    assert_eq!(std::fs::read(&outcomes_path).ok(), execution_before);
    assert!(target.0.try_wait().unwrap().is_none());
}

#[test]
fn verification_protocol_advertises_observation_and_rejects_mutation_arguments() {
    let mut server = pt_core::mcp::McpServer::new();
    let response = server
        .handle_message(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .unwrap();
    let result = response.result.unwrap();
    let tools = &result["tools"];
    let definition = tools
        .as_array()
        .unwrap()
        .iter()
        .find(|tool| tool["name"] == "pt_verify")
        .unwrap();
    assert!(definition["description"]
        .as_str()
        .unwrap()
        .contains("records normal"));
    assert_eq!(definition["inputSchema"]["required"], json!(["session"]));
    assert_eq!(definition["inputSchema"]["additionalProperties"], false);
    let session = pt_common::SessionId::new().0;
    for argument in ["execute", "yes", "restore", "force", "action", "pids"] {
        let mut arguments = json!({"session": session});
        arguments[argument] = json!(true);
        let request = json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "pt_verify", "arguments": arguments},
        });
        let response = server.handle_message(&request.to_string()).unwrap();
        assert!(response.error.is_none());
        let result = response.result.unwrap();
        assert_eq!(result["isError"], true, "{result}");
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("unknown pt_verify argument"));
    }
}
