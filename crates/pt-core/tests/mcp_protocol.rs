//! MCP server protocol compliance and integration tests.
//!
//! Tests the full MCP server against JSON-RPC 2.0 and MCP protocol spec.

use pt_core::mcp::protocol::{
    JsonRpcResponse, INVALID_PARAMS, MCP_PROTOCOL_VERSION, METHOD_NOT_FOUND, PARSE_ERROR,
};
use pt_core::mcp::McpServer;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn server() -> McpServer {
    McpServer::new()
}

fn send(server: &mut McpServer, json: &str) -> JsonRpcResponse {
    server.handle_message(json).expect("expected a response")
}

fn send_rpc(
    server: &mut McpServer,
    id: u64,
    method: &str,
    params: serde_json::Value,
) -> JsonRpcResponse {
    let msg = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params,
    });
    send(server, &serde_json::to_string(&msg).unwrap())
}

fn assert_success(resp: &JsonRpcResponse) -> &serde_json::Value {
    assert!(
        resp.error.is_none(),
        "expected success but got error: {:?}",
        resp.error
    );
    resp.result.as_ref().expect("missing result")
}

fn assert_error(resp: &JsonRpcResponse, expected_code: i32) -> &str {
    let err = resp.error.as_ref().expect("expected error response");
    assert_eq!(
        err.code, expected_code,
        "expected error code {} but got {}",
        expected_code, err.code
    );
    &err.message
}

// ===========================================================================
// 1. JSON-RPC 2.0 Protocol Compliance
// ===========================================================================

#[test]
fn jsonrpc_version_in_response() {
    let mut s = server();
    let resp = send(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#);
    assert_eq!(resp.jsonrpc, "2.0");
}

#[test]
fn jsonrpc_id_preserved_integer() {
    let mut s = server();
    let resp = send(&mut s, r#"{"jsonrpc":"2.0","id":42,"method":"ping"}"#);
    assert_eq!(resp.id, Some(serde_json::json!(42)));
}

#[test]
fn jsonrpc_id_preserved_string() {
    let mut s = server();
    let resp = send(
        &mut s,
        r#"{"jsonrpc":"2.0","id":"my-req-123","method":"ping"}"#,
    );
    assert_eq!(resp.id, Some(serde_json::json!("my-req-123")));
}

#[test]
fn jsonrpc_parse_error_for_invalid_json() {
    let mut s = server();
    let resp = send(&mut s, "{not valid json}");
    assert_error(&resp, PARSE_ERROR);
    assert!(resp.id.is_none()); // Cannot determine id from malformed request
}

#[test]
fn jsonrpc_parse_error_for_truncated_json() {
    let mut s = server();
    let resp = send(&mut s, r#"{"jsonrpc":"2.0","id":1,"method":"#);
    assert_error(&resp, PARSE_ERROR);
}

#[test]
fn jsonrpc_method_not_found() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "nonexistent/method", serde_json::json!({}));
    assert_error(&resp, METHOD_NOT_FOUND);
}

#[test]
fn jsonrpc_notification_no_response() {
    let mut s = server();
    // Notifications have no id
    let resp = s.handle_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert!(
        resp.is_none(),
        "notifications should not produce a response"
    );
}

#[test]
fn jsonrpc_ping_returns_empty_object() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "ping", serde_json::json!({}));
    let result = assert_success(&resp);
    assert_eq!(result, &serde_json::json!({}));
}

// ===========================================================================
// 2. MCP Handshake (initialize)
// ===========================================================================

#[test]
fn initialize_returns_protocol_version() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test-client", "version": "1.0"}
        }),
    );
    let result = assert_success(&resp);
    assert_eq!(result["protocolVersion"], MCP_PROTOCOL_VERSION);
}

#[test]
fn initialize_returns_server_info() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0.1"}
        }),
    );
    let result = assert_success(&resp);
    let server_info = &result["serverInfo"];
    assert_eq!(server_info["name"], "process_triage");
    assert!(server_info["version"].is_string());
}

#[test]
fn initialize_advertises_tools_capability() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0.1"}
        }),
    );
    let result = assert_success(&resp);
    assert!(result["capabilities"]["tools"].is_object());
}

#[test]
fn initialize_advertises_resources_capability() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "0.1"}
        }),
    );
    let result = assert_success(&resp);
    assert!(result["capabilities"]["resources"].is_object());
}

// ===========================================================================
// 3. tools/list
// ===========================================================================

#[test]
fn tools_list_returns_all_tools() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let tools = result["tools"].as_array().unwrap();
    assert_eq!(
        tools.len(),
        8,
        "expected 8 tools (scan, explain, plan, verify, label, history, signatures, capabilities)"
    );
}

#[test]
fn tools_list_all_have_pt_prefix() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    for tool in result["tools"].as_array().unwrap() {
        let name = tool["name"].as_str().unwrap();
        assert!(
            name.starts_with("pt_"),
            "tool '{}' missing pt_ prefix",
            name
        );
    }
}

#[test]
fn tools_list_all_have_valid_input_schema() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    for tool in result["tools"].as_array().unwrap() {
        let schema = &tool["inputSchema"];
        assert_eq!(
            schema["type"], "object",
            "tool {} schema type should be object",
            tool["name"]
        );
        assert!(
            schema.get("properties").is_some(),
            "tool {} missing properties",
            tool["name"]
        );
    }
}

#[test]
fn tools_list_all_have_descriptions() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    for tool in result["tools"].as_array().unwrap() {
        let desc = tool["description"].as_str().unwrap_or("");
        assert!(
            !desc.is_empty(),
            "tool {} has empty description",
            tool["name"]
        );
    }
}

#[test]
fn tools_list_includes_expected_tools() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let names: Vec<&str> = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"pt_scan"));
    assert!(names.contains(&"pt_explain"));
    assert!(names.contains(&"pt_plan"));
    assert!(names.contains(&"pt_verify"));
    assert!(names.contains(&"pt_label"));
    assert!(names.contains(&"pt_history"));
    assert!(names.contains(&"pt_signatures"));
    assert!(names.contains(&"pt_capabilities"));
}

// ===========================================================================
// 4. tools/call — pt_signatures
// ===========================================================================

#[test]
fn tools_call_signatures_returns_content() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_signatures", "arguments": {}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
    let content = result["content"].as_array().unwrap();
    assert!(!content.is_empty());
    assert_eq!(content[0]["type"], "text");
    // The text should be valid JSON with a count field.
    let parsed: serde_json::Value =
        serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert!(parsed["count"].as_u64().unwrap() > 0);
}

#[test]
fn tools_call_signatures_with_category_filter() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_signatures", "arguments": {"category": "agent"}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
}

#[test]
fn tools_call_signatures_user_only() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_signatures", "arguments": {"user_only": true}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
}

// ===========================================================================
// 5. tools/call — pt_capabilities
// ===========================================================================

#[test]
fn tools_call_capabilities_returns_platform_info() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_capabilities", "arguments": {}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
    let content = result["content"].as_array().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    // Capabilities should have platform and probe info.
    assert!(parsed.get("platform").is_some() || parsed.get("os_type").is_some());
}

// ===========================================================================
// 6. tools/call — pt_explain
// ===========================================================================

#[test]
fn tools_call_explain_requires_pid_or_comm() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_explain", "arguments": {}}),
    );
    let result = assert_success(&resp);
    // Returns isError=true in content, not a protocol error
    assert_eq!(result["isError"], true);
    let content = result["content"].as_array().unwrap();
    let text = content[0]["text"].as_str().unwrap();
    assert!(
        text.contains("pid"),
        "error should mention 'pid' requirement"
    );
}

/// pt_scan scores are pt's posterior P(abandoned or zombie), not an ad-hoc
/// signature+state number; protected processes are marked and listed last.
#[test]
fn tools_call_scan_scores_are_posterior_probabilities() {
    let mut s = server();
    // min_age 0: score every process (a freshly booted CI runner may have none older
    // than the default floor).
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_scan", "arguments": {"min_age": 0}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
    let text = result["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    let procs = parsed["processes"].as_array().expect("processes");
    assert!(!procs.is_empty());
    assert_eq!(parsed["window_ms"], 500);
    let mut seen_protected = false;
    for p in procs {
        let activity = &p["activity"];
        assert!(activity.is_object(), "{p}");
        assert_eq!(activity["requested_window_ms"], 500, "{p}");
        assert_eq!(activity["pid"], p["pid"], "{p}");
        assert_eq!(activity["start_id"], p["start_id"], "{p}");
        assert_eq!(activity["uid"], p["uid"], "{p}");
        assert_eq!(p["cpu_pct"], activity["cpu_percent"], "{p}");
        assert_eq!(p["io_activity"], activity["io_active"], "{p}");
        assert!(p["cpu_lifetime_pct"].as_f64().is_some(), "{p}");
        if p["cpu_pct"].is_null() {
            assert!(activity["cpu_error"].is_string(), "{p}");
        }
        let score = p["score"].as_f64().expect("score");
        assert!((0.0..=1.0).contains(&score), "{p}");
        let post = &p["posterior"];
        let ab = post["abandoned"].as_f64().unwrap() + post["zombie"].as_f64().unwrap();
        assert!(
            (score - ab).abs() < 1e-9,
            "score must be P(abandoned+zombie): {p}"
        );
        assert_eq!(
            p["suspicion_score"].as_u64().unwrap(),
            (score * 100.0).round() as u64
        );
        let protected = !p["protected"].is_null();
        assert!(
            !(seen_protected && !protected),
            "unprotected after protected: {p}"
        );
        seen_protected |= protected;
    }
}

/// pt_scan applies agent plan's age floor by default: a process started a moment ago
/// is not scored (it was returned with a suspicion score); `min_age: 0` includes it.
#[test]
fn tools_call_scan_skips_processes_younger_than_the_age_floor() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let pid = u64::from(child.id());
    let scan = |s: &mut McpServer, args: serde_json::Value| {
        let resp = send_rpc(
            s,
            1,
            "tools/call",
            serde_json::json!({"name": "pt_scan", "arguments": args}),
        );
        let result = assert_success(&resp);
        let text = result["content"][0]["text"].as_str().unwrap();
        serde_json::from_str::<serde_json::Value>(text).unwrap()
    };
    let mut s = server();
    let default = scan(&mut s, serde_json::json!({}));
    let all = scan(&mut s, serde_json::json!({"min_age": 0}));
    let _ = child.kill();
    let _ = child.wait();

    assert!(
        default["min_age_seconds"].as_u64().unwrap() > 0,
        "{default}"
    );
    assert!(
        default["younger_than_min_age"].as_u64().unwrap() >= 1,
        "the child is younger than the floor"
    );
    let returned_pids = |v: &serde_json::Value| -> Vec<u64> {
        v["processes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| p["pid"].as_u64().unwrap())
            .collect()
    };
    assert!(!returned_pids(&default).contains(&pid));
    for p in default["processes"].as_array().unwrap() {
        assert!(
            p["elapsed_sec"].as_u64().unwrap() >= default["min_age_seconds"].as_u64().unwrap(),
            "{p}"
        );
    }

    assert_eq!(all["min_age_seconds"], 0);
    assert_eq!(all["younger_than_min_age"], 0);
}

/// pt_explain reports the posterior and protection for a live process.
#[test]
fn tools_call_explain_reports_posterior_and_protection() {
    let mut child = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .expect("spawn sleep");
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_explain", "arguments": {"pid": child.id()}}),
    );
    let _ = child.kill();
    let _ = child.wait();
    let result = assert_success(&resp);
    let text = result["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    let post = &parsed["posterior"];
    let ab = post["abandoned"].as_f64().unwrap() + post["zombie"].as_f64().unwrap();
    assert!(
        (parsed["score"].as_f64().unwrap() - ab).abs() < 1e-9,
        "{parsed}"
    );
    assert!(parsed.get("protected").is_some(), "{parsed}");
    assert_eq!(parsed["window_ms"], 500);
    let activity = &parsed["activity"];
    assert!(activity.is_object(), "{parsed}");
    assert_eq!(activity["pid"], parsed["pid"], "{parsed}");
    assert_eq!(activity["start_id"], parsed["start_id"], "{parsed}");
    assert_eq!(activity["uid"], parsed["uid"], "{parsed}");
    assert_eq!(activity["requested_window_ms"], 500, "{parsed}");
    assert_eq!(parsed["cpu_pct"], activity["cpu_percent"], "{parsed}");
    assert_eq!(parsed["io_activity"], activity["io_active"], "{parsed}");
    assert!(parsed["cpu_lifetime_pct"].as_f64().is_some(), "{parsed}");
    if parsed["cpu_pct"].is_null() {
        assert!(activity["cpu_error"].is_string(), "{parsed}");
    }
    assert!(
        parsed["evidence"].as_array().is_some_and(|e| !e.is_empty()),
        "{parsed}"
    );
}

#[test]
fn tools_call_explain_nonexistent_pid() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_explain", "arguments": {"pid": 99999999}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
    let content = result["content"].as_array().unwrap();
    let text = content[0]["text"].as_str().unwrap();
    assert!(
        text.contains("not found"),
        "should indicate process not found"
    );
}

// ===========================================================================
// 7. tools/call — pt_history
// ===========================================================================

#[test]
fn tools_call_history_returns_sessions() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_history", "arguments": {}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
    let content = result["content"].as_array().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert!(parsed.get("sessions").is_some());
}

#[test]
fn tools_call_history_with_limit() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_history", "arguments": {"limit": 5}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
}

// ===========================================================================
// 8. tools/call — pt_scan
// ===========================================================================

#[test]
fn tools_call_scan_returns_processes() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_scan", "arguments": {}}),
    );
    assert!(serde_json::to_vec(&resp).unwrap().len() <= 65_536);
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
    let content = result["content"].as_array().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    assert!(parsed["total_processes"].as_u64().unwrap() > 0);
    assert!(parsed.get("scanned_at").is_some());
    assert!(parsed.get("platform").is_some());
    assert!(parsed.get("processes").is_some());
    assert_eq!(parsed["response"]["max_bytes"], 65_536);
    assert_eq!(
        parsed["matching_processes"].as_u64().unwrap(),
        parsed["returned"].as_u64().unwrap()
            + parsed["response"]["omitted_by_row_limit"].as_u64().unwrap()
            + parsed["response"]["omitted_by_byte_budget"]
                .as_u64()
                .unwrap()
    );
}

#[test]
fn tools_call_scan_with_min_score() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_scan", "arguments": {"min_score": 0.5}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
    let content = result["content"].as_array().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(content[0]["text"].as_str().unwrap()).unwrap();
    // With min_score=0.5, we should get fewer (or equal) processes.
    assert!(parsed["returned"].as_u64().unwrap() <= parsed["total_processes"].as_u64().unwrap());
}

// ===========================================================================
// 9. tools/call — Error Cases
// ===========================================================================

#[test]
fn tools_call_missing_name_param() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"arguments": {}}),
    );
    assert_error(&resp, INVALID_PARAMS);
}

#[test]
fn tools_call_unknown_tool_is_content_error() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_nonexistent", "arguments": {}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], true);
}

#[test]
fn tools_call_no_arguments_uses_default() {
    let mut s = server();
    // Missing "arguments" key should default to empty object.
    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_capabilities"}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);
}

// ===========================================================================
// 10. resources/list
// ===========================================================================

#[test]
fn resources_list_returns_all_resources() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "resources/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let resources = result["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 4, "expected 4 resources");
}

#[test]
fn resources_list_all_have_pt_uri_prefix() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "resources/list", serde_json::json!({}));
    let result = assert_success(&resp);
    for res in result["resources"].as_array().unwrap() {
        let uri = res["uri"].as_str().unwrap();
        assert!(
            uri.starts_with("pt://"),
            "resource '{}' missing pt:// prefix",
            uri
        );
    }
}

#[test]
fn resources_list_all_have_json_mime_type() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "resources/list", serde_json::json!({}));
    let result = assert_success(&resp);
    for res in result["resources"].as_array().unwrap() {
        assert_eq!(
            res["mimeType"], "application/json",
            "resource '{}' should have application/json mime type",
            res["uri"]
        );
    }
}

#[test]
fn resources_list_includes_expected_uris() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "resources/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let uris: Vec<&str> = result["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert!(uris.contains(&"pt://config/priors"));
    assert!(uris.contains(&"pt://config/policy"));
    assert!(uris.contains(&"pt://signatures/builtin"));
    assert!(uris.contains(&"pt://version"));
}

// ===========================================================================
// 11. resources/read
// ===========================================================================

#[test]
fn resources_read_version() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "resources/read",
        serde_json::json!({"uri": "pt://version"}),
    );
    let result = assert_success(&resp);
    let contents = result["contents"].as_array().unwrap();
    assert_eq!(contents.len(), 1);
    assert_eq!(contents[0]["uri"], "pt://version");
    let parsed: serde_json::Value =
        serde_json::from_str(contents[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(parsed["name"], "process_triage");
    assert!(parsed["version"].is_string());
    assert_eq!(parsed["mcp_protocol"], MCP_PROTOCOL_VERSION);
}

#[test]
fn resources_read_signatures_builtin() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "resources/read",
        serde_json::json!({"uri": "pt://signatures/builtin"}),
    );
    let result = assert_success(&resp);
    let contents = result["contents"].as_array().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(contents[0]["text"].as_str().unwrap()).unwrap();
    assert!(parsed["count"].as_u64().unwrap() > 0);
    assert!(parsed["signatures"].is_array());
}

#[test]
fn resources_read_config_priors() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "resources/read",
        serde_json::json!({"uri": "pt://config/priors"}),
    );
    let result = assert_success(&resp);
    let contents = result["contents"].as_array().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(contents[0]["text"].as_str().unwrap()).unwrap();
    assert!(parsed.get("description").is_some());
}

#[test]
fn resources_read_config_policy() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "resources/read",
        serde_json::json!({"uri": "pt://config/policy"}),
    );
    let result = assert_success(&resp);
    let contents = result["contents"].as_array().unwrap();
    let parsed: serde_json::Value =
        serde_json::from_str(contents[0]["text"].as_str().unwrap()).unwrap();
    assert!(parsed.get("description").is_some());
}

#[test]
fn resources_read_unknown_uri() {
    let mut s = server();
    let resp = send_rpc(
        &mut s,
        1,
        "resources/read",
        serde_json::json!({"uri": "pt://nonexistent"}),
    );
    assert_error(&resp, INVALID_PARAMS);
}

#[test]
fn resources_read_missing_uri_param() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "resources/read", serde_json::json!({}));
    assert_error(&resp, INVALID_PARAMS);
}

// ===========================================================================
// 12. Full Protocol Conversation Flow
// ===========================================================================

#[test]
fn full_mcp_conversation_flow() {
    let mut s = server();

    // 1. Initialize
    let resp = send_rpc(
        &mut s,
        1,
        "initialize",
        serde_json::json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "integration-test", "version": "1.0"}
        }),
    );
    let result = assert_success(&resp);
    assert_eq!(result["protocolVersion"], MCP_PROTOCOL_VERSION);

    // 2. Send initialized notification (no response expected)
    let notif = s.handle_message(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    assert!(notif.is_none());

    // 3. List tools
    let resp = send_rpc(&mut s, 2, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let tools = result["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 8);

    // 4. List resources
    let resp = send_rpc(&mut s, 3, "resources/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let resources = result["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 4);

    // 5. Call a tool
    let resp = send_rpc(
        &mut s,
        4,
        "tools/call",
        serde_json::json!({"name": "pt_capabilities", "arguments": {}}),
    );
    let result = assert_success(&resp);
    assert_eq!(result["isError"], false);

    // 6. Read a resource
    let resp = send_rpc(
        &mut s,
        5,
        "resources/read",
        serde_json::json!({"uri": "pt://version"}),
    );
    assert_success(&resp);

    // 7. Ping
    let resp = send_rpc(&mut s, 6, "ping", serde_json::json!({}));
    assert_success(&resp);
}

// ===========================================================================
// 13. Security: Malformed Input Handling
// ===========================================================================

#[test]
fn security_malformed_json_handled_gracefully() {
    let mut s = server();
    let cases = vec![
        "",
        "null",
        "[]",
        "true",
        "42",
        r#"{"jsonrpc":"1.0"}"#,        // Wrong version (still parseable)
        r#"{"jsonrpc":"2.0","id":1}"#, // Missing method
    ];
    for input in cases {
        let resp = s.handle_message(input);
        // Should either return None (notification-like) or an error response, not panic.
        if let Some(r) = resp {
            // Either parse error or some other handled error — never a success
            // (except for the empty-method case which would be METHOD_NOT_FOUND)
            assert!(r.error.is_some() || r.result.is_some());
        }
    }
}

#[test]
fn security_very_large_id_handled() {
    let mut s = server();
    let resp = send(
        &mut s,
        r#"{"jsonrpc":"2.0","id":99999999999999999,"method":"ping"}"#,
    );
    assert!(resp.error.is_none());
}

#[test]
fn security_null_params_handled() {
    let mut s = server();
    let resp = send(
        &mut s,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":null}"#,
    );
    // Should work — tools/list doesn't use params.
    assert_success(&resp);
}

#[test]
fn security_extra_fields_ignored() {
    let mut s = server();
    let resp = send(
        &mut s,
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","extra_field":"ignored","nested":{"x":1}}"#,
    );
    assert_success(&resp);
}

// ===========================================================================
// 14. Resource Content Validation
// ===========================================================================

#[test]
fn all_resources_return_valid_json_content() {
    let mut s = server();
    let uris = [
        "pt://config/priors",
        "pt://config/policy",
        "pt://signatures/builtin",
        "pt://version",
    ];

    for uri in &uris {
        let resp = send_rpc(&mut s, 1, "resources/read", serde_json::json!({"uri": uri}));
        let result = assert_success(&resp);
        let contents = result["contents"].as_array().unwrap();
        assert_eq!(
            contents.len(),
            1,
            "resource {} should return 1 content block",
            uri
        );
        assert_eq!(contents[0]["uri"], *uri);
        // Content should be parseable JSON
        let text = contents[0]["text"].as_str().unwrap();
        let _: serde_json::Value = serde_json::from_str(text)
            .unwrap_or_else(|e| panic!("resource {} returned invalid JSON: {}", uri, e));
    }
}

// ===========================================================================
// 15. Tool Schema Validation
// ===========================================================================

#[test]
fn tool_scan_schema_has_min_score_and_deep() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let scan = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "pt_scan")
        .expect("pt_scan tool not found");

    let props = &scan["inputSchema"]["properties"];
    assert!(
        props.get("min_score").is_some(),
        "pt_scan should have min_score parameter"
    );
    assert!(
        props.get("deep").is_some(),
        "pt_scan should have deep parameter"
    );
}

#[test]
fn tool_explain_schema_has_pid_and_comm() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let explain = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "pt_explain")
        .expect("pt_explain tool not found");

    let props = &explain["inputSchema"]["properties"];
    assert!(
        props.get("pid").is_some(),
        "pt_explain should have pid parameter"
    );
    assert!(
        props.get("comm").is_some(),
        "pt_explain should have comm parameter"
    );
}

#[test]
fn tool_history_schema_has_limit() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let history = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "pt_history")
        .expect("pt_history tool not found");

    let props = &history["inputSchema"]["properties"];
    assert!(
        props.get("limit").is_some(),
        "pt_history should have limit parameter"
    );
}

#[test]
fn tool_signatures_schema_has_user_only_and_category() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let sigs = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "pt_signatures")
        .expect("pt_signatures tool not found");

    let props = &sigs["inputSchema"]["properties"];
    assert!(props.get("user_only").is_some());
    assert!(props.get("category").is_some());
}

#[test]
fn tool_capabilities_schema_is_empty() {
    let mut s = server();
    let resp = send_rpc(&mut s, 1, "tools/list", serde_json::json!({}));
    let result = assert_success(&resp);
    let caps = result["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "pt_capabilities")
        .expect("pt_capabilities tool not found");

    let props = caps["inputSchema"]["properties"].as_object().unwrap();
    assert!(
        props.is_empty(),
        "pt_capabilities should have no parameters"
    );
}

// ===========================================================================
// 16. Multiple Sequential Requests
// ===========================================================================

#[test]
fn multiple_sequential_requests_different_ids() {
    let mut s = server();
    for i in 1..=20 {
        let resp = send_rpc(&mut s, i, "ping", serde_json::json!({}));
        assert_eq!(resp.id, Some(serde_json::json!(i)));
        assert_success(&resp);
    }
}

#[test]
fn interleaved_tool_and_resource_calls() {
    let mut s = server();

    let resp = send_rpc(
        &mut s,
        1,
        "tools/call",
        serde_json::json!({"name": "pt_signatures", "arguments": {}}),
    );
    assert_eq!(assert_success(&resp)["isError"], false);

    let resp = send_rpc(
        &mut s,
        2,
        "resources/read",
        serde_json::json!({"uri": "pt://version"}),
    );
    assert_success(&resp);

    let resp = send_rpc(
        &mut s,
        3,
        "tools/call",
        serde_json::json!({"name": "pt_capabilities", "arguments": {}}),
    );
    assert_eq!(assert_success(&resp)["isError"], false);

    let resp = send_rpc(
        &mut s,
        4,
        "resources/read",
        serde_json::json!({"uri": "pt://signatures/builtin"}),
    );
    assert_success(&resp);
}

#[test]
fn actual_mcp_sampling_windows_are_advertised_and_rejected_before_process_work() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let config = tempfile::tempdir().expect("config directory");
    std::fs::write(config.path().join("policy.json"), b"{")
        .expect("write deliberately invalid config");
    let mut requests = vec![serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list",
        "params": {},
    })];
    for name in ["pt_scan", "pt_explain", "pt_plan"] {
        for invalid in [
            serde_json::json!(-1),
            serde_json::json!(60_001),
            serde_json::json!(0.5),
            serde_json::json!("500"),
            serde_json::Value::Null,
        ] {
            requests.push(serde_json::json!({
                "jsonrpc": "2.0",
                "id": requests.len() + 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": {"pid": 1, "window_ms": invalid},
                },
            }));
        }
    }
    let input = requests
        .iter()
        .map(|request| format!("{request}\n"))
        .collect::<String>();
    let output = cargo_bin_cmd!("pt-core")
        .arg("--config")
        .arg(config.path())
        .arg("mcp")
        .write_stdin(input)
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("run actual MCP window validation");
    assert!(output.status.success(), "{output:?}");
    let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .expect("MCP stdout")
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON-RPC response"))
        .collect();
    assert_eq!(responses.len(), requests.len(), "{responses:?}");
    let definitions = responses[0]["result"]["tools"]
        .as_array()
        .expect("tool definitions");
    for name in ["pt_scan", "pt_explain", "pt_plan"] {
        let definition = definitions
            .iter()
            .find(|tool| tool["name"] == name)
            .unwrap();
        let window = &definition["inputSchema"]["properties"]["window_ms"];
        assert_eq!(window["type"], "integer", "{name}");
        assert_eq!(window["default"], 500, "{name}");
        assert_eq!(window["minimum"], 0, "{name}");
        assert_eq!(window["maximum"], 60_000, "{name}");
    }
    for (index, response) in responses.iter().enumerate().skip(1) {
        assert_eq!(response["id"], index + 1, "{response}");
        assert!(response["error"].is_null(), "{response}");
        assert_eq!(response["result"]["isError"], true, "{response}");
        let error = response["result"]["content"][0]["text"].as_str().unwrap();
        // This must reject the interval before loading the deliberately broken
        // policy, scanning /proc, waiting, or spawning the planner child.
        assert!(error.contains("window_ms"), "{error}");
        assert!(error.contains("60000"), "{error}");
        assert!(!error.contains("config"), "{error}");
    }
}

#[test]
fn actual_mcp_live_tools_refuse_incomplete_signature_models() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let root = std::env::temp_dir().join(format!(
        "pt-mcp-incomplete-signatures-{}",
        uuid::Uuid::new_v4()
    ));
    for (label, relative) in [
        ("disabled", "patterns/disabled.json"),
        ("learned", "patterns/learned.json"),
        ("custom", "patterns/custom.json"),
        ("user", "signatures.json"),
    ] {
        let config = root.join(label).join("config");
        let data = root.join(label).join("data");
        std::fs::create_dir_all(config.join("patterns")).unwrap();
        let broken_path = config.join(relative);
        let broken = b"{incomplete-signature-model";
        std::fs::write(&broken_path, broken).unwrap();
        let requests = [
            ("pt_signatures", serde_json::json!({"user_only": true})),
            ("pt_scan", serde_json::json!({"min_age": 0, "window_ms": 0})),
            (
                "pt_explain",
                serde_json::json!({"pid": std::process::id(), "window_ms": 0}),
            ),
            (
                "pt_plan",
                serde_json::json!({
                    "pids": [std::process::id()], "min_age": 0, "min_score": 0,
                    "window_ms": 0, "timeout_secs": 10,
                }),
            ),
        ];
        let input: String = requests
            .iter()
            .enumerate()
            .map(|(index, (tool, arguments))| {
                format!(
                    "{}\n",
                    serde_json::json!({
                        "jsonrpc": "2.0", "id": index, "method": "tools/call",
                        "params": {"name": tool, "arguments": arguments},
                    })
                )
            })
            .collect();
        let output = cargo_bin_cmd!("pt-core")
            .arg("--config")
            .arg(&config)
            .arg("mcp")
            .env_remove("PT_CONFIG_DIR")
            .env_remove("PT_SKIP_GLOBAL_LOCK")
            .env("PROCESS_TRIAGE_DATA", &data)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .write_stdin(input)
            .timeout(std::time::Duration::from_secs(30))
            .output()
            .expect("run actual MCP model-loading refusals");
        assert!(output.status.success(), "{label}: {output:?}");
        let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(responses.len(), requests.len(), "{label}: {responses:?}");
        for (index, ((tool, _), response)) in requests.iter().zip(&responses).enumerate() {
            assert_eq!(response["id"], index, "{label}: {response}");
            assert!(response["error"].is_null(), "{label}: {response}");
            assert_eq!(
                response["result"]["isError"], true,
                "{label}: {tool} returned a result from an incomplete model: {response}"
            );
            let message = response["result"]["content"][0]["text"]
                .as_str()
                .expect("model error text");
            assert!(
                message.contains(relative),
                "{label}: {tool} must identify the broken model input: {message}"
            );
        }
        assert_eq!(std::fs::read(&broken_path).unwrap(), broken);
        if let Ok(sessions) = std::fs::read_dir(data.join("sessions")) {
            for session in sessions {
                assert!(
                    !session.unwrap().path().join("decision/plan.json").exists(),
                    "{label}: incomplete model produced an actionable saved plan"
                );
            }
        }
    }
}

#[test]
fn actual_mcp_signature_catalog_includes_imported_learned_and_disabled_patterns() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use pt_core::supervision::pattern_persistence::{
        ConflictResolution, DisabledPatterns, PatternLibrary, PatternSource, PersistedPattern,
        PersistedSchema,
    };
    use pt_core::supervision::signature::{SignatureSchema, SupervisorSignature};
    use pt_core::supervision::SupervisorCategory;

    let root =
        std::env::temp_dir().join(format!("pt-mcp-signature-catalog-{}", uuid::Uuid::new_v4()));
    let config = root.join("config");
    let data = root.join("data");
    let signature = |name| {
        SupervisorSignature::new(name, SupervisorCategory::Other)
            .with_process_patterns(vec!["^pt-mcp-catalog-fixture$"])
    };
    let mut incoming = PersistedSchema::new();
    incoming.patterns.push(PersistedPattern::new(
        signature("mcp-imported"),
        PatternSource::Custom,
    ));
    let mut library = PatternLibrary::new(&config);
    library
        .import(incoming, ConflictResolution::ReplaceWithImported)
        .unwrap();
    library.add_learned(signature("mcp-learned")).unwrap();
    library.save().unwrap();
    let mut users = SignatureSchema::new();
    users.add(signature("mcp-explicit-user"));
    pt_core::signature_cli::save_user_signatures(&config, &users).unwrap();
    let unchanged_inputs = [
        "signatures.json",
        "patterns/learned.json",
        "patterns/custom.json",
    ]
    .map(|relative| (relative, std::fs::read(config.join(relative)).unwrap()));
    let call = || {
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "pt_signatures", "arguments": {"user_only": true}},
        });
        let output = cargo_bin_cmd!("pt-core")
            .arg("--config")
            .arg(&config)
            .arg("mcp")
            .env_remove("PT_CONFIG_DIR")
            .env("PROCESS_TRIAGE_DATA", &data)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .write_stdin(format!("{request}\n"))
            .timeout(std::time::Duration::from_secs(15))
            .output()
            .expect("inspect imported pattern catalog through actual MCP server");
        assert!(output.status.success(), "{output:?}");
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(response["error"].is_null(), "{response}");
        assert_eq!(response["result"]["isError"], false, "{response}");
        serde_json::from_str::<serde_json::Value>(
            response["result"]["content"][0]["text"].as_str().unwrap(),
        )
        .unwrap()
    };
    let first = call();
    assert_eq!(first["count"], 3, "{first}");
    for (name, source, provenance, lifecycle) in [
        (
            "mcp-imported",
            "custom",
            "imported",
            serde_json::json!("new"),
        ),
        (
            "mcp-learned",
            "learned",
            "learned",
            serde_json::json!("new"),
        ),
        (
            "mcp-explicit-user",
            "user",
            "custom",
            serde_json::Value::Null,
        ),
    ] {
        let entry = first["signatures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}: {first}"));
        assert_eq!(entry["source"], source, "{entry}");
        assert_eq!(entry["provenance"], provenance, "{entry}");
        assert_eq!(entry["lifecycle"], lifecycle, "{entry}");
        assert_eq!(entry["active"], true, "{entry}");
        assert_eq!(entry["disabled"], false, "{entry}");
    }

    let mut disabled = DisabledPatterns::default();
    disabled.disable("mcp-imported", Some("fixture review"));
    pt_core::signature_cli::save_disabled_patterns(&config, &disabled).unwrap();
    let second = call();
    assert_eq!(second["count"], 3, "{second}");
    for entry in second["signatures"].as_array().unwrap() {
        let disabled = entry["name"] == "mcp-imported";
        assert_eq!(entry["disabled"], disabled, "{entry}");
        assert_eq!(entry["active"], !disabled, "{entry}");
    }
    for (relative, original) in unchanged_inputs {
        assert_eq!(std::fs::read(config.join(relative)).unwrap(), original);
    }
}

#[cfg(unix)]
#[test]
fn actual_mcp_recorded_explanation_preserves_the_plan_after_exit_and_config_changes() {
    use assert_cmd::cargo::cargo_bin_cmd;

    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let root =
        std::env::temp_dir().join(format!("pt-mcp-recorded-explain-{}", uuid::Uuid::new_v4()));
    let config = root.join("config");
    let data = root.join("data");
    std::fs::create_dir_all(&config).unwrap();
    // Observe only this fixture's owned child, including on root-owned build
    // workers. This test never applies the generated plan.
    let mut policy = pt_core::config::Policy::default();
    policy.guardrails.builtin_protection = false;
    policy.guardrails.protected_users.clear();
    policy.guardrails.protected_groups.clear();
    policy.guardrails.protected_patterns.clear();
    policy.guardrails.protected_categories.clear();
    std::fs::write(
        config.join("policy.json"),
        serde_json::to_vec(&policy).unwrap(),
    )
    .unwrap();
    let target = OwnedChild(
        std::process::Command::new("sleep")
            .arg("61")
            .spawn()
            .unwrap(),
    );
    let pid = target.0.id();
    eprintln!(
        "retained MCP recorded-explanation evidence: {}",
        root.display()
    );
    let call = |label: &str, tool: &str, arguments: serde_json::Value| {
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        });
        std::fs::write(
            root.join(format!("{label}.request.json")),
            request.to_string(),
        )
        .unwrap();
        let output = cargo_bin_cmd!("pt-core")
            .arg("--config")
            .arg(&config)
            .arg("mcp")
            .env_remove("PT_CONFIG_DIR")
            .env_remove("PT_SKIP_GLOBAL_LOCK")
            .env("PROCESS_TRIAGE_DATA", &data)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .write_stdin(format!("{request}\n"))
            .timeout(std::time::Duration::from_secs(45))
            .output()
            .expect("run actual MCP server and CLI worker");
        std::fs::write(root.join(format!("{label}.stdout")), &output.stdout).unwrap();
        std::fs::write(root.join(format!("{label}.stderr")), &output.stderr).unwrap();
        assert!(output.status.success(), "{label}: {output:?}");
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(response["id"], 1);
        assert!(response["error"].is_null(), "{label}: {response}");
        response["result"].clone()
    };
    let planned = call(
        "plan",
        "pt_plan",
        serde_json::json!({
            "pids": [pid], "min_age": 0, "min_score": 0,
            "window_ms": 25, "timeout_secs": 30,
        }),
    );
    assert_eq!(planned["isError"], false, "{planned}");
    let plan: serde_json::Value =
        serde_json::from_str(planned["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(plan["view"], "brief");
    assert_eq!(plan["artifact"], "decision/plan.json");
    assert!(serde_json::to_vec(&planned).unwrap().len() <= 65536);
    assert!(serde_json::from_value::<pt_core::plan::Plan>(plan.clone()).is_err());
    let brief_candidate = plan["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["pid"] == pid)
        .expect("owned process in recorded plan");
    let session = plan["session_id"].as_str().unwrap();
    let start_id = brief_candidate["start_id"].as_str().unwrap();
    let plan_path = data
        .join("sessions")
        .join(session)
        .join("decision/plan.json");
    let original_plan = std::fs::read(&plan_path).unwrap();
    let saved: serde_json::Value = serde_json::from_slice(&original_plan).unwrap();
    let candidate = saved["candidates"]
        .as_array()
        .unwrap()
        .iter()
        .find(|candidate| candidate["pid"] == pid && candidate["start_id"] == start_id)
        .unwrap();
    assert_eq!(candidate["uid"], brief_candidate["uid"]);
    assert_eq!(
        candidate["recommended_action"],
        brief_candidate["recommended_action"]
    );
    drop(target);
    // Neither a dead target nor an unreadable current signature catalog changes
    // the recorded explanation. A fallback to the live evaluator would fail.
    std::fs::create_dir_all(config.join("patterns")).unwrap();
    std::fs::write(config.join("patterns/disabled.json"), b"{invalid-disabled").unwrap();
    let result = call(
        "recorded",
        "pt_explain",
        serde_json::json!({
            "session": session, "pid": pid, "start_id": start_id,
            "include": ["evidence", "ledger", "bayes_factors"], "timeout_secs": 10,
        }),
    );
    assert_eq!(result["isError"], false, "{result}");
    let explained: serde_json::Value =
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(explained["command"], "agent explain");
    assert_eq!(explained["mode"], "recorded");
    assert_eq!(explained["session_id"], session);
    assert_eq!(explained["source"]["artifact"], "decision/plan.json");
    assert_eq!(explained["source"]["observed_at"], plan["generated_at"]);
    assert_eq!(explained["activity_window_ms"], 25);
    assert_eq!(explained["explanations"].as_array().unwrap().len(), 1);
    let actual = &explained["explanations"][0];
    for (field, expected) in candidate.as_object().unwrap() {
        assert_eq!(&actual[field], expected, "recorded {field} changed");
    }
    assert_eq!(actual["ledger_status"], "recorded");
    assert_eq!(
        actual["learned_prior"],
        candidate["inference"]["learned_prior"]
    );
    assert_eq!(
        actual["bayes_factors"],
        candidate["evidence_ledger"]["bayes_factors"]
    );
    assert_eq!(std::fs::read(&plan_path).unwrap(), original_plan);

    // Current priors may also be unusable; PID-only recorded lookup still uses
    // the exact saved evidence rather than reconstructing today's model.
    std::fs::write(config.join("priors.json"), b"{invalid-current-priors").unwrap();
    let by_pid = call(
        "recorded_by_pid",
        "pt_explain",
        serde_json::json!({"session": session, "pid": pid}),
    );
    assert_eq!(by_pid["isError"], false, "{by_pid}");
    let by_pid: serde_json::Value =
        serde_json::from_str(by_pid["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        by_pid["explanations"][0]["posterior"],
        candidate["posterior"]
    );
    assert_eq!(by_pid["explanations"][0]["start_id"], start_id);
    assert!(by_pid["explanations"][0].get("evidence_ledger").is_none());
    for (label, arguments, expected_error) in [
        (
            "missing_pid",
            serde_json::json!({"session": session, "pid": u32::MAX}),
            "not found in recorded session",
        ),
        (
            "wrong_birth",
            serde_json::json!({
                "session": session, "pid": pid,
                "start_id": format!("different-boot:1:{pid}"),
            }),
            "does not match the recorded session",
        ),
        (
            "missing_session",
            serde_json::json!({"session": pt_common::SessionId::new().0, "pid": pid}),
            "agent explain failed",
        ),
    ] {
        let refused = call(label, "pt_explain", arguments);
        assert_eq!(refused["isError"], true, "{label}: {refused}");
        assert!(
            refused["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected_error),
            "{label}: {refused}"
        );
    }
    assert_eq!(std::fs::read(&plan_path).unwrap(), original_plan);
}

#[test]
fn actual_mcp_explain_validates_session_identity_and_modes_before_loading_config() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let root = tempfile::tempdir().unwrap();
    let config = root.path().join("config");
    let data = root.path().join("data");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(config.join("policy.json"), b"{invalid-policy").unwrap();
    let session = pt_common::SessionId::new().0;
    let invalid = [
        (serde_json::json!({"pid": 0}), "pid"),
        (serde_json::json!({"pid": -1}), "pid"),
        (serde_json::json!({"pid": 4_294_967_296_u64}), "pid"),
        (serde_json::json!({"pid": "42"}), "pid"),
        (serde_json::json!({"pid": null}), "pid"),
        (
            serde_json::json!({"pid": 42, "comm": "sleep"}),
            "mutually exclusive",
        ),
        (serde_json::json!({"comm": ""}), "comm"),
        (
            serde_json::json!({"pid": 42, "session": "../elsewhere"}),
            "session",
        ),
        (serde_json::json!({"session": session}), "requires pid"),
        (
            serde_json::json!({"session": session, "pid": 42, "comm": "sleep"}),
            "cannot be combined",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "window_ms": 0}),
            "cannot be combined",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "start_id": "bad"}),
            "start_id",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "start_id": "boot:1:43"}),
            "requested pid",
        ),
        (
            serde_json::json!({"pid": 42, "start_id": "boot:1:42"}),
            "requires session",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "include": []}),
            "include",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "include": ["unknown"]}),
            "include",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "include": ["ledger", "ledger"]}),
            "duplicate",
        ),
        (
            serde_json::json!({"pid": 42, "include": ["ledger"]}),
            "requires session",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "timeout_secs": 0}),
            "timeout_secs",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "timeout_secs": 601}),
            "timeout_secs",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "timeout_secs": "10"}),
            "timeout_secs",
        ),
        (
            serde_json::json!({"pid": 42, "timeout_secs": 10}),
            "requires session",
        ),
        (
            serde_json::json!({"session": session, "pid": 42, "live": true}),
            "unknown pt_explain argument",
        ),
    ];
    let input: String = invalid
        .iter()
        .enumerate()
        .map(|(index, (arguments, _))| {
            format!(
                "{}\n",
                serde_json::json!({
                    "jsonrpc": "2.0", "id": index, "method": "tools/call",
                    "params": {"name": "pt_explain", "arguments": arguments},
                })
            )
        })
        .collect();
    let output = cargo_bin_cmd!("pt-core")
        .arg("--config")
        .arg(&config)
        .arg("mcp")
        .env_remove("PT_CONFIG_DIR")
        .env_remove("PT_SKIP_GLOBAL_LOCK")
        .env("PROCESS_TRIAGE_DATA", &data)
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .write_stdin(input)
        .timeout(std::time::Duration::from_secs(10))
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(responses.len(), invalid.len());
    for ((_, expected_error), response) in invalid.iter().zip(responses) {
        assert_eq!(response["result"]["isError"], true, "{response}");
        assert!(
            response["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains(expected_error),
            "{response}"
        );
    }
    assert!(
        !data.join("sessions").exists(),
        "validation must not create a session"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn actual_mcp_plan_deadline_releases_the_server_for_the_next_request() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let root = std::env::temp_dir().join(format!("pt-mcp-deadline-{}", uuid::Uuid::new_v4()));
    let config = root.join("config");
    std::fs::create_dir_all(&config).unwrap();
    std::fs::write(
        config.join("policy.json"),
        serde_json::to_vec(&pt_core::config::Policy::default()).unwrap(),
    )
    .unwrap();
    // The real planner samples the complete census even when no process passes
    // this age floor. Its 30-second sampling window must not hold the MCP server
    // beyond the caller's one-second total deadline.
    let plan = serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "pt_plan", "arguments": {
            "min_age": u64::MAX, "window_ms": 30_000, "timeout_secs": 1,
        }},
    });
    let ping = serde_json::json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});
    let started = std::time::Instant::now();
    let output = cargo_bin_cmd!("pt-core")
        .arg("--config")
        .arg(&config)
        .arg("mcp")
        .env_remove("PT_CONFIG_DIR")
        .env_remove("PT_SKIP_GLOBAL_LOCK")
        .env("PROCESS_TRIAGE_DATA", root.join("data"))
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .write_stdin(format!("{plan}\n{ping}\n"))
        .timeout(std::time::Duration::from_secs(15))
        .output()
        .expect("run actual MCP server with a bounded planner");
    assert!(started.elapsed() < std::time::Duration::from_secs(15));
    assert!(output.status.success(), "{output:?}");
    let responses: Vec<serde_json::Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[0]["id"], 1);
    assert_eq!(responses[0]["result"]["isError"], true, "{}", responses[0]);
    assert!(responses[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("timed out"));
    assert_eq!(responses[1]["id"], 2);
    assert_eq!(responses[1]["result"], serde_json::json!({}));
}

#[test]
fn actual_mcp_plan_child_uses_the_servers_explicit_config() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    let root = std::env::temp_dir().join(format!("pt-mcp-config-{}", uuid::Uuid::new_v4()));
    let valid = root.join("valid config");
    let invalid = root.join("invalid config");
    std::fs::create_dir_all(&valid).expect("create retained valid config");
    std::fs::create_dir_all(&invalid).expect("create retained invalid config");
    std::fs::write(
        valid.join("policy.json"),
        serde_json::to_vec_pretty(&pt_core::config::Policy::default()).expect("serialize policy"),
    )
    .expect("write valid policy");
    std::fs::write(invalid.join("policy.json"), b"{").expect("write malformed policy");
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 73,
        "method": "tools/call",
        "params": {
            "name": "pt_plan",
            "arguments": {"min_age": u64::MAX, "detail":"full", "max_response_bytes":8388608}
        }
    });
    std::fs::write(root.join("request.json"), request.to_string()).expect("retain request");
    let mut steps = std::fs::File::create(root.join("steps.jsonl")).expect("retain steps");
    eprintln!("retained MCP config evidence: {}", root.display());

    for (label, explicit, fallback, expected_error) in [
        ("explicit_valid", Some(&valid), &invalid, false),
        ("fallback_invalid", None, &invalid, true),
        ("explicit_invalid", Some(&invalid), &valid, true),
    ] {
        let data = root.join(format!("data-{label}"));
        let mut command = cargo_bin_cmd!("pt-core");
        command
            .timeout(std::time::Duration::from_secs(120))
            .env_remove("PT_CONFIG_DIR")
            .env_remove("PT_SKIP_GLOBAL_LOCK")
            .env("PROCESS_TRIAGE_CONFIG", fallback)
            .env("PROCESS_TRIAGE_DATA", &data)
            .env("PROCESS_TRIAGE_RETENTION", "off");
        if let Some(dir) = explicit {
            command.arg("--config").arg(dir);
        }
        let started = std::time::Instant::now();
        let output = command
            .arg("mcp")
            .write_stdin(format!("{request}\n"))
            .output()
            .expect("execute actual MCP server and planner child");
        std::fs::write(root.join(format!("{label}.stdout")), &output.stdout)
            .expect("retain MCP stdout");
        std::fs::write(root.join(format!("{label}.stderr")), &output.stderr)
            .expect("retain MCP stderr");
        writeln!(
            steps,
            "{}",
            serde_json::json!({
                "step": label,
                "command": "pt-core mcp",
                "explicit_config": explicit,
                "fallback_config": fallback,
                "exit_code": output.status.code(),
                "elapsed_ms": started.elapsed().as_millis(),
                "stdout_sha256": hex::encode(Sha256::digest(&output.stdout)),
                "stderr_sha256": hex::encode(Sha256::digest(&output.stderr))
            })
        )
        .expect("retain MCP step receipt");
        assert!(output.status.success(), "MCP server failed: {output:?}");
        let response: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("actual JSON-RPC response");
        assert_eq!(response["id"], 73);
        assert!(response["error"].is_null(), "{response}");
        assert_eq!(response["result"]["isError"], expected_error, "{response}");
        let content = response["result"]["content"][0]["text"]
            .as_str()
            .expect("planner result text");
        if expected_error {
            assert!(content.contains("failed to load config"), "{content}");
        } else {
            let plan: serde_json::Value = serde_json::from_str(content).expect("real plan JSON");
            let executable: pt_core::plan::Plan =
                serde_json::from_value(plan.clone()).expect("real executable Plan");
            assert!(executable.actions.is_empty(), "{plan}");
            assert_eq!(plan["candidates"].as_array().expect("candidates").len(), 0);
            let saved: serde_json::Value = serde_json::from_slice(
                &std::fs::read(
                    data.join("sessions")
                        .join(&executable.session_id)
                        .join("decision/plan.json"),
                )
                .expect("actual MCP child saved Plan"),
            )
            .expect("saved plan JSON");
            assert_eq!(saved, plan, "MCP returns the genuine persisted Plan");
        }
    }
}

#[test]
fn actual_mcp_plan_validates_scope_and_goal_before_loading_config() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let root = tempfile::tempdir().expect("isolated MCP validation root");
    let config = root.path().join("config");
    let data = root.path().join("data");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(config.join("policy.json"), b"{").unwrap();
    let session = pt_common::SessionId::new();
    let invalid = [
        (
            serde_json::json!({"fields":["unknown"]}),
            "unknown plan field",
        ),
        (
            serde_json::json!({"detail":"full","fields":["agent_activity"]}),
            "fields",
        ),
        (
            serde_json::json!({"max_response_bytes":4095}),
            "max_response_bytes",
        ),
        (serde_json::json!({"pids": []}), "pids"),
        (serde_json::json!({"pids": [42, 42]}), "pids"),
        (serde_json::json!({"goal": "free port 0"}), "goal"),
        (serde_json::json!({"min_score": 1.2}), "min_score"),
        (serde_json::json!({"deep": "true"}), "deep"),
        (
            serde_json::json!({"probe_budget_ms": 60_001}),
            "probe_budget_ms",
        ),
        (
            serde_json::json!({"since": session.0, "since_time": "2h"}),
            "mutually exclusive",
        ),
        (
            serde_json::json!({"prediction_fields": ["memory"]}),
            "include_predictions",
        ),
        (
            serde_json::json!({"robot": false}),
            "unknown pt_plan argument",
        ),
        (
            serde_json::json!({"session": session.0}),
            "unknown pt_plan argument",
        ),
        (serde_json::json!({"yes": true}), "unknown pt_plan argument"),
    ];
    let mut requests = vec![serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {},
    })];
    for (arguments, _) in &invalid {
        requests.push(serde_json::json!({
            "jsonrpc": "2.0", "id": requests.len() + 1, "method": "tools/call",
            "params": {"name": "pt_plan", "arguments": arguments},
        }));
    }
    let input = requests
        .iter()
        .map(|request| format!("{request}\n"))
        .collect::<String>();
    let output = cargo_bin_cmd!("pt-core")
        .arg("--config")
        .arg(&config)
        .arg("mcp")
        .env("PROCESS_TRIAGE_DATA", &data)
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .write_stdin(input)
        .timeout(std::time::Duration::from_secs(30))
        .output()
        .expect("execute actual MCP argument validation");
    assert!(output.status.success(), "{output:?}");
    let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(responses.len(), requests.len());
    let definitions = responses[0]["result"]["tools"].as_array().unwrap();
    let definition = definitions
        .iter()
        .find(|tool| tool["name"] == "pt_plan")
        .unwrap();
    let properties = &definition["inputSchema"]["properties"];
    for field in [
        "detail",
        "fields",
        "max_response_bytes",
        "goal",
        "pids",
        "max_candidates",
        "since",
        "since_time",
        "include_predictions",
        "prediction_fields",
    ] {
        assert!(!properties[field].is_null(), "{field}");
    }
    assert_eq!(properties["pids"]["minItems"], 1);
    assert_eq!(properties["pids"]["uniqueItems"], true);
    assert_eq!(properties["min_score"]["maximum"], 1.0);
    assert_eq!(definition["inputSchema"]["additionalProperties"], false);
    for (response, (_, expected)) in responses.iter().skip(1).zip(&invalid) {
        assert!(response["error"].is_null(), "{response}");
        assert_eq!(response["result"]["isError"], true, "{response}");
        let message = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("failed to load config"), "{message}");
    }
    assert!(
        !data.join("sessions").exists(),
        "invalid scope must not start a planner"
    );
}

#[test]
fn actual_mcp_plan_preserves_goals_scope_predictions_comparisons_and_robot_mode() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let root = std::env::temp_dir().join(format!("pt-mcp-goals-{}", uuid::Uuid::new_v4()));
    let config = root.join("config");
    let data = root.join("data");
    std::fs::create_dir_all(&config).expect("create retained MCP config");
    std::fs::write(
        config.join("policy.json"),
        serde_json::to_vec_pretty(&pt_core::config::Policy::default()).unwrap(),
    )
    .unwrap();
    let run = |label: &str, mut arguments: serde_json::Value, robot: bool| {
        arguments["detail"] = serde_json::json!("full");
        arguments["max_response_bytes"] = serde_json::json!(8 * 1024 * 1024);
        let request = serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "pt_plan", "arguments": arguments},
        });
        std::fs::write(
            root.join(format!("{label}.request.json")),
            request.to_string(),
        )
        .unwrap();
        let mut command = cargo_bin_cmd!("pt-core");
        command
            .arg("--config")
            .arg(&config)
            .env_remove("PT_CONFIG_DIR")
            .env_remove("PT_SKIP_GLOBAL_LOCK")
            .env("PROCESS_TRIAGE_DATA", &data)
            .env("PROCESS_TRIAGE_RETENTION", "off")
            .timeout(std::time::Duration::from_secs(120));
        if robot {
            command.arg("--robot");
        }
        let output = command
            .arg("mcp")
            .write_stdin(format!("{request}\n"))
            .output()
            .expect("execute MCP server and actual planner child");
        std::fs::write(root.join(format!("{label}.stdout")), &output.stdout).unwrap();
        std::fs::write(root.join(format!("{label}.stderr")), &output.stderr).unwrap();
        assert!(output.status.success(), "{label}: {output:?}");
        let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(response["error"].is_null(), "{label}: {response}");
        assert_eq!(response["result"]["isError"], false, "{label}: {response}");
        let plan: serde_json::Value =
            serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let executable: pt_core::plan::Plan = serde_json::from_value(plan.clone()).unwrap();
        assert!(executable.actions.is_empty(), "{label}: {plan}");
        assert!(
            plan["candidates"].as_array().unwrap().is_empty(),
            "{label}: {plan}"
        );
        assert_eq!(plan["args"]["pids"], serde_json::json!([u32::MAX]));
        assert_eq!(plan["args"]["robot"], robot);
        assert_eq!(plan["args"]["yes"], false);
        let saved: serde_json::Value = serde_json::from_slice(
            &std::fs::read(
                data.join("sessions")
                    .join(&executable.session_id)
                    .join("decision/plan.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            saved, plan,
            "MCP must return the complete actual saved plan"
        );
        plan
    };
    eprintln!("retained MCP goal evidence: {}", root.display());

    // An impossible PID selection cannot expand into unrelated live candidates.
    let baseline = run(
        "baseline",
        serde_json::json!({
            "goal": "free 1MB RAM",
            "pids": [u32::MAX],
            "min_score": 0.0,
            "min_age": 0,
            "max_candidates": 3,
            "window_ms": 0,
            "include_predictions": true,
            "prediction_fields": ["memory", "diagnostics"],
        }),
        false,
    );
    assert_eq!(baseline["args"]["goal"], "free 1MB RAM");
    assert_eq!(baseline["args"]["min_posterior"], 0.0);
    assert_eq!(baseline["args"]["max_candidates"], 3);
    assert_eq!(baseline["args"]["include_predictions"], true);
    assert_eq!(baseline["args"]["prediction_fields"], "memory,diagnostics");
    assert_eq!(baseline["summary"]["goal_achievable"], false);
    let baseline_id = baseline["session_id"].as_str().unwrap();
    let baseline_path = data
        .join("sessions")
        .join(baseline_id)
        .join("decision/plan.json");
    let original = std::fs::read(&baseline_path).unwrap();
    // This boundary admits the first snapshot and excludes the second one.
    let cutoff = chrono::Utc::now().to_rfc3339();

    let comparison = run(
        "pressure-comparison",
        serde_json::json!({
            "goal": "relieve",
            "pids": [u32::MAX],
            "since": baseline_id,
            "window_ms": 0,
        }),
        true,
    );
    assert_eq!(comparison["args"]["goal"], "relieve");
    assert_eq!(comparison["args"]["since"], baseline_id);
    assert_eq!(
        comparison["differential"]["baseline"]["session_id"],
        baseline_id
    );
    assert_ne!(comparison["session_id"], baseline["session_id"]);

    let disk_path = root.join("Build AND $(touch must-not-run); Cache");
    std::fs::create_dir(&disk_path).unwrap();
    let disk_goal = format!("free-disk 1MB on {}", serde_json::json!(disk_path));
    let timed = run(
        "disk-time-comparison",
        serde_json::json!({
            "goal": disk_goal,
            "pids": [u32::MAX],
            "since_time": cutoff,
            "window_ms": 0,
        }),
        true,
    );
    assert_eq!(timed["args"]["goal"], disk_goal);
    assert_eq!(timed["args"]["since_time"], cutoff);
    assert_eq!(timed["differential"]["baseline"]["session_id"], baseline_id);
    assert_ne!(timed["session_id"], baseline["session_id"]);
    assert_eq!(
        std::fs::read(&baseline_path).unwrap(),
        original,
        "comparison requests must never overwrite their baseline"
    );
}

/// Age filters control candidate rows, not observations of an agent's workers.
/// Exercise the real MCP protocol with a headless agent and its owned busy child.
#[cfg(target_os = "linux")]
#[test]
fn actual_mcp_agent_activity_includes_young_children_before_candidate_filters() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use std::io::BufRead;
    use std::os::unix::process::CommandExt;

    struct OwnedAgent(std::process::Child);
    impl Drop for OwnedAgent {
        fn drop(&mut self) {
            // setsid below creates a dedicated session/process group. Only this
            // test's agent and its descendants are signaled, then reaped.
            unsafe {
                libc::kill(-(self.0.id() as i32), libc::SIGKILL);
            }
            let _ = self.0.wait();
        }
    }

    let mut command = std::process::Command::new("/bin/bash");
    command
        .arg0("codex")
        .args([
            "-c",
            "sh -c 'while :; do :; done' >/dev/null 2>&1 & worker=$!; printf '%s\\n' \"$worker\"; wait \"$worker\"",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null());
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                Err(std::io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut target = OwnedAgent(command.spawn().expect("spawn owned headless agent"));
    let agent_pid = target.0.id();
    let stdout = target.0.stdout.take().expect("worker readiness pipe");
    let mut ready = String::new();
    std::io::BufReader::new(stdout)
        .read_line(&mut ready)
        .expect("read worker PID");
    let worker_pid: u32 = ready.trim().parse().expect("owned worker PID");
    assert_ne!(worker_pid, agent_pid);

    let config = tempfile::tempdir().expect("MCP config");
    let data = tempfile::tempdir().expect("MCP data");
    let mut policy = pt_core::config::Policy::default();
    policy.guardrails.min_process_age_seconds = u64::MAX;
    // Make the planning counterfactual independent of host load and posterior
    // rounding: absent positive liveness, this policy prefers an intervention,
    // which the built-in agent guard must downgrade to review. No action runs.
    for row in [
        &mut policy.loss_matrix.useful,
        &mut policy.loss_matrix.useful_bad,
        &mut policy.loss_matrix.abandoned,
        &mut policy.loss_matrix.zombie,
    ] {
        row.keep = 1_000.0;
    }
    std::fs::write(
        config.path().join("policy.json"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let requests = [
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {
                "name": "pt_scan",
                "arguments": {"window_ms": 1000}
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {
                "name": "pt_explain",
                "arguments": {"pid": agent_pid, "window_ms": 1000}
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "pt_explain",
                "arguments": {"pid": agent_pid, "window_ms": 0}
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "pt_plan",
                "arguments": {
                    "pids": [agent_pid], "min_age": 0, "min_score": 0,
                    "detail": "full", "max_response_bytes": 8388608,
                    "window_ms": 1000
                }
            }
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 5, "method": "tools/call",
            "params": {
                "name": "pt_plan",
                "arguments": {
                    "pids": [agent_pid], "min_age": 0, "min_score": 0,
                    "detail": "full", "max_response_bytes": 8388608,
                    "window_ms": 0
                }
            }
        }),
    ];
    let input = requests
        .iter()
        .map(|request| format!("{request}\n"))
        .collect::<String>();
    let output = cargo_bin_cmd!("pt-core")
        .arg("--config")
        .arg(config.path())
        .arg("mcp")
        .env_remove("PT_CONFIG_DIR")
        .env_remove("PT_SKIP_GLOBAL_LOCK")
        .env("PROCESS_TRIAGE_DATA", data.path())
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .write_stdin(input)
        .timeout(std::time::Duration::from_secs(120))
        .output()
        .expect("run actual MCP agent activity requests");
    assert!(output.status.success(), "{output:?}");
    let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .expect("MCP stdout")
        .lines()
        .map(|line| serde_json::from_str(line).expect("MCP JSON response"))
        .collect();
    assert_eq!(responses.len(), requests.len(), "{responses:?}");
    let mut root_identity = None;
    for (index, response) in responses.iter().enumerate() {
        assert_eq!(response["id"], index + 1, "{response}");
        assert!(response["error"].is_null(), "{response}");
        assert_eq!(response["result"]["isError"], false, "{response}");
        let result: serde_json::Value =
            serde_json::from_str(response["result"]["content"][0]["text"].as_str().unwrap())
                .expect("tool result JSON");
        if index == 0 {
            assert_eq!(result["returned"], 0, "{result}");
            assert!(result["processes"].as_array().unwrap().is_empty());
            assert_eq!(
                result["agent_activity"]["input_processes"], result["total_processes"],
                "{result}"
            );
        } else if index < 3 {
            assert_eq!(result["pid"], agent_pid, "{result}");
            assert!(
                result.get("tty").expect("terminal fact").is_null(),
                "{result}"
            );
        }
        let report = &result["agent_activity"];
        let unit = report["units"]
            .as_array()
            .unwrap()
            .iter()
            .find(|unit| unit["root"]["pid"] == agent_pid)
            .expect("agent retained even when all candidate rows are filtered");
        assert_eq!(unit["kind"], "codex", "{unit}");
        assert!(unit["member_count"].as_u64().unwrap() >= 2, "{unit}");
        if let Some(expected) = &root_identity {
            assert_eq!(&unit["root"], expected, "{unit}");
        }
        root_identity = Some(unit["root"].clone());
        if index < 2 || index == 3 {
            assert_eq!(report["sampling_window_ms"], 1000, "{report}");
            assert_eq!(unit["activity"], "activity_observed", "{unit}");
            assert!(
                unit["composition"]["active_descendants"].as_u64().unwrap() >= 1,
                "the worker's measured activity must survive the age filter: {unit}"
            );
        } else {
            assert!(report["sampling_window_ms"].is_null(), "{report}");
            assert_eq!(unit["activity"], "unknown", "{unit}");
            assert_eq!(unit["coverage"]["active_members"], 0, "{unit}");
            assert!(unit["usage"]["cpu_cores"]["observed"].is_null(), "{unit}");
        }
        if index > 0 {
            let candidate = if index < 3 {
                &result
            } else {
                let candidates = result["candidates"]
                    .as_array()
                    .expect("real plan candidates");
                assert_eq!(candidates.len(), 1, "{result}");
                assert_eq!(candidates[0]["pid"], agent_pid, "{result}");
                &candidates[0]
            };
            let liveness = &candidate["agent_liveness"];
            if index == 1 || index == 3 {
                assert_eq!(liveness["live"], true, "{candidate}");
                assert_eq!(liveness["status"], "live", "{candidate}");
                assert!(
                    liveness["sources"]
                        .as_array()
                        .expect("liveness evidence sources")
                        .iter()
                        .any(|source| source == "descendant_activity"),
                    "a headless parent's liveness must use its child's measured work: {candidate}"
                );
            } else {
                assert!(liveness["live"].is_null(), "{candidate}");
                assert_eq!(liveness["status"], "unknown", "{candidate}");
            }
            if index == 3 {
                assert_eq!(candidate["recommended_action"], "keep", "{candidate}");
                assert!(
                    candidate["action_rationale"]
                        .as_str()
                        .unwrap()
                        .contains("progress"),
                    "the recommendation must explain the measured liveness: {candidate}"
                );
            } else if index == 4 {
                assert_eq!(candidate["recommended_action"], "review", "{candidate}");
            }
        }
    }
    assert!(
        target.0.try_wait().unwrap().is_none(),
        "MCP observations must not signal the agent"
    );
}

#[test]
fn actual_mcp_scan_and_explain_preserve_config_and_invoker_protection() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let root = std::env::temp_dir().join(format!("pt-mcp-evaluator-{}", uuid::Uuid::new_v4()));
    let valid = root.join("valid config");
    let invalid = root.join("invalid config");
    let invalid_pattern = root.join("invalid protection");
    let invalid_priors = root.join("invalid priors");
    for dir in [&valid, &invalid, &invalid_pattern, &invalid_priors] {
        std::fs::create_dir_all(dir).expect("create retained MCP config");
    }
    let mut policy = pt_core::config::Policy::default();
    // The scan must use this explicit policy, not defaults. No processes need to
    // be scored; explain still evaluates the requested caller below this floor.
    policy.guardrails.min_process_age_seconds = u64::MAX;
    std::fs::write(
        valid.join("policy.json"),
        serde_json::to_vec_pretty(&policy).expect("serialize valid policy"),
    )
    .expect("write valid policy");
    std::fs::write(invalid.join("policy.json"), b"{").expect("write malformed policy");
    policy.guardrails.protected_patterns[0].pattern = "[".to_string();
    std::fs::write(
        invalid_pattern.join("policy.json"),
        serde_json::to_vec_pretty(&policy).expect("serialize malformed protection rule"),
    )
    .expect("write invalid protection");
    std::fs::write(invalid_priors.join("priors.json"), b"{").expect("write malformed priors");

    let caller_pid = std::process::id();
    let requests = [
        serde_json::json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": {"name": "pt_scan", "arguments": {}}
        }),
        serde_json::json!({
            "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": {"name": "pt_explain", "arguments": {"pid": caller_pid}}
        }),
    ];
    let input = format!("{}\n{}\n", requests[0], requests[1]);
    std::fs::write(root.join("requests.jsonl"), &input).expect("retain MCP requests");
    eprintln!("retained MCP evaluator evidence: {}", root.display());

    for (label, explicit, fallback, expected_error) in [
        ("explicit_valid", Some(&valid), &invalid, false),
        ("fallback_valid", None, &valid, false),
        ("fallback_invalid", None, &invalid, true),
        ("explicit_invalid", Some(&invalid), &valid, true),
        ("invalid_protection", Some(&invalid_pattern), &valid, true),
        ("invalid_priors", Some(&invalid_priors), &valid, true),
    ] {
        let mut command = cargo_bin_cmd!("pt-core");
        command
            .timeout(std::time::Duration::from_secs(120))
            .env_remove("PT_CONFIG_DIR")
            .env_remove("PT_SKIP_GLOBAL_LOCK")
            .env("PROCESS_TRIAGE_CONFIG", fallback)
            .env("PROCESS_TRIAGE_DATA", root.join(format!("data-{label}")))
            .env("PROCESS_TRIAGE_RETENTION", "off");
        if let Some(dir) = explicit {
            command.arg("--config").arg(dir);
        }
        let output = command
            .arg("mcp")
            .write_stdin(input.clone())
            .output()
            .expect("execute actual MCP scan and explain");
        std::fs::write(root.join(format!("{label}.stdout")), &output.stdout)
            .expect("retain MCP stdout");
        std::fs::write(root.join(format!("{label}.stderr")), &output.stderr)
            .expect("retain MCP stderr");
        assert!(output.status.success(), "{label}: {output:?}");
        let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
            .expect("MCP stdout is UTF-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("actual JSON-RPC response"))
            .collect();
        assert_eq!(responses.len(), 2, "{label}: {responses:?}");
        for (index, response) in responses.iter().enumerate() {
            assert_eq!(response["id"], index + 1, "{label}: {response}");
            assert!(response["error"].is_null(), "{label}: {response}");
            assert_eq!(
                response["result"]["isError"], expected_error,
                "{label}: {response}"
            );
            let text = response["result"]["content"][0]["text"]
                .as_str()
                .expect("tool response text");
            if expected_error {
                assert!(
                    text.starts_with("failed to load config:")
                        || text.starts_with("failed to load protection rules:"),
                    "{label}: {text}"
                );
                continue;
            }
            let result: serde_json::Value = serde_json::from_str(text).expect("tool result JSON");
            if index == 0 {
                assert_eq!(result["min_age_seconds"], u64::MAX, "{label}: {result}");
                assert!(result["total_processes"].as_u64().unwrap() > 0);
                assert_eq!(result["returned"], 0);
                assert!(result["processes"].as_array().unwrap().is_empty());
            } else {
                assert_eq!(result["pid"], caller_pid, "{label}: {result}");
                assert_eq!(
                    result["protected"]["rule"], "builtin.invoker_chain",
                    "{label}: the actual MCP server must protect its caller: {result}"
                );
                assert!(result["posterior"].is_object(), "{label}: {result}");
                assert_eq!(result["window_ms"], 500, "{label}: {result}");
                let activity = &result["activity"];
                assert_eq!(activity["pid"], caller_pid, "{label}: {result}");
                assert_eq!(
                    activity["start_id"], result["start_id"],
                    "{label}: {result}"
                );
                assert_eq!(activity["uid"], result["uid"], "{label}: {result}");
                assert_eq!(activity["requested_window_ms"], 500, "{label}: {result}");
                assert_eq!(
                    result["cpu_pct"], activity["cpu_percent"],
                    "{label}: {result}"
                );
                assert_eq!(
                    result["io_activity"], activity["io_active"],
                    "{label}: {result}"
                );
                assert!(
                    result["cpu_lifetime_pct"].as_f64().is_some(),
                    "{label}: {result}"
                );
                if result["cpu_pct"].is_null() {
                    assert!(activity["cpu_error"].is_string(), "{label}: {result}");
                }
            }
        }
    }
}

/// Deep scanning must enrich the canonical snapshot instead of replacing age,
/// CPU and terminal facts with zeroes. Exercise the actual stdin/stdout protocol
/// with a positive policy age floor and an owned, CPU-active terminal process.
#[cfg(target_os = "linux")]
#[test]
fn actual_mcp_deep_scan_preserves_live_snapshot_and_default_age_candidates() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    struct OwnedChild(std::process::Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let mut master = -1;
    let mut slave = -1;
    // SAFETY: openpty initializes both output descriptors and null inputs request
    // default terminal settings; each successful descriptor is owned below.
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
        )
    };
    assert_eq!(opened, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: these are distinct descriptors returned by the successful openpty.
    let master = unsafe { OwnedFd::from_raw_fd(master) };
    let slave = unsafe { OwnedFd::from_raw_fd(slave) };
    for descriptor in [&master, &slave] {
        // SAFETY: fcntl changes only close-on-exec for this fixture's live FDs.
        assert_ne!(
            unsafe { libc::fcntl(descriptor.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) },
            -1,
            "terminal close-on-exec"
        );
    }
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("owned listener");
    let port = listener.local_addr().unwrap().port();
    let socket: OwnedFd = listener.into();
    let mut command = std::process::Command::new("bash");
    command
        .args([
            "-c",
            "deadline=$((SECONDS+300)); while (( SECONDS < deadline )); do :; done",
        ])
        .stdin(Stdio::from(slave))
        // No output is written: the open listener supplies real deep evidence.
        .stdout(Stdio::from(socket))
        .stderr(Stdio::null());
    // SAFETY: only async-signal-safe syscalls run in this child before exec. Its
    // stdin is the owned PTY slave and becomes its controlling terminal.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1
                || libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0) == -1
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = OwnedChild(command.spawn().expect("spawn owned terminal process"));
    drop(command);
    let pid = child.0.id();
    let deadline = Instant::now() + Duration::from_secs(15);
    let baseline = loop {
        let scan = pt_core::collect::quick_scan(&pt_core::collect::QuickScanOptions {
            pids: vec![pid],
            ..Default::default()
        })
        .expect("observe owned process");
        if let Some(process) = scan.processes.into_iter().find(|process| {
            process.pid.0 == pid
                && process.elapsed.as_secs() >= 1
                && process.cpu_percent > 0.0
                && process.has_tty()
        }) {
            break process;
        }
        assert!(
            Instant::now() < deadline,
            "owned process never became an aged CPU-active TTY fixture"
        );
        std::thread::sleep(Duration::from_millis(100));
    };

    let root = std::env::temp_dir().join(format!("pt-mcp-deep-{}", uuid::Uuid::new_v4()));
    let config = root.join("config");
    std::fs::create_dir_all(&config).expect("create retained MCP config");
    eprintln!("retained MCP deep-scan evidence: {}", root.display());
    let mut policy = pt_core::config::Policy::default();
    policy.guardrails.min_process_age_seconds = 1;
    policy.guardrails.builtin_protection = false;
    policy.guardrails.protected_users.clear();
    policy.guardrails.protected_categories.clear();
    policy.guardrails.never_kill_ppid.clear();
    // Keep the owned child first in the bounded scan response on busy CI hosts,
    // and limit deep probes to it. The full snapshot is still used for protection.
    policy.guardrails.never_kill_pid = pt_core::collect::quick_scan(&Default::default())
        .expect("fixture population")
        .processes
        .into_iter()
        .filter(|process| process.pid.0 != pid)
        .map(|process| process.pid.0)
        .collect();
    std::fs::write(
        config.join("policy.json"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .expect("write policy");
    std::fs::write(
        root.join("baseline.json"),
        serde_json::to_vec_pretty(&baseline).unwrap(),
    )
    .expect("retain observed baseline");

    // This regression isolates preservation of quick-snapshot facts. Sampled
    // activity has separate protocol coverage and must not replace this baseline.
    let requests = [
        serde_json::json!({"window_ms": 0}),
        serde_json::json!({"deep": true, "window_ms": 0}),
        serde_json::json!({"deep": true, "probe_budget_ms": 0, "window_ms": 0}),
        serde_json::json!({"deep": true, "min_age": u64::MAX, "window_ms": 0}),
        // The same long-lived server must still handle requests after either
        // disabled collection or a worker that exhausted its optional budget.
        serde_json::json!({"window_ms": 0}),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, arguments)| {
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": index + 1,
            "method": "tools/call",
            "params": {"name": "pt_scan", "arguments": arguments},
        })
        .to_string()
            + "\n"
    })
    .collect::<String>();
    let output = cargo_bin_cmd!("pt-core")
        .arg("--config")
        .arg(&config)
        .arg("mcp")
        .env("PROCESS_TRIAGE_DATA", root.join("data"))
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .write_stdin(requests)
        .timeout(Duration::from_secs(120))
        .output()
        .expect("run actual MCP deep scan");
    std::fs::write(root.join("stdout.jsonl"), &output.stdout).expect("retain MCP stdout");
    std::fs::write(root.join("stderr.txt"), &output.stderr).expect("retain MCP stderr");
    assert!(output.status.success(), "{output:?}");
    let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .expect("MCP stdout")
        .lines()
        .map(|line| serde_json::from_str(line).expect("JSON-RPC response"))
        .collect();
    assert_eq!(responses.len(), 5, "{responses:?}");
    for (index, response) in responses.iter().enumerate() {
        assert_eq!(response["id"], index + 1);
        assert!(response["error"].is_null(), "{response}");
        assert_eq!(response["result"]["isError"], false, "{response}");
        let result: serde_json::Value = serde_json::from_str(
            response["result"]["content"][0]["text"]
                .as_str()
                .expect("scan JSON text"),
        )
        .expect("scan JSON");
        let processes = result["processes"].as_array().expect("processes");
        assert_eq!(result["returned"], processes.len(), "{result}");
        assert_eq!(result["window_ms"], 0, "{result}");
        if index == 3 {
            assert_eq!(result["min_age_seconds"], u64::MAX);
            assert!(processes.is_empty());
            assert_eq!(result["deep_scan"]["status"], "no_eligible_processes");
            assert_eq!(result["deep_scan"]["requested_processes"], 0);
            continue;
        }
        assert_eq!(result["min_age_seconds"], 1, "policy default must be used");
        let process = processes
            .iter()
            .find(|process| process["pid"].as_u64() == Some(u64::from(pid)))
            .unwrap_or_else(|| {
                panic!("scan {index} lost the owned age-eligible process: {result}")
            });
        assert!(process["elapsed_sec"].as_u64().unwrap() >= 1, "{process}");
        assert!(process["cpu_pct"].as_f64().unwrap() > 0.0, "{process}");
        assert_eq!(process["cpu_pct"], process["cpu_lifetime_pct"], "{process}");
        assert!(process["activity"].is_null(), "{process}");
        assert!(process["io_activity"].is_null(), "{process}");
        assert!(process["rss_bytes"].as_u64().unwrap() > 0, "{process}");
        assert_eq!(process["start_id"], baseline.start_id.0);
        assert_eq!(process["start_time_unix"], baseline.start_time_unix);
        assert_eq!(process["tty"].as_str(), baseline.tty.as_deref());
        assert!(process["protected"].is_null(), "{process}");
        if matches!(index, 0 | 2 | 4) {
            assert!(process["deep_evidence"].is_null());
            if index == 2 {
                assert_eq!(result["deep_scan"]["status"], "disabled_by_budget");
                assert_eq!(result["deep_scan"]["budget_ms"], 0);
                assert_eq!(result["deep_scan"]["matched_processes"], 0);
                assert!(result["deep_scan"]["requested_processes"].as_u64().unwrap() > 0);
            } else {
                assert_eq!(result["deep_scan"]["status"], "not_requested");
            }
        } else {
            assert_eq!(result["deep_scan"]["budget_ms"], 3_000);
            assert_eq!(result["deep_scan"]["collection"]["budget_ms"], 3_000);
            assert!(result["deep_scan"]["collection"]["complete"].is_boolean());
            assert!(result["deep_scan"]["collection"]["timed_out"].is_boolean());
            if result["deep_scan"]["collection"]["timed_out"] == true {
                assert_eq!(result["deep_scan"]["status"], "timed_out");
            }
            let deep = &process["deep_evidence"];
            assert_eq!(deep["start_id"], baseline.start_id.0);
            assert_eq!(deep["has_network_sockets"], true, "{deep}");
            assert!(
                deep["network"]["listening_ports"]
                    .as_array()
                    .expect("observed listeners")
                    .iter()
                    .any(|listener| listener["port"].as_u64() == Some(u64::from(port))),
                "{deep}"
            );
            assert!(
                deep["io_activity"].is_null(),
                "single counters cannot prove current activity"
            );
            assert!(result["deep_scan"]["matched_processes"].as_u64().unwrap() > 0);
        }
    }
    assert!(child.0.try_wait().expect("fixture status").is_none());
}

fn call_actual_mcp_label(
    config: &std::path::Path,
    data: &std::path::Path,
    fallback: &std::path::Path,
    arguments: serde_json::Value,
) -> serde_json::Value {
    use assert_cmd::cargo::cargo_bin_cmd;

    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 81,
        "method": "tools/call",
        "params": {"name": "pt_label", "arguments": arguments},
    });
    let output = cargo_bin_cmd!("pt-core")
        .env_remove("PT_CONFIG_DIR")
        .env_remove("PT_SKIP_GLOBAL_LOCK")
        .env("PROCESS_TRIAGE_CONFIG", fallback)
        .env("PROCESS_TRIAGE_DATA", data)
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .arg("--config")
        .arg(config)
        .arg("mcp")
        .write_stdin(format!("{request}\n"))
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("run actual MCP label");
    assert!(output.status.success(), "{output:?}");
    let response: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("MCP JSON-RPC response");
    assert_eq!(response["id"], 81);
    assert!(response["error"].is_null(), "{response}");
    response["result"].clone()
}

#[test]
fn actual_mcp_labels_require_confirmation_and_use_the_servers_store() {
    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let fallback = tempfile::tempdir().unwrap();
    // The server's explicit configuration must also govern its isolated worker.
    std::fs::write(fallback.path().join("priors.json"), b"{malformed").unwrap();
    let marker = data.path().join("must-not-execute");
    let command = format!("node /srv/reviewed.js; touch {}", marker.display());
    let arguments = serde_json::json!({
        "cmd": command,
        "comm": "node",
        "verdict": "spare",
    });
    let denied = call_actual_mcp_label(
        config.path(),
        data.path(),
        fallback.path(),
        arguments.clone(),
    );
    assert_eq!(denied["isError"], true, "{denied}");
    assert!(denied["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("confirmed_by_user"));
    assert!(!config.path().join("decisions.json").exists());
    assert!(!data.path().join("shadow").exists());

    let mut confirmed = arguments;
    confirmed["confirmed_by_user"] = serde_json::json!(true);
    let result = call_actual_mcp_label(config.path(), data.path(), fallback.path(), confirmed);
    assert_eq!(result["isError"], false, "{result}");
    let label: serde_json::Value =
        serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(label["command"], "agent label");
    assert_eq!(label["verdict"], "spare");
    assert!(label["pid"].is_null());
    assert!(label["session_id"].is_null());
    assert!(label["start_id"].is_null());
    assert!(label["uid"].is_null());
    assert_eq!(
        label["store"],
        serde_json::json!(config.path().join("decisions.json"))
    );
    assert_eq!(label["learned_prior"]["spare"], 1);
    assert_eq!(label["shadow_label"]["recorded"], false);
    assert!(!data.path().join("shadow").exists());
    assert!(!fallback.path().join("decisions.json").exists());
    assert!(!marker.exists(), "command text must never be executed");

    let store = pt_core::decision::decision_store::DecisionStore::load(config.path()).unwrap();
    let prior = store
        .learned_prior("node", &command, &pt_core::config::Priors::default())
        .expect("MCP verdict persisted in the CLI learning store");
    assert_eq!(prior.kill, 0);
    assert_eq!(prior.spare, 1);
    assert_eq!(prior.specificity, "exact");
}

#[test]
fn actual_mcp_label_keeps_private_arguments_out_of_human_debug_logs() {
    use assert_cmd::cargo::cargo_bin_cmd;

    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let private_command = "MCP_PRIVATE_COMMAND_CANARY";
    let private_comm = "MCP_PRIVATE_COMM_CANARY";
    let command = format!("node /srv/{private_command}.js --token={private_command}");
    let request = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 82,
        "method": "tools/call",
        "params": {
            "name": "pt_label",
            "arguments": {
                "cmd": command,
                "comm": private_comm,
                "verdict": "spare",
                "confirmed_by_user": true,
            },
        },
    });
    // Summary output selects the plain human log formatter. Its fields do not
    // pass through the JSONL redactor, so arguments must be withheld at source.
    let output = cargo_bin_cmd!("pt-core")
        .env_remove("PT_CONFIG_DIR")
        .env_remove("PT_SKIP_GLOBAL_LOCK")
        .env_remove("RUST_LOG")
        .env("PROCESS_TRIAGE_CONFIG", config.path())
        .env("PROCESS_TRIAGE_DATA", data.path())
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .arg("--config")
        .arg(config.path())
        .args(["--format", "summary", "-v", "mcp"])
        .write_stdin(format!("{request}\n"))
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .expect("run actual MCP label with human debug logging");
    assert!(output.status.success(), "{output:?}");
    let response: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(response["id"], 82);
    assert!(response["error"].is_null(), "{response}");
    assert_eq!(response["result"]["isError"], false, "{response}");
    let store = pt_core::decision::decision_store::DecisionStore::load(config.path()).unwrap();
    let prior = store
        .learned_prior(private_comm, &command, &pt_core::config::Priors::default())
        .expect("private arguments still reach the durable learning worker");
    assert_eq!(prior.spare, 1);

    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    let execution_log = stderr
        .lines()
        .find(|line| line.contains("running tool"))
        .expect("exercise the worker's debug log, not a disabled logging path");
    assert!(execution_log.contains("DEBUG"), "{stderr}");
    assert!(!execution_log.trim_start().starts_with('{'), "{stderr}");
    for canary in [private_command, private_comm] {
        assert!(
            !stderr.contains(canary),
            "private label text reached stderr"
        );
    }
}

#[cfg(unix)]
#[test]
fn actual_mcp_label_deadline_cancels_a_waiting_writer_and_keeps_server_responsive() {
    use assert_cmd::cargo::cargo_bin_cmd;
    use std::os::unix::io::AsRawFd;
    use std::time::{Duration, Instant};

    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let fallback = tempfile::tempdir().unwrap();
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(config.path().join("decisions.json.lock"))
        .unwrap();
    // SAFETY: this test owns the descriptor, and closing it releases the lock.
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let command = "node /srv/blocked-feedback.js";
    let arguments = serde_json::json!({
        "cmd": command, "verdict": "spare", "confirmed_by_user": true, "timeout_secs": 1,
    });
    let label = serde_json::json!({
        "jsonrpc": "2.0", "id": 91, "method": "tools/call",
        "params": {"name": "pt_label", "arguments": arguments},
    });
    let ping = serde_json::json!({"jsonrpc": "2.0", "id": 92, "method": "ping"});
    let started = Instant::now();
    let output = cargo_bin_cmd!("pt-core")
        .env_remove("PT_CONFIG_DIR")
        .env("PT_SKIP_GLOBAL_LOCK", "1")
        .env("PT_OUTPUT_FORMAT", "invalid-inherited-format")
        .env("PROCESS_TRIAGE_CONFIG", fallback.path())
        .env("PROCESS_TRIAGE_DATA", data.path())
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .arg("--config")
        .arg(config.path())
        .args(["--format", "json", "mcp"])
        .write_stdin(format!("{label}\n{ping}\n"))
        .timeout(Duration::from_secs(15))
        .output()
        .expect("run MCP while the learning store is locked");
    assert!(output.status.success(), "{output:?}");
    assert!(started.elapsed() < Duration::from_secs(10));
    let responses: Vec<serde_json::Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(responses.len(), 2, "{responses:?}");
    assert_eq!(responses[0]["id"], 91);
    assert_eq!(responses[0]["result"]["isError"], true, "{responses:?}");
    let error = responses[0]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(error.contains("timed out"), "{error}");
    assert!(error.contains("before retrying"), "{error}");
    assert_eq!(responses[1]["id"], 92);
    assert_eq!(responses[1]["result"], serde_json::json!({}));
    assert!(responses[1]["error"].is_null());
    assert!(!config.path().join("decisions.json").exists());
    assert!(!data.path().join("shadow").exists());
    drop(lock);

    // Only now is retry known safe for this command-only fixture. The cancelled
    // writer must not wake after unlocking and silently add a second verdict.
    let mut retry = arguments;
    retry["timeout_secs"] = serde_json::json!(10);
    let result = call_actual_mcp_label(config.path(), data.path(), fallback.path(), retry);
    assert_eq!(result["isError"], false, "{result}");
    let store = pt_core::decision::decision_store::DecisionStore::load(config.path()).unwrap();
    let prior = store
        .learned_prior("node", command, &pt_core::config::Priors::default())
        .unwrap();
    assert_eq!(prior.kill, 0);
    assert_eq!(prior.spare, 1);
    assert!(!fallback.path().join("decisions.json").exists());
}

#[cfg(unix)]
#[test]
fn actual_mcp_live_labels_preserve_processes_and_record_shadow_identity() {
    use pt_telemetry::shadow::{EventType, Observation};

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let fallback = tempfile::tempdir().unwrap();
    let mut target = ChildGuard(
        std::process::Command::new("sleep")
            .arg("631")
            .spawn()
            .unwrap(),
    );
    let pid = target.0.id();
    let mut identity = None;
    for verdict in ["kill", "spare"] {
        let result = call_actual_mcp_label(
            config.path(),
            data.path(),
            fallback.path(),
            serde_json::json!({
                "pid": pid,
                "verdict": verdict,
                "confirmed_by_user": true,
            }),
        );
        assert_eq!(result["isError"], false, "{result}");
        let label: serde_json::Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(label["command"], "agent label");
        assert_eq!(label["verdict"], verdict);
        assert_eq!(label["pid"], pid);
        assert!(label["session_id"].is_null());
        let start_id = label["start_id"].as_str().unwrap();
        assert!(pt_common::StartId::parse(start_id).is_some());
        assert_eq!(start_id.rsplit(':').next().unwrap(), pid.to_string());
        assert!(label["uid"].as_u64().is_some());
        assert!(label["recorded_source"].is_null());
        assert_eq!(label["shadow_label"]["recorded"], true);
        let observed = label["shadow_label"]["identity_hash"]
            .as_str()
            .unwrap()
            .to_string();
        if let Some(expected) = &identity {
            assert_eq!(expected, &observed);
        }
        identity = Some(observed);
        assert!(
            target.0.try_wait().unwrap().is_none(),
            "labels never signal targets"
        );
    }
    assert!(!fallback.path().join("decisions.json").exists());
    let mut observations = Vec::<Observation>::new();
    let hot = data.path().join(format!("shadow/hot/pid_{pid}"));
    for entry in std::fs::read_dir(hot).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("json") {
            let batch: Vec<Observation> =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            observations.extend(batch);
        }
    }
    observations.sort_by_key(|observation| observation.timestamp);
    assert_eq!(observations.len(), 2);
    for (observation, verdict) in observations.iter().zip(["kill", "spare"]) {
        assert_eq!(observation.pid, pid);
        assert_eq!(Some(&observation.identity_hash), identity.as_ref());
        assert_eq!(observation.events.len(), 1);
        assert_eq!(observation.events[0].event_type, EventType::HumanVerdict);
        let details: serde_json::Value =
            serde_json::from_str(observation.events[0].details.as_deref().unwrap()).unwrap();
        assert_eq!(details["verdict"], verdict);
        assert_eq!(observation.belief.recommendation, "human_verdict");
    }
    let calibration = pt_core::calibrate::validation::ValidationEngine::from_shadow_observations(
        &observations,
        0.5,
    );
    assert!(
        calibration.records().is_empty(),
        "labels cannot invent predictions"
    );

    let failed_config = tempfile::tempdir().unwrap();
    let failed_data = tempfile::tempdir().unwrap();
    std::fs::write(failed_data.path().join("shadow"), "preserve this file").unwrap();
    let failed = call_actual_mcp_label(
        failed_config.path(),
        failed_data.path(),
        fallback.path(),
        serde_json::json!({
            "pid": pid,
            "verdict": "kill",
            "confirmed_by_user": true,
        }),
    );
    assert_eq!(failed["isError"], true, "{failed}");
    assert!(failed["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("learned prior unchanged"));
    assert!(!failed_config.path().join("decisions.json").exists());
    assert_eq!(
        std::fs::read_to_string(failed_data.path().join("shadow")).unwrap(),
        "preserve this file"
    );
    assert!(target.0.try_wait().unwrap().is_none());
}

#[cfg(unix)]
#[test]
fn actual_mcp_recorded_labels_calibrate_an_exited_process() {
    use assert_cmd::cargo::cargo_bin_cmd;

    struct ChildGuard(std::process::Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    let config = tempfile::tempdir().unwrap();
    let data = tempfile::tempdir().unwrap();
    let fallback = tempfile::tempdir().unwrap();
    let mut policy = pt_core::config::Policy::default();
    policy.guardrails.builtin_protection = false;
    policy.guardrails.protected_users.clear();
    std::fs::write(
        config.path().join("policy.json"),
        serde_json::to_vec_pretty(&policy).unwrap(),
    )
    .unwrap();
    let mut target = ChildGuard(
        std::process::Command::new("sleep")
            .arg("673")
            .spawn()
            .unwrap(),
    );
    let pid = target.0.id();
    let output = cargo_bin_cmd!("pt-core")
        .env_remove("PT_CONFIG_DIR")
        .env("PROCESS_TRIAGE_CONFIG", config.path())
        .env("PROCESS_TRIAGE_DATA", data.path())
        .env("PROCESS_TRIAGE_RETENTION", "off")
        .args([
            "--shadow",
            "--format",
            "json",
            "agent",
            "plan",
            "--pids",
            &pid.to_string(),
            "--min-age",
            "0",
            "--min-posterior",
            "0",
            "--window-ms",
            "0",
        ])
        .timeout(std::time::Duration::from_secs(60))
        .output()
        .unwrap();
    assert!(matches!(output.status.code(), Some(0 | 1)), "{output:?}");
    let plan: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(plan["summary"]["shadow_observations_recorded"], 1);
    let session = plan["session_id"].as_str().unwrap();
    target.0.kill().unwrap();
    target.0.wait().unwrap();

    let arguments = serde_json::json!({
        "pid": pid, "session": session, "verdict": "spare", "confirmed_by_user": true,
    });
    for _ in 0..2 {
        let result = call_actual_mcp_label(
            config.path(),
            data.path(),
            fallback.path(),
            arguments.clone(),
        );
        assert_eq!(result["isError"], false, "{result}");
        let label: serde_json::Value =
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            label["shadow_label"]["reason"],
            "explicit_session_process_verdict"
        );
        assert_eq!(label["command"], "agent label");
        assert_eq!(label["pid"], pid);
        assert_eq!(label["session_id"], session);
        assert_eq!(label["start_id"], plan["candidates"][0]["start_id"]);
        assert_eq!(label["uid"], label["recorded_source"]["uid"]);
        assert_eq!(label["recorded_source"]["session_id"], session);
        assert_eq!(
            label["recorded_source"]["start_id"],
            plan["candidates"][0]["start_id"]
        );
        assert_eq!(label["shadow_label"]["recorded"], true);
        assert!(label["learned_prior"]["spare"].as_u64().unwrap() > 0);
    }
    assert!(!fallback.path().join("decisions.json").exists());
    let output = cargo_bin_cmd!("pt-core")
        .env_remove("PT_CONFIG_DIR")
        .env("PROCESS_TRIAGE_CONFIG", config.path())
        .env("PROCESS_TRIAGE_DATA", data.path())
        .args(["--format", "json", "shadow", "report"])
        .timeout(std::time::Duration::from_secs(60))
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["resolved_predictions"], 1, "{report}");
    assert_eq!(report["negative_labels"], 1, "{report}");
    assert_eq!(report["positive_labels"], 0, "{report}");
    assert!(report["metrics"].is_null());
}
