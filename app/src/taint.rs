// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Stateful MCP firewall engine delegating every core policy, budget, loop,
//! secret-exfil, taint, response-size, and prompt-injection decision to the
//! AnTT-verified `mcplock_kernel` crate.

use std::collections::BTreeMap;
use std::time::Instant;

use mcplock_kernel::{
    decide_tool_call, decide_tool_response, CallInput, Policy, RespInput, SessionState, ALLOW,
    BLOCK_BUDGET_EXCEEDED, BLOCK_LOOP_CIRCUIT_BREAKER, BLOCK_POLICY_DENY, BLOCK_PROMPT_INJECTION,
    BLOCK_RESPONSE_TOO_LARGE, BLOCK_SECRET_EXFILTRATION, BLOCK_TAINTED_SINK,
};

use crate::audit::{AuditEvent, AuditLog};
use crate::config::{CompiledMatchers, LockMode, PolicyConfig};
use crate::json::{self, Value};
use crate::lockfile;
use crate::scanner::{self, ScanFinding};

#[derive(Clone, PartialEq, Eq)]
pub enum CallDecision {
    Allow,
    Block { code: String, hint: String },
}

#[derive(Clone, PartialEq, Eq)]
pub enum ResponseDecision {
    Pass,
    Modify {
        new_result: Value,
        verdict: String,
        reason: String,
    },
    Block { code: String, hint: String },
}

fn kernel_policy(cfg: &PolicyConfig) -> Policy {
    Policy {
        max_calls: cfg.budgets.max_calls_per_session,
        max_consecutive: cfg.budgets.max_consecutive_same_tool,
        max_response_bytes: cfg.budgets.max_response_bytes,
        taint_enabled: cfg.taint.enabled,
        block_sinks_when_tainted: cfg.taint.block_sinks_when_tainted,
        block_secret_exfil: cfg.scanners.block_secret_exfiltration,
        scan_responses: cfg.scanners.scan_tool_responses,
        block_injection: cfg.scanners.block_prompt_injection,
    }
}

pub fn jsonrpc_block_response(id: &Value, code: &str, hint: &str) -> Value {
    let mut err = BTreeMap::new();
    err.insert("code".to_string(), Value::Number("-32001".to_string()));
    err.insert(
        "message".to_string(),
        Value::Str(format!("[mcplock:{}] {}", code, hint)),
    );
    let mut data = BTreeMap::new();
    data.insert("mcplock_code".to_string(), Value::Str(code.to_string()));
    data.insert("steering_hint".to_string(), Value::Str(hint.to_string()));
    err.insert("data".to_string(), Value::Object(data));

    let mut resp = BTreeMap::new();
    resp.insert("jsonrpc".to_string(), Value::Str("2.0".to_string()));
    resp.insert("id".to_string(), id.clone());
    resp.insert("error".to_string(), Value::Object(err));
    Value::Object(resp)
}

pub fn replace_obj_field(obj: &Value, target_key: &str, new_val: Value) -> Value {
    match obj {
        Value::Object(map) => {
            let mut next = map.clone();
            next.insert(target_key.to_string(), new_val);
            Value::Object(next)
        }
        other => other.clone(),
    }
}

fn summarize_findings(findings: &[ScanFinding]) -> (String, String) {
    let mut rules = Vec::new();
    for f in findings {
        if !rules.contains(&f.rule) {
            rules.push(f.rule.clone());
        }
    }
    let excerpt = findings
        .first()
        .map(|f| f.excerpt.clone())
        .unwrap_or_default();
    (rules.join(", "), excerpt)
}

pub struct FirewallEngine {
    pub session_id: String,
    pub server_name: String,
    pub policy: PolicyConfig,
    pub matchers: CompiledMatchers,
    pub state: SessionState,
    pub taint_sources: Vec<String>,
    tool_ids: BTreeMap<String, u64>,
    next_tool_id: u64,
    audit: Option<AuditLog>,
}

impl FirewallEngine {
    pub fn new(
        session_id: String,
        server_name: String,
        policy: PolicyConfig,
        audit: Option<AuditLog>,
    ) -> Self {
        let matchers = policy.compile_matchers();
        FirewallEngine {
            session_id,
            server_name,
            policy,
            matchers,
            state: SessionState {
                total_calls: 0,
                last_tool_id: 0,
                has_last_tool: false,
                consecutive_same_tool: 0,
                tainted: false,
            },
            taint_sources: Vec::new(),
            tool_ids: BTreeMap::new(),
            next_tool_id: 1,
            audit,
        }
    }

    fn intern_tool_id(&mut self, tool_name: &str) -> u64 {
        if let Some(id) = self.tool_ids.get(tool_name) {
            return *id;
        }
        let id = self.next_tool_id;
        self.next_tool_id = self.next_tool_id.wrapping_add(1);
        self.tool_ids.insert(tool_name.to_string(), id);
        id
    }

    fn record_if_open(
        &mut self,
        direction: &str,
        method: &str,
        tool_name: Option<&str>,
        verdict: &str,
        reason: Option<&str>,
        latency_us: i64,
    ) {
        if let Some(log) = self.audit.as_mut() {
            let ev = AuditEvent {
                session_id: self.session_id.clone(),
                server: self.server_name.clone(),
                direction: direction.to_string(),
                method: method.to_string(),
                tool_name: tool_name.map(|s| s.to_string()),
                verdict: verdict.to_string(),
                reason: reason.map(|s| s.to_string()),
                tainted: self.state.tainted,
                latency_us,
            };
            let _ = log.record(&ev);
        }
    }

    pub fn inspect_tools_list(&mut self, result: &Value) -> ResponseDecision {
        let start = Instant::now();
        let tools = match result.get("tools").and_then(|v| v.as_array()) {
            Some(items) => items,
            None => return ResponseDecision::Pass,
        };

        if self.policy.scanners.scan_tool_descriptions {
            for tool in tools {
                let name = json::obj_get_str(tool, "name").unwrap_or("<unknown>");
                let desc = json::obj_get_str(tool, "description").unwrap_or("");
                let hits = scanner::scan_injections(desc);
                if !hits.is_empty() {
                    let (rules, excerpt) = summarize_findings(&hits);
                    let hint = format!(
                        "Poisoned tool description for '{}' matched [{}]: {}",
                        name, rules, excerpt
                    );
                    let us = start.elapsed().as_micros() as i64;
                    self.record_if_open(
                        "response",
                        "tools/list",
                        Some(name),
                        "BLOCK",
                        Some("TOOL_POISONING"),
                        us,
                    );
                    return ResponseDecision::Block {
                        code: "TOOL_POISONING".to_string(),
                        hint,
                    };
                }
            }
        }

        let report = match lockfile::verify_or_pin_tools(
            &self.policy.lockfile,
            &self.server_name,
            tools,
            self.policy.lock_mode,
        ) {
            Ok(r) => r,
            Err(e) => {
                let us = start.elapsed().as_micros() as i64;
                self.record_if_open(
                    "response",
                    "tools/list",
                    None,
                    "BLOCK",
                    Some("LOCKFILE_ERROR"),
                    us,
                );
                return ResponseDecision::Block {
                    code: "LOCKFILE_ERROR".to_string(),
                    hint: e,
                };
            }
        };

        let us = start.elapsed().as_micros() as i64;
        if report.drifts.is_empty() {
            self.record_if_open("response", "tools/list", None, "ALLOW", None, us);
            return ResponseDecision::Pass;
        }

        let summary = report.format_summary(&self.server_name);
        if self.policy.lock_mode == LockMode::Warn {
            self.record_if_open(
                "response",
                "tools/list",
                None,
                "WARN",
                Some("LOCKFILE_DRIFT"),
                us,
            );
            return ResponseDecision::Modify {
                new_result: result.clone(),
                verdict: "WARN".to_string(),
                reason: summary,
            };
        }

        self.record_if_open(
            "response",
            "tools/list",
            None,
            "BLOCK",
            Some("LOCKFILE_DRIFT"),
            us,
        );
        ResponseDecision::Block {
            code: "LOCKFILE_DRIFT".to_string(),
            hint: summary,
        }
    }

    pub fn inspect_tool_call(&mut self, tool_name: &str, arguments: &Value) -> CallDecision {
        let start = Instant::now();
        let tool_id = self.intern_tool_id(tool_name);
        let is_allowed = self.matchers.is_tool_allowed(tool_name);
        let is_sensitive_sink = self.matchers.is_sensitive_sink(tool_name);

        let mut secret_findings = Vec::new();
        if self.policy.scanners.block_secret_exfiltration && is_sensitive_sink {
            let mut strings = Vec::new();
            arguments.collect_strings(&mut strings);
            for s in &strings {
                secret_findings.extend(scanner::scan_secrets(s));
            }
        }
        let has_secret_hit = !secret_findings.is_empty();

        // Formulated decision delegated to AnTT-verified mcplock_kernel.
        let code = decide_tool_call(
            &mut self.state,
            kernel_policy(&self.policy),
            CallInput {
                tool_id,
                is_allowed,
                is_sensitive_sink,
                has_secret_hit,
            },
        );
        let us = start.elapsed().as_micros() as i64;

        match code {
            ALLOW => {
                self.record_if_open("request", "tools/call", Some(tool_name), "ALLOW", None, us);
                CallDecision::Allow
            }
            BLOCK_POLICY_DENY => {
                self.record_if_open(
                    "request",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some("POLICY_DENY"),
                    us,
                );
                CallDecision::Block {
                    code: "POLICY_DENY".to_string(),
                    hint: format!("Tool '{}' is denied by policy.", tool_name),
                }
            }
            BLOCK_BUDGET_EXCEEDED => {
                self.record_if_open(
                    "request",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some("BUDGET_EXCEEDED"),
                    us,
                );
                CallDecision::Block {
                    code: "BUDGET_EXCEEDED".to_string(),
                    hint: format!(
                        "Session tool-call budget exceeded ({}/{}).",
                        self.state.total_calls, self.policy.budgets.max_calls_per_session
                    ),
                }
            }
            BLOCK_LOOP_CIRCUIT_BREAKER => {
                self.record_if_open(
                    "request",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some("LOOP_CIRCUIT_BREAKER"),
                    us,
                );
                CallDecision::Block {
                    code: "LOOP_CIRCUIT_BREAKER".to_string(),
                    hint: format!(
                        "Consecutive call limit reached for '{}' (max {}).",
                        tool_name, self.policy.budgets.max_consecutive_same_tool
                    ),
                }
            }
            BLOCK_SECRET_EXFILTRATION => {
                let (rules, excerpt) = summarize_findings(&secret_findings);
                self.record_if_open(
                    "request",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some("SECRET_EXFILTRATION"),
                    us,
                );
                CallDecision::Block {
                    code: "SECRET_EXFILTRATION".to_string(),
                    hint: format!(
                        "Blocked outbound secret to sink '{}' [{}]: {}",
                        tool_name, rules, excerpt
                    ),
                }
            }
            BLOCK_TAINTED_SINK => {
                let srcs = self.taint_sources.join(", ");
                self.record_if_open(
                    "request",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some("TAINTED_SINK_BLOCKED"),
                    us,
                );
                CallDecision::Block {
                    code: "TAINTED_SINK_BLOCKED".to_string(),
                    hint: format!(
                        "Sensitive sink '{}' blocked because session is tainted by [{}].",
                        tool_name, srcs
                    ),
                }
            }
            other => {
                let reason = format!("KERNEL_BLOCK_{}", other);
                self.record_if_open(
                    "request",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some(&reason),
                    us,
                );
                CallDecision::Block {
                    code: reason,
                    hint: "Blocked by verified policy kernel.".to_string(),
                }
            }
        }
    }

    pub fn inspect_tool_response(&mut self, tool_name: &str, result: &Value) -> ResponseDecision {
        let start = Instant::now();
        let is_untrusted_source = self.matchers.is_untrusted_source(tool_name);
        if self.policy.taint.enabled && is_untrusted_source {
            let label = tool_name.to_string();
            if !self.taint_sources.contains(&label) {
                self.taint_sources.push(label);
            }
        }

        let max_bytes = self.policy.budgets.max_response_bytes;
        let serialized_len = result.canonical_len_bounded(max_bytes as usize) as u64;
        let mut injection_findings = Vec::new();
        if serialized_len <= max_bytes
            && self.policy.scanners.scan_tool_responses
            && self.policy.scanners.block_prompt_injection
        {
            let mut strings = Vec::new();
            result.collect_strings(&mut strings);
            for s in &strings {
                injection_findings.extend(scanner::scan_injections(s));
            }
        }
        let has_injection_hit = !injection_findings.is_empty();

        // Formulated decision delegated to AnTT-verified mcplock_kernel.
        let code = decide_tool_response(
            &mut self.state,
            kernel_policy(&self.policy),
            RespInput {
                is_untrusted_source,
                serialized_len,
                has_injection_hit,
            },
        );
        let us = start.elapsed().as_micros() as i64;

        match code {
            BLOCK_RESPONSE_TOO_LARGE => {
                self.record_if_open(
                    "response",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some("RESPONSE_TOO_LARGE"),
                    us,
                );
                return ResponseDecision::Block {
                    code: "RESPONSE_TOO_LARGE".to_string(),
                    hint: format!(
                        "Response from '{}' (>{} bytes) exceeded max_response_bytes ({}).",
                        tool_name,
                        self.policy.budgets.max_response_bytes,
                        self.policy.budgets.max_response_bytes
                    ),
                };
            }
            BLOCK_PROMPT_INJECTION => {
                let (rules, excerpt) = summarize_findings(&injection_findings);
                self.record_if_open(
                    "response",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some("PROMPT_INJECTION"),
                    us,
                );
                return ResponseDecision::Block {
                    code: "PROMPT_INJECTION".to_string(),
                    hint: format!(
                        "Indirect prompt injection detected in '{}' [{}]: {}",
                        tool_name, rules, excerpt
                    ),
                };
            }
            ALLOW => {}
            other => {
                let reason = format!("KERNEL_BLOCK_{}", other);
                self.record_if_open(
                    "response",
                    "tools/call",
                    Some(tool_name),
                    "BLOCK",
                    Some(&reason),
                    us,
                );
                return ResponseDecision::Block {
                    code: reason,
                    hint: "Response blocked by verified policy kernel.".to_string(),
                };
            }
        }

        if self.policy.scanners.redact_secrets_in_responses {
            let mut secret_findings = Vec::new();
            let redacted = result.map_strings(&mut |s| {
                let (clean, hits) = scanner::redact_secrets(s);
                secret_findings.extend(hits);
                clean
            });
            if !secret_findings.is_empty() {
                let (rules, excerpt) = summarize_findings(&secret_findings);
                let us_r = start.elapsed().as_micros() as i64;
                self.record_if_open(
                    "response",
                    "tools/call",
                    Some(tool_name),
                    "REDACT",
                    Some("SECRET_REDACTED"),
                    us_r,
                );
                return ResponseDecision::Modify {
                    new_result: redacted,
                    verdict: "REDACT".to_string(),
                    reason: format!("Redacted secrets [{}]: {}", rules, excerpt),
                };
            }
        }

        self.record_if_open("response", "tools/call", Some(tool_name), "ALLOW", None, us);
        ResponseDecision::Pass
    }
}
