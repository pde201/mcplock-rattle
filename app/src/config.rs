// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Policy configuration, bounded glob matching, and zero-dependency YAML subset parser.

use std::fs;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum LockMode {
    Tofu,
    Strict,
    Warn,
}

impl LockMode {
    pub fn from_str(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tofu" => Ok(LockMode::Tofu),
            "strict" => Ok(LockMode::Strict),
            "warn" => Ok(LockMode::Warn),
            other => Err(format!("invalid lock_mode '{}': expected tofu | strict | warn", other)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BudgetConfig {
    pub max_calls_per_session: u64,
    pub max_consecutive_same_tool: u64,
    pub max_response_bytes: u64,
}

impl BudgetConfig {
    pub fn default() -> Self {
        BudgetConfig {
            max_calls_per_session: 100,
            max_consecutive_same_tool: 8,
            max_response_bytes: 524_288,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ToolFilterConfig {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
}

impl ToolFilterConfig {
    pub fn default() -> Self {
        ToolFilterConfig {
            allow: vec!["*".to_string()],
            deny: vec!["delete_database".to_string(), "drop_table".to_string()],
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TaintConfig {
    pub enabled: bool,
    pub block_sinks_when_tainted: bool,
    pub untrusted_sources: Vec<String>,
    pub sensitive_sinks: Vec<String>,
}

impl TaintConfig {
    pub fn default() -> Self {
        TaintConfig {
            enabled: true,
            block_sinks_when_tainted: true,
            untrusted_sources: vec![
                "fetch_*".to_string(),
                "web_*".to_string(),
                "http_get*".to_string(),
                "browse_*".to_string(),
                "read_email*".to_string(),
                "search_web*".to_string(),
                "jira_*".to_string(),
                "slack_read*".to_string(),
                "rag_*".to_string(),
            ],
            sensitive_sinks: vec![
                "bash".to_string(),
                "exec*".to_string(),
                "shell*".to_string(),
                "run_command".to_string(),
                "send_email*".to_string(),
                "http_post*".to_string(),
                "http_put*".to_string(),
                "write_file".to_string(),
                "delete_*".to_string(),
                "db_write*".to_string(),
            ],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScannerConfig {
    pub scan_tool_descriptions: bool,
    pub scan_tool_responses: bool,
    pub block_prompt_injection: bool,
    pub block_secret_exfiltration: bool,
    pub redact_secrets_in_responses: bool,
}

impl ScannerConfig {
    pub fn default() -> Self {
        ScannerConfig {
            scan_tool_descriptions: true,
            scan_tool_responses: true,
            block_prompt_injection: true,
            block_secret_exfiltration: true,
            redact_secrets_in_responses: true,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub version: u64,
    pub lock_mode: LockMode,
    pub lockfile: String,
    pub audit_log: String,
    pub budgets: BudgetConfig,
    pub tools: ToolFilterConfig,
    pub taint: TaintConfig,
    pub scanners: ScannerConfig,
}

impl PolicyConfig {
    pub fn default() -> Self {
        PolicyConfig {
            version: 1,
            lock_mode: LockMode::Tofu,
            lockfile: "mcp-lock.json".to_string(),
            audit_log: "mcplock-audit.jsonl".to_string(),
            budgets: BudgetConfig::default(),
            tools: ToolFilterConfig::default(),
            taint: TaintConfig::default(),
            scanners: ScannerConfig::default(),
        }
    }

    pub fn load(path: &str) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read policy '{}': {}", path, e))?;
        Self::from_yaml(&raw)
    }

    pub fn from_yaml(raw: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut section = String::new();
        let mut list_key = String::new();

        for (lineno, orig_line) in raw.lines().enumerate() {
            let line = strip_yaml_comment(orig_line);
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start().len();

            if trimmed.starts_with("- ") {
                let item = unquote_yaml(trimmed[2..].trim());
                match (section.as_str(), list_key.as_str()) {
                    ("tools", "allow") => cfg.tools.allow.push(item),
                    ("tools", "deny") => cfg.tools.deny.push(item),
                    ("taint", "untrusted_sources") => cfg.taint.untrusted_sources.push(item),
                    ("taint", "sensitive_sinks") => cfg.taint.sensitive_sinks.push(item),
                    _ => {
                        return Err(format!(
                            "line {}: unexpected list item outside supported list key",
                            lineno + 1
                        ));
                    }
                }
                continue;
            }

            let colon = trimmed
                .find(':')
                .ok_or_else(|| format!("line {}: expected 'key: value' in YAML", lineno + 1))?;
            let key = trimmed[..colon].trim();
            let val = trimmed[colon + 1..].trim();

            if indent == 0 {
                list_key.clear();
                if val.is_empty() {
                    section = key.to_string();
                } else {
                    section.clear();
                    match key {
                        "version" => {
                            cfg.version = val
                                .parse::<u64>()
                                .map_err(|_| format!("line {}: invalid version '{}'", lineno + 1, val))?;
                        }
                        "lock_mode" => cfg.lock_mode = LockMode::from_str(&unquote_yaml(val))?,
                        "lockfile" => cfg.lockfile = unquote_yaml(val),
                        "audit_db" | "audit_log" => cfg.audit_log = unquote_yaml(val),
                        _ => {}
                    }
                }
            } else {
                match (section.as_str(), key) {
                    ("budgets", "max_calls_per_session") => {
                        cfg.budgets.max_calls_per_session = parse_u64_yaml(lineno, val)?;
                    }
                    ("budgets", "max_consecutive_same_tool") => {
                        cfg.budgets.max_consecutive_same_tool = parse_u64_yaml(lineno, val)?;
                    }
                    ("budgets", "max_response_bytes") => {
                        cfg.budgets.max_response_bytes = parse_u64_yaml(lineno, val)?;
                    }
                    ("tools", "allow") => {
                        cfg.tools.allow.clear();
                        if val.is_empty() {
                            list_key = "allow".to_string();
                        } else {
                            cfg.tools.allow = parse_inline_list(val);
                            list_key.clear();
                        }
                    }
                    ("tools", "deny") => {
                        cfg.tools.deny.clear();
                        if val.is_empty() {
                            list_key = "deny".to_string();
                        } else {
                            cfg.tools.deny = parse_inline_list(val);
                            list_key.clear();
                        }
                    }
                    ("taint", "enabled") => cfg.taint.enabled = parse_bool_yaml(lineno, val)?,
                    ("taint", "block_sinks_when_tainted") => {
                        cfg.taint.block_sinks_when_tainted = parse_bool_yaml(lineno, val)?;
                    }
                    ("taint", "untrusted_sources") => {
                        cfg.taint.untrusted_sources.clear();
                        if val.is_empty() {
                            list_key = "untrusted_sources".to_string();
                        } else {
                            cfg.taint.untrusted_sources = parse_inline_list(val);
                            list_key.clear();
                        }
                    }
                    ("taint", "sensitive_sinks") => {
                        cfg.taint.sensitive_sinks.clear();
                        if val.is_empty() {
                            list_key = "sensitive_sinks".to_string();
                        } else {
                            cfg.taint.sensitive_sinks = parse_inline_list(val);
                            list_key.clear();
                        }
                    }
                    ("scanners", "scan_tool_descriptions") => {
                        cfg.scanners.scan_tool_descriptions = parse_bool_yaml(lineno, val)?;
                    }
                    ("scanners", "scan_tool_responses") => {
                        cfg.scanners.scan_tool_responses = parse_bool_yaml(lineno, val)?;
                    }
                    ("scanners", "block_prompt_injection") => {
                        cfg.scanners.block_prompt_injection = parse_bool_yaml(lineno, val)?;
                    }
                    ("scanners", "block_secret_exfiltration") => {
                        cfg.scanners.block_secret_exfiltration = parse_bool_yaml(lineno, val)?;
                    }
                    ("scanners", "redact_secrets_in_responses") => {
                        cfg.scanners.redact_secrets_in_responses = parse_bool_yaml(lineno, val)?;
                    }
                    _ => {}
                }
            }
        }

        Ok(cfg)
    }

    pub fn compile_matchers(&self) -> CompiledMatchers {
        CompiledMatchers {
            allow: self.tools.allow.clone(),
            deny: self.tools.deny.clone(),
            untrusted_sources: self.taint.untrusted_sources.clone(),
            sensitive_sinks: self.taint.sensitive_sinks.clone(),
        }
    }
}

fn strip_yaml_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b == b'\'' && !in_double {
            in_single = !in_single;
        } else if b == b'"' && !in_single {
            in_double = !in_double;
        } else if b == b'#' && !in_single && !in_double {
            return &line[..i];
        }
    }
    line
}

fn unquote_yaml(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')))
    {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_inline_list(val: &str) -> Vec<String> {
    let inner = val.trim();
    let inner = if inner.starts_with('[') && inner.ends_with(']') && inner.len() >= 2 {
        &inner[1..inner.len() - 1]
    } else {
        inner
    };
    let mut out = Vec::new();
    for part in inner.split(',') {
        let item = unquote_yaml(part);
        if !item.is_empty() {
            out.push(item);
        }
    }
    out
}

fn parse_u64_yaml(lineno: usize, val: &str) -> Result<u64, String> {
    unquote_yaml(val)
        .parse::<u64>()
        .map_err(|_| format!("line {}: invalid integer '{}'", lineno + 1, val))
}

fn parse_bool_yaml(lineno: usize, val: &str) -> Result<bool, String> {
    match unquote_yaml(val).to_ascii_lowercase().as_str() {
        "true" | "yes" | "on" => Ok(true),
        "false" | "no" | "off" => Ok(false),
        other => Err(format!("line {}: invalid boolean '{}'", lineno + 1, other)),
    }
}

/// Pure, bounded glob matcher supporting `*` and `?` without backtracking blowup.
pub fn glob_match(pat: &str, text: &str) -> bool {
    let p = pat.as_bytes();
    let t = text.as_bytes();
    let mut pi = 0usize;
    let mut ti = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == b'?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

pub struct CompiledMatchers {
    pub allow: Vec<String>,
    pub deny: Vec<String>,
    pub untrusted_sources: Vec<String>,
    pub sensitive_sinks: Vec<String>,
}

fn any_matches(patterns: &[String], tool_name: &str) -> bool {
    for pat in patterns {
        if glob_match(pat.as_str(), tool_name) {
            return true;
        }
    }
    false
}

impl CompiledMatchers {
    pub fn is_tool_allowed(&self, tool_name: &str) -> bool {
        if any_matches(&self.deny, tool_name) {
            return false;
        }
        any_matches(&self.allow, tool_name)
    }

    pub fn is_untrusted_source(&self, tool_name: &str) -> bool {
        any_matches(&self.untrusted_sources, tool_name)
    }

    pub fn is_sensitive_sink(&self, tool_name: &str) -> bool {
        any_matches(&self.sensitive_sinks, tool_name)
    }
}

pub fn example_policy_yaml() -> &'static str {
    "# mcplock policy configuration (Rattle port)
# Run HTTP reverse proxy:
#   mcplock http --policy mcplock.yaml --upstream http://127.0.0.1:3000/mcp
# Or stdio JSON-RPC filter:
#   mcplock filter --policy mcplock.yaml

version: 1

lock_mode: tofu
lockfile: mcp-lock.json
audit_log: mcplock-audit.jsonl

budgets:
  max_calls_per_session: 100
  max_consecutive_same_tool: 8
  max_response_bytes: 524288

tools:
  allow: [\"*\"]
  deny:
    - \"delete_database\"
    - \"drop_table\"

taint:
  enabled: true
  block_sinks_when_tainted: true
  untrusted_sources:
    - \"fetch_*\"
    - \"web_*\"
    - \"http_get*\"
    - \"browse_*\"
    - \"read_email*\"
    - \"search_web*\"
    - \"jira_*\"
    - \"slack_read*\"
    - \"rag_*\"
  sensitive_sinks:
    - \"bash\"
    - \"exec*\"
    - \"shell*\"
    - \"run_command\"
    - \"send_email*\"
    - \"http_post*\"
    - \"http_put*\"
    - \"write_file\"
    - \"delete_*\"
    - \"db_write*\"

scanners:
  scan_tool_descriptions: true
  scan_tool_responses: true
  block_prompt_injection: true
  block_secret_exfiltration: true
  redact_secrets_in_responses: true
"
}
