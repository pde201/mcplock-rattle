// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency append-only JSONL forensic audit log (`mcplock-audit.jsonl`).
//!
//! Replaces SQLite (`rusqlite` / `bsqlite`) since Rattle has no SQLite library.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::json::{self, Value};

#[derive(Clone, PartialEq, Eq)]
pub struct AuditEvent {
    pub session_id: String,
    pub server: String,
    pub direction: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub verdict: String,
    pub reason: Option<String>,
    pub tainted: bool,
    pub latency_us: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub id: u64,
    pub ts: String,
    pub session_id: String,
    pub server: String,
    pub direction: String,
    pub method: String,
    pub tool_name: Option<String>,
    pub verdict: String,
    pub reason: Option<String>,
    pub tainted: bool,
    pub latency_us: i64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BlockCount {
    pub reason: String,
    pub count: u64,
}

#[derive(Clone)]
pub struct AuditStats {
    pub total_events: u64,
    pub allowed: u64,
    pub blocked: u64,
    pub redacted: u64,
    pub warned: u64,
    pub avg_latency_us: f64,
    pub top_blocks: Vec<BlockCount>,
}

/// Convert UNIX epoch seconds to ISO-8601/RFC-3339 UTC timestamp (Howard Hinnant algorithm).
pub fn format_epoch_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let day_secs = secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        y, m, d, hour, minute, second
    )
}

pub fn now_unix_ms() -> u128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_millis(),
        Err(_) => 0,
    }
}

pub fn now_rfc3339() -> String {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => format_epoch_rfc3339(d.as_secs()),
        Err(_) => "1970-01-01T00:00:00Z".to_string(),
    }
}

pub struct AuditLog {
    path: String,
    next_id: u64,
}

impl AuditLog {
    pub fn open(path: &str) -> Result<Self, String> {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            let s = parent.to_string_lossy();
            if !s.is_empty() && s != "." {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create audit dir: {}", e))?;
            }
        }
        let mut next_id = 1u64;
        if p.exists() {
            let raw = fs::read_to_string(path)
                .map_err(|e| format!("failed to read audit log '{}': {}", path, e))?;
            for line in raw.lines() {
                if !line.trim().is_empty() {
                    next_id += 1;
                }
            }
        }
        Ok(AuditLog {
            path: path.to_string(),
            next_id,
        })
    }

    pub fn record(&mut self, event: &AuditEvent) -> Result<(), String> {
        let id = self.next_id;
        self.next_id += 1;
        let ts = now_rfc3339();

        let mut map = BTreeMap::new();
        map.insert("id".to_string(), Value::Number(id.to_string()));
        map.insert("ts".to_string(), Value::Str(ts));
        map.insert("session_id".to_string(), Value::Str(event.session_id.clone()));
        map.insert("server".to_string(), Value::Str(event.server.clone()));
        map.insert("direction".to_string(), Value::Str(event.direction.clone()));
        map.insert("method".to_string(), Value::Str(event.method.clone()));
        map.insert(
            "tool_name".to_string(),
            match &event.tool_name {
                Some(t) => Value::Str(t.clone()),
                None => Value::Null,
            },
        );
        map.insert("verdict".to_string(), Value::Str(event.verdict.clone()));
        map.insert(
            "reason".to_string(),
            match &event.reason {
                Some(r) => Value::Str(r.clone()),
                None => Value::Null,
            },
        );
        map.insert("tainted".to_string(), Value::Bool(event.tainted));
        map.insert(
            "latency_us".to_string(),
            Value::Number(event.latency_us.to_string()),
        );

        let mut line = Value::Object(map).to_canonical();
        line.push('\n');

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("failed to open audit log '{}': {}", self.path, e))?;
        file.write_all(line.as_bytes())
            .map_err(|e| format!("failed to append audit event: {}", e))?;
        Ok(())
    }

    fn load_all(&self) -> Result<Vec<AuditRecord>, String> {
        if !Path::new(&self.path).exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.path)
            .map_err(|e| format!("failed to read audit log '{}': {}", self.path, e))?;
        let mut out = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(v) = json::parse(trimmed) else {
                continue;
            };
            out.push(AuditRecord {
                id: v.get("id").and_then(|x| x.as_u64()).unwrap_or(0),
                ts: json::obj_get_str(&v, "ts").unwrap_or("").to_string(),
                session_id: json::obj_get_str(&v, "session_id").unwrap_or("").to_string(),
                server: json::obj_get_str(&v, "server").unwrap_or("").to_string(),
                direction: json::obj_get_str(&v, "direction").unwrap_or("").to_string(),
                method: json::obj_get_str(&v, "method").unwrap_or("").to_string(),
                tool_name: json::obj_get_str(&v, "tool_name").map(|s| s.to_string()),
                verdict: json::obj_get_str(&v, "verdict").unwrap_or("").to_string(),
                reason: json::obj_get_str(&v, "reason").map(|s| s.to_string()),
                tainted: v.get("tainted").and_then(|x| x.as_bool()).unwrap_or(false),
                latency_us: v.get("latency_us").and_then(|x| x.as_i64()).unwrap_or(0),
            });
        }
        Ok(out)
    }

    pub fn recent(&self, limit: usize, only_blocked: bool) -> Result<Vec<AuditRecord>, String> {
        let all = self.load_all()?;
        let filtered: Vec<AuditRecord> = all
            .into_iter()
            .filter(|r| !only_blocked || r.verdict == "BLOCK")
            .collect();
        if filtered.len() <= limit {
            return Ok(filtered);
        }
        let start = filtered.len() - limit;
        Ok(filtered[start..].to_vec())
    }

    pub fn stats(&self) -> Result<AuditStats, String> {
        let all = self.load_all()?;
        let mut allowed = 0u64;
        let mut blocked = 0u64;
        let mut redacted = 0u64;
        let mut warned = 0u64;
        let mut latency_sum = 0i128;
        let mut reasons: BTreeMap<String, u64> = BTreeMap::new();

        for r in &all {
            latency_sum += r.latency_us as i128;
            match r.verdict.as_str() {
                "ALLOW" => allowed += 1,
                "BLOCK" => {
                    blocked += 1;
                    let key = r.reason.clone().unwrap_or_else(|| "unknown".to_string());
                    *reasons.entry(key).or_insert(0) += 1;
                }
                "REDACT" => redacted += 1,
                "WARN" => warned += 1,
                _ => {}
            }
        }

        let mut top_blocks: Vec<BlockCount> = reasons
            .into_iter()
            .map(|(reason, count)| BlockCount { reason, count })
            .collect();
        top_blocks.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.reason.cmp(&b.reason)));
        if top_blocks.len() > 5 {
            top_blocks.truncate(5);
        }

        let total_events = all.len() as u64;
        let avg_latency_us = if total_events > 0 {
            (latency_sum as f64) / (total_events as f64)
        } else {
            0.0
        };

        Ok(AuditStats {
            total_events,
            allowed,
            blocked,
            redacted,
            warned,
            avg_latency_us,
            top_blocks,
        })
    }
}
