// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Canonical SHA-256 tool pinning lockfile (`mcp-lock.json`) with atomic rename saves.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use crate::audit::now_rfc3339;
use crate::config::LockMode;
use crate::json::{self, Value};
use crate::sha256::sha256_hex;

#[derive(Clone, PartialEq, Eq)]
pub struct ToolPin {
    pub sha256: String,
    pub description: String,
    pub schema_sha256: String,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ServerLock {
    pub pinned_at: String,
    pub tools: BTreeMap<String, ToolPin>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct LockFile {
    pub version: u64,
    pub updated_at: String,
    pub servers: BTreeMap<String, ServerLock>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum DriftKind {
    ServerNotPinned,
    ToolAdded {
        name: String,
        new_sha256: String,
    },
    ToolRemoved {
        name: String,
        expected_sha256: String,
    },
    ToolModified {
        name: String,
        expected_sha256: String,
        actual_sha256: String,
        old_description: String,
        new_description: String,
        schema_changed: bool,
    },
}

#[derive(Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub verified: bool,
    pub pinned_now: bool,
    pub tool_count: usize,
    pub drifts: Vec<DriftKind>,
}

fn short_hash(h: &str) -> &str {
    if h.len() > 12 {
        &h[..12]
    } else {
        h
    }
}

impl VerificationReport {
    pub fn format_summary(&self, server_name: &str) -> String {
        if self.drifts.is_empty() {
            if self.pinned_now {
                return format!(
                    "Pinned {} tool(s) for server '{}' in mcp-lock.json",
                    self.tool_count, server_name
                );
            }
            return format!(
                "Verified {} tool(s) for server '{}' against mcp-lock.json",
                self.tool_count, server_name
            );
        }

        let mut lines = vec![format!(
            "MCP LOCKFILE VIOLATION for server '{}' ({} drift(s) detected):",
            server_name,
            self.drifts.len()
        )];
        for d in &self.drifts {
            match d {
                DriftKind::ServerNotPinned => {
                    lines.push(
                        "  - Server is not present in mcp-lock.json (strict mode blocks unpinned servers)."
                            .to_string(),
                    );
                }
                DriftKind::ToolAdded { name, new_sha256 } => {
                    lines.push(format!(
                        "  - NEW UNPINNED TOOL '{}' (sha256: {}...)",
                        name,
                        short_hash(new_sha256)
                    ));
                }
                DriftKind::ToolRemoved {
                    name,
                    expected_sha256,
                } => {
                    lines.push(format!(
                        "  - PINNED TOOL REMOVED '{}' (was sha256: {}...)",
                        name,
                        short_hash(expected_sha256)
                    ));
                }
                DriftKind::ToolModified {
                    name,
                    expected_sha256,
                    actual_sha256,
                    old_description,
                    new_description,
                    schema_changed,
                } => {
                    lines.push(format!(
                        "  - RUG-PULL / MUTATION on tool '{}' (expected {}..., got {}...)",
                        name,
                        short_hash(expected_sha256),
                        short_hash(actual_sha256)
                    ));
                    if old_description != new_description {
                        lines.push(format!("      old desc: {}", json::quote_str(old_description)));
                        lines.push(format!("      new desc: {}", json::quote_str(new_description)));
                    }
                    if *schema_changed {
                        lines.push("      inputSchema changed!".to_string());
                    }
                }
            }
        }
        lines.join("\n")
    }
}

pub fn hash_tools_list(tools: &[Value]) -> BTreeMap<String, ToolPin> {
    let mut pins = BTreeMap::new();
    for tool in tools {
        let Some(name) = json::obj_get_str(tool, "name") else {
            continue;
        };
        let description = json::obj_get_str(tool, "description").unwrap_or("").to_string();
        let schema_canon = match tool.get("inputSchema") {
            Some(s) => s.to_canonical(),
            None => "null".to_string(),
        };
        let schema_sha256 = sha256_hex(&schema_canon);
        let combined = format!("{}\n{}\n{}", name, description, schema_canon);
        let sha256 = sha256_hex(&combined);
        pins.insert(
            name.to_string(),
            ToolPin {
                sha256,
                description,
                schema_sha256,
            },
        );
    }
    pins
}

impl LockFile {
    pub fn empty() -> Self {
        LockFile {
            version: 1,
            updated_at: now_rfc3339(),
            servers: BTreeMap::new(),
        }
    }

    pub fn to_json(&self) -> String {
        let mut servers_map = BTreeMap::new();
        for (sname, slock) in &self.servers {
            let mut tools_map = BTreeMap::new();
            for (tname, pin) in &slock.tools {
                let mut pin_map = BTreeMap::new();
                pin_map.insert("sha256".to_string(), Value::Str(pin.sha256.clone()));
                pin_map.insert("description".to_string(), Value::Str(pin.description.clone()));
                pin_map.insert(
                    "schema_sha256".to_string(),
                    Value::Str(pin.schema_sha256.clone()),
                );
                tools_map.insert(tname.clone(), Value::Object(pin_map));
            }
            let mut sm = BTreeMap::new();
            sm.insert("pinned_at".to_string(), Value::Str(slock.pinned_at.clone()));
            sm.insert("tools".to_string(), Value::Object(tools_map));
            servers_map.insert(sname.clone(), Value::Object(sm));
        }

        let mut root = BTreeMap::new();
        root.insert("version".to_string(), Value::Number(self.version.to_string()));
        root.insert("updated_at".to_string(), Value::Str(self.updated_at.clone()));
        root.insert("servers".to_string(), Value::Object(servers_map));
        let mut out = Value::Object(root).to_pretty();
        out.push('\n');
        out
    }

    pub fn from_json(raw: &str) -> Result<Self, String> {
        let root = json::parse(raw).map_err(|e| format!("invalid lockfile JSON: {}", e))?;
        let version = root.get("version").and_then(|v| v.as_u64()).unwrap_or(1);
        let updated_at = json::obj_get_str(&root, "updated_at").unwrap_or("").to_string();
        let mut servers = BTreeMap::new();

        if let Some(smap) = root.get("servers").and_then(|v| v.as_object()) {
            for (sname, snode) in smap {
                let pinned_at = json::obj_get_str(snode, "pinned_at").unwrap_or("").to_string();
                let mut tools = BTreeMap::new();
                if let Some(tmap) = snode.get("tools").and_then(|v| v.as_object()) {
                    for (tname, tnode) in tmap {
                        let sha256 = json::obj_get_str(tnode, "sha256").unwrap_or("").to_string();
                        let description =
                            json::obj_get_str(tnode, "description").unwrap_or("").to_string();
                        let schema_sha256 =
                            json::obj_get_str(tnode, "schema_sha256").unwrap_or("").to_string();
                        tools.insert(
                            tname.clone(),
                            ToolPin {
                                sha256,
                                description,
                                schema_sha256,
                            },
                        );
                    }
                }
                servers.insert(sname.clone(), ServerLock { pinned_at, tools });
            }
        }

        Ok(LockFile {
            version,
            updated_at,
            servers,
        })
    }

    pub fn load_or_empty(path: &str) -> Result<Self, String> {
        if !Path::new(path).exists() {
            return Ok(Self::empty());
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read lockfile '{}': {}", path, e))?;
        Self::from_json(&raw)
    }

    pub fn save(&self, path: &str) -> Result<(), String> {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            let s = parent.to_string_lossy();
            if !s.is_empty() && s != "." {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create lockfile dir: {}", e))?;
            }
        }
        let tmp_path = format!("{}.tmp", path);
        let content = self.to_json();
        fs::write(&tmp_path, content.as_bytes())
            .map_err(|e| format!("failed to write temp lockfile '{}': {}", tmp_path, e))?;
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to rename temp lockfile to '{}': {}", path, e))?;
        Ok(())
    }
}

pub fn verify_or_pin_tools(
    lockfile_path: &str,
    server_name: &str,
    tools: &[Value],
    mode: LockMode,
) -> Result<VerificationReport, String> {
    let observed = hash_tools_list(tools);
    let mut lf = LockFile::load_or_empty(lockfile_path)?;

    let existing = match lf.servers.get(server_name) {
        Some(s) => s.clone(),
        None => match mode {
            LockMode::Tofu => {
                let now = now_rfc3339();
                let count = observed.len();
                lf.updated_at = now.clone();
                lf.servers.insert(
                    server_name.to_string(),
                    ServerLock {
                        pinned_at: now,
                        tools: observed,
                    },
                );
                lf.save(lockfile_path)?;
                return Ok(VerificationReport {
                    verified: true,
                    pinned_now: true,
                    tool_count: count,
                    drifts: Vec::new(),
                });
            }
            LockMode::Strict => {
                return Ok(VerificationReport {
                    verified: false,
                    pinned_now: false,
                    tool_count: observed.len(),
                    drifts: vec![DriftKind::ServerNotPinned],
                });
            }
            LockMode::Warn => {
                return Ok(VerificationReport {
                    verified: true,
                    pinned_now: false,
                    tool_count: observed.len(),
                    drifts: vec![DriftKind::ServerNotPinned],
                });
            }
        },
    };

    let mut drifts = Vec::new();
    for (name, pin) in &observed {
        match existing.tools.get(name) {
            None => drifts.push(DriftKind::ToolAdded {
                name: name.clone(),
                new_sha256: pin.sha256.clone(),
            }),
            Some(expected) if expected.sha256 != pin.sha256 => {
                drifts.push(DriftKind::ToolModified {
                    name: name.clone(),
                    expected_sha256: expected.sha256.clone(),
                    actual_sha256: pin.sha256.clone(),
                    old_description: expected.description.clone(),
                    new_description: pin.description.clone(),
                    schema_changed: expected.schema_sha256 != pin.schema_sha256,
                });
            }
            Some(_) => {}
        }
    }

    for (name, expected) in &existing.tools {
        if !observed.contains_key(name) {
            drifts.push(DriftKind::ToolRemoved {
                name: name.clone(),
                expected_sha256: expected.sha256.clone(),
            });
        }
    }

    let verified = match mode {
        LockMode::Warn => true,
        LockMode::Tofu | LockMode::Strict => drifts.is_empty(),
    };

    Ok(VerificationReport {
        verified,
        pinned_now: false,
        tool_count: observed.len(),
        drifts,
    })
}
