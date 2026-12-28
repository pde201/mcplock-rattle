// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Stdio MCP JSON-RPC firewall filter (newline-delimited and LSP `Content-Length` framing).
//!
//! Rattle's `os::linux` lacks `fork`/`clone`/`execve`, so spawning a child MCP server
//! directly (`mcplock wrap -- <cmd>`) isn't available without unsafe foreign FFI.
//! `mcplock filter` inspects a JSON-RPC stream over stdin/stdout (and optionally relays
//! bidirectionally through named FIFOs via `--to-server` and `--from-server`).

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};

use crate::json::{self, Value};
use crate::taint::{
    jsonrpc_block_response, replace_obj_field, CallDecision, FirewallEngine, ResponseDecision,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Framing {
    NewlineDelimited,
    ContentLength,
}

#[derive(Clone)]
enum InFlight {
    ToolsList,
    ToolCall(String),
}

fn try_pop_mcp_message(buf: &mut Vec<u8>) -> Result<Option<(Value, Framing)>, String> {
    loop {
        if buf.is_empty() {
            return Ok(None);
        }
        if buf[0] == b'\n' || buf[0] == b'\r' {
            buf.remove(0);
            continue;
        }

        let Some(line_end) = buf.iter().position(|&b| b == b'\n') else {
            return Ok(None);
        };
        let line_str = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| "invalid UTF-8 in MCP framing header".to_string())?
            .trim()
            .to_string();
        if line_str.is_empty() {
            buf.drain(..=line_end);
            continue;
        }

        if line_str.len() >= 15 && line_str[..15].eq_ignore_ascii_case("content-length:") {
            let len_str = line_str[15..].trim();
            let content_len = len_str
                .parse::<usize>()
                .map_err(|_| format!("invalid Content-Length '{}'", len_str))?;

            let mut hdr_end = None;
            let mut pos = line_end + 1;
            while pos < buf.len() {
                if buf[pos] == b'\n' {
                    if pos == line_end + 1
                        || (pos == line_end + 2 && buf[pos - 1] == b'\r')
                        || (pos >= 2 && buf[pos - 1] == b'\n')
                        || (pos >= 3 && buf[pos - 1] == b'\r' && buf[pos - 2] == b'\n')
                    {
                        hdr_end = Some(pos + 1);
                        break;
                    }
                }
                pos += 1;
            }
            let Some(body_start) = hdr_end else {
                return Ok(None);
            };
            if buf.len() - body_start < content_len {
                return Ok(None);
            }
            let body_end = body_start + content_len;
            let msg = json::parse_bytes(&buf[body_start..body_end])?;
            buf.drain(..body_end);
            return Ok(Some((msg, Framing::ContentLength)));
        }

        let msg = json::parse(&line_str)?;
        buf.drain(..=line_end);
        return Ok(Some((msg, Framing::NewlineDelimited)));
    }
}

fn encode_mcp_message(msg: &Value, framing: Framing) -> Vec<u8> {
    let body = msg.to_canonical();
    match framing {
        Framing::NewlineDelimited => {
            let mut out = body.into_bytes();
            out.push(b'\n');
            out
        }
        Framing::ContentLength => {
            let mut out = format!("Content-Length: {}\r\n\r\n", body.len()).into_bytes();
            out.extend_from_slice(body.as_bytes());
            out
        }
    }
}

fn inspect_response_msg(
    engine: &mut FirewallEngine,
    in_flight: &mut BTreeMap<String, InFlight>,
    mut msg: Value,
) -> Value {
    if let (Some(res_val), Some(resp_id)) = (msg.get("result").cloned(), msg.get("id").cloned()) {
        let key = resp_id.to_canonical();
        if let Some(kind) = in_flight.remove(&key) {
            let decision = match kind {
                InFlight::ToolsList => engine.inspect_tools_list(&res_val),
                InFlight::ToolCall(name) => engine.inspect_tool_response(&name, &res_val),
            };
            match decision {
                ResponseDecision::Pass => {}
                ResponseDecision::Modify {
                    new_result,
                    verdict,
                    reason,
                } => {
                    eprintln!("[mcplock] {} response: {}", verdict, reason);
                    msg = replace_obj_field(&msg, "result", new_result);
                }
                ResponseDecision::Block { code, hint } => {
                    eprintln!("[mcplock] BLOCKED response ({}): {}", code, hint);
                    msg = jsonrpc_block_response(&resp_id, &code, &hint);
                }
            }
        }
    }
    msg
}

fn read_chunk<R: Read>(reader: &mut R, buf: &mut Vec<u8>) -> Result<usize, String> {
    let mut tmp = [0u8; 8192];
    let n = reader.read(&mut tmp).map_err(|e| format!("read error: {}", e))?;
    if n > 0 {
        buf.extend_from_slice(&tmp[..n]);
    }
    Ok(n)
}

fn read_next_msg<R: Read>(
    reader: &mut R,
    buf: &mut Vec<u8>,
) -> Result<Option<(Value, Framing)>, String> {
    loop {
        if let Some(pair) = try_pop_mcp_message(buf)? {
            return Ok(Some(pair));
        }
        if read_chunk(reader, buf)? == 0 {
            return Ok(None);
        }
    }
}

/// Filter a JSON-RPC stream on stdin/stdout.
///
/// - Without FIFO flags: inspects each message on stdin and emits allowed/redacted messages or
///   JSON-RPC `-32001` block errors on stdout (tracks `id` for `tools/list` and `tools/call` responses).
/// - With `--to-server FIFO --from-server FIFO`: acts as a full bidirectional MCP proxy between
///   the client on stdin/stdout and an external server connected via those FIFOs.
pub fn run_filter(
    engine: &mut FirewallEngine,
    to_server: Option<&str>,
    from_server: Option<&str>,
) -> Result<(), String> {
    let mut stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut in_buf = Vec::new();
    let mut in_flight: BTreeMap<String, InFlight> = BTreeMap::new();

    match (to_server, from_server) {
        (Some(tx_path), Some(rx_path)) => {
            let mut tx = OpenOptions::new()
                .write(true)
                .open(tx_path)
                .map_err(|e| format!("failed to open --to-server '{}': {}", tx_path, e))?;
            let mut rx = File::open(rx_path)
                .map_err(|e| format!("failed to open --from-server '{}': {}", rx_path, e))?;
            let mut rx_buf = Vec::new();

            while let Some((msg, framing)) = read_next_msg(&mut stdin, &mut in_buf)? {
                let method = json::obj_get_str(&msg, "method").unwrap_or("");
                let req_id = msg.get("id").cloned();
                let mut wait_id = None;

                if method == "tools/call" {
                    let params = msg.get("params");
                    let tool_name = params
                        .and_then(|p| json::obj_get_str(p, "name"))
                        .unwrap_or("<unknown>")
                        .to_string();
                    let arguments = params
                        .and_then(|p| p.get("arguments"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    match engine.inspect_tool_call(&tool_name, &arguments) {
                        CallDecision::Allow => {
                            if let Some(rid) = req_id {
                                let k = rid.to_canonical();
                                in_flight.insert(k.clone(), InFlight::ToolCall(tool_name));
                                wait_id = Some(k);
                            }
                            let wire = encode_mcp_message(&msg, framing);
                            tx.write_all(&wire)
                                .map_err(|e| format!("write to server failed: {}", e))?;
                            tx.flush().map_err(|e| format!("flush server failed: {}", e))?;
                        }
                        CallDecision::Block { code, hint } => {
                            eprintln!("[mcplock] BLOCKED tools/call '{}' ({}): {}", tool_name, code, hint);
                            if let Some(rid) = req_id {
                                let err = jsonrpc_block_response(&rid, &code, &hint);
                                let wire = encode_mcp_message(&err, framing);
                                stdout
                                    .write_all(&wire)
                                    .map_err(|e| format!("stdout write failed: {}", e))?;
                                stdout.flush().map_err(|e| format!("stdout flush failed: {}", e))?;
                            }
                        }
                    }
                } else {
                    if method == "tools/list" {
                        if let Some(rid) = req_id {
                            let k = rid.to_canonical();
                            in_flight.insert(k.clone(), InFlight::ToolsList);
                            wait_id = Some(k);
                        }
                    } else if let Some(rid) = req_id {
                        wait_id = Some(rid.to_canonical());
                    }
                    let wire = encode_mcp_message(&msg, framing);
                    tx.write_all(&wire)
                        .map_err(|e| format!("write to server failed: {}", e))?;
                    tx.flush().map_err(|e| format!("flush server failed: {}", e))?;
                }

                if let Some(want) = wait_id {
                    while let Some((resp_msg, resp_framing)) = read_next_msg(&mut rx, &mut rx_buf)? {
                        let got_id = resp_msg.get("id").map(|v| v.to_canonical());
                        let out_msg = inspect_response_msg(engine, &mut in_flight, resp_msg);
                        let wire = encode_mcp_message(&out_msg, resp_framing);
                        stdout
                            .write_all(&wire)
                            .map_err(|e| format!("stdout write failed: {}", e))?;
                        stdout.flush().map_err(|e| format!("stdout flush failed: {}", e))?;
                        if got_id.as_deref() == Some(want.as_str()) {
                            break;
                        }
                    }
                }
            }
            Ok(())
        }
        (None, None) => {
            while let Some((msg, framing)) = read_next_msg(&mut stdin, &mut in_buf)? {
                let method = json::obj_get_str(&msg, "method").unwrap_or("");
                let out_msg = if method == "tools/call" {
                    let params = msg.get("params");
                    let tool_name = params
                        .and_then(|p| json::obj_get_str(p, "name"))
                        .unwrap_or("<unknown>")
                        .to_string();
                    let arguments = params
                        .and_then(|p| p.get("arguments"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    let req_id = msg.get("id").cloned();
                    match engine.inspect_tool_call(&tool_name, &arguments) {
                        CallDecision::Allow => {
                            if let Some(rid) = req_id {
                                in_flight.insert(rid.to_canonical(), InFlight::ToolCall(tool_name));
                            }
                            msg
                        }
                        CallDecision::Block { code, hint } => {
                            eprintln!("[mcplock] BLOCKED tools/call '{}' ({}): {}", tool_name, code, hint);
                            match req_id {
                                Some(rid) => jsonrpc_block_response(&rid, &code, &hint),
                                None => continue,
                            }
                        }
                    }
                } else if method == "tools/list" {
                    if let Some(rid) = msg.get("id").cloned() {
                        in_flight.insert(rid.to_canonical(), InFlight::ToolsList);
                    }
                    msg
                } else if msg.get("result").is_some() {
                    inspect_response_msg(engine, &mut in_flight, msg)
                } else {
                    msg
                };

                let wire = encode_mcp_message(&out_msg, framing);
                stdout
                    .write_all(&wire)
                    .map_err(|e| format!("stdout write failed: {}", e))?;
                stdout.flush().map_err(|e| format!("stdout flush failed: {}", e))?;
            }
            Ok(())
        }
        _ => Err("provide both --to-server and --from-server, or neither".to_string()),
    }
}
