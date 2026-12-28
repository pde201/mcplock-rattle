// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Localhost HTTP/1.1 JSON-RPC MCP reverse proxy over `std::net`.
//!
//! Rejects `https://` upstreams explicitly because Rattle ships no audited TLS stack.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use crate::json::{self, Value};
use crate::taint::{
    jsonrpc_block_response, replace_obj_field, CallDecision, FirewallEngine, ResponseDecision,
};

struct Upstream {
    host: String,
    port: u16,
    path: String,
}

fn parse_http_upstream(url: &str) -> Result<Upstream, String> {
    if url.starts_with("https://") {
        return Err(
            "HTTPS upstreams are intentionally disabled in the Rattle port (no audited TLS stack). Use an http://127.0.0.1:... upstream or terminate TLS externally."
                .to_string(),
        );
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(format!("upstream URL must start with http://, got '{}'", url));
    };
    let slash = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..slash];
    let path = if slash < rest.len() {
        rest[slash..].to_string()
    } else {
        "/".to_string()
    };
    let Some(colon) = authority.rfind(':') else {
        return Err(format!("expected host:port in upstream URL '{}'", url));
    };
    let host = authority[..colon].to_string();
    let port = authority[colon + 1..]
        .parse::<u16>()
        .map_err(|_| format!("invalid port in upstream URL '{}'", url))?;
    if port == 0 {
        return Err("upstream port must be non-zero".to_string());
    }
    Ok(Upstream { host, port, path })
}

struct HttpMessage {
    first_line: String,
    headers: Vec<(String, String)>,
    body: String,
}

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if buf.len() < 4 {
        return None;
    }
    for i in 0..=buf.len() - 4 {
        if &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i, i + 4));
        }
    }
    None
}

fn read_http_message(stream: &mut TcpStream, wait_eof: bool) -> Result<Option<HttpMessage>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let max_bytes = 4 * 1024 * 1024usize;
    let hdr_pair;

    loop {
        if let Some(p) = find_header_end(&buf) {
            hdr_pair = p;
            break;
        }
        let n = stream.read(&mut chunk).map_err(|e| format!("read error: {}", e))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err("truncated HTTP headers".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > max_bytes {
            return Err("HTTP request exceeded 4 MiB limit".to_string());
        }
    }

    let (hdr_end, body_start) = hdr_pair;
    let hdr_text = std::str::from_utf8(&buf[..hdr_end])
        .map_err(|_| "invalid UTF-8 in HTTP headers".to_string())?;
    let mut lines = hdr_text.split("\r\n");
    let first_line = lines.next().unwrap_or("").to_string();
    let mut headers = Vec::new();
    let mut content_len: Option<usize> = None;

    for line in lines {
        if let Some(colon) = line.find(':') {
            let k = line[..colon].trim().to_string();
            let v = line[colon + 1..].trim().to_string();
            if k.eq_ignore_ascii_case("content-length") {
                content_len = v.parse::<usize>().ok();
            }
            headers.push((k, v));
        }
    }

    let body = match content_len {
        Some(need) => {
            while buf.len() - body_start < need {
                let n = stream.read(&mut chunk).map_err(|e| format!("body read error: {}", e))?;
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > max_bytes {
                    return Err("HTTP body exceeded 4 MiB limit".to_string());
                }
            }
            let avail = buf.len() - body_start;
            let take = avail.min(need);
            std::str::from_utf8(&buf[body_start..body_start + take])
                .map_err(|_| "invalid UTF-8 in HTTP body".to_string())?
                .to_string()
        }
        None => {
            if wait_eof {
                loop {
                    let n = stream.read(&mut chunk).map_err(|e| format!("body read error: {}", e))?;
                    if n == 0 || buf.len() > max_bytes {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
            }
            std::str::from_utf8(&buf[body_start..])
                .map_err(|_| "invalid UTF-8 in HTTP body".to_string())?
                .to_string()
        }
    };

    Ok(Some(HttpMessage {
        first_line,
        headers,
        body,
    }))
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        405 => "Method Not Allowed",
        502 => "Bad Gateway",
        _ => "Response",
    }
}

fn send_http_json(stream: &mut TcpStream, status: u16, body: &str) -> Result<(), String> {
    let hdr = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        status_reason(status),
        body.len()
    );
    stream
        .write_all(hdr.as_bytes())
        .map_err(|e| format!("header write failed: {}", e))?;
    stream
        .write_all(body.as_bytes())
        .map_err(|e| format!("body write failed: {}", e))?;
    stream.flush().map_err(|e| format!("flush failed: {}", e))?;
    Ok(())
}

fn forward_to_upstream(
    up: &Upstream,
    req_headers: &[(String, String)],
    body: &str,
) -> Result<(u16, String), String> {
    let addr = format!("{}:{}", up.host, up.port);
    let mut stream = TcpStream::connect(&addr)
        .map_err(|e| format!("upstream connect to {} failed: {}", addr, e))?;

    let mut wire = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n",
        up.path, addr
    );
    for (k, v) in req_headers {
        if k.eq_ignore_ascii_case("authorization")
            || k.eq_ignore_ascii_case("mcp-session-id")
            || k.eq_ignore_ascii_case("accept")
        {
            wire.push_str(&format!("{}: {}\r\n", k, v));
        }
    }
    wire.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    ));

    stream
        .write_all(wire.as_bytes())
        .map_err(|e| format!("upstream write failed: {}", e))?;
    stream.flush().map_err(|e| format!("upstream flush failed: {}", e))?;

    let Some(resp) = read_http_message(&mut stream, true)? else {
        return Ok((502, r#"{"error":"empty upstream response"}"#.to_string()));
    };
    let code = resp
        .first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(200);
    Ok((code, resp.body))
}

fn handle_conn(engine: &mut FirewallEngine, stream: &mut TcpStream, up: &Upstream) -> Result<(), String> {
    let Some(req) = read_http_message(stream, false)? else {
        return Ok(());
    };
    let mut parts = req.first_line.split_whitespace();
    let Some(http_method) = parts.next() else {
        return send_http_json(stream, 400, r#"{"error":"malformed HTTP request line"}"#);
    };
    let Some(path) = parts.next() else {
        return send_http_json(stream, 400, r#"{"error":"malformed HTTP request line"}"#);
    };

    if http_method == "GET" && (path == "/health" || path == "/healthz") {
        let body = format!(
            r#"{{"status":"ok","server":{},"session_id":{},"tainted":{},"total_calls":{}}}"#,
            json::quote_str(&engine.server_name),
            json::quote_str(&engine.session_id),
            engine.state.tainted,
            engine.state.total_calls
        );
        return send_http_json(stream, 200, &body);
    }

    if http_method != "POST" {
        return send_http_json(
            stream,
            405,
            r#"{"error":"Method not allowed; send MCP JSON-RPC POST requests"}"#,
        );
    }

    let msg = match json::parse(&req.body) {
        Ok(v) => v,
        Err(_) => {
            return send_http_json(stream, 400, r#"{"error":"invalid JSON-RPC body"}"#);
        }
    };

    let method = json::obj_get_str(&msg, "method").unwrap_or("").to_string();
    let req_id = msg.get("id").cloned().unwrap_or(Value::Null);
    let tool_name_opt = if method == "tools/call" {
        Some(
            msg.get("params")
                .and_then(|p| json::obj_get_str(p, "name"))
                .unwrap_or("<unknown>")
                .to_string(),
        )
    } else {
        None
    };

    if let Some(ref tool_name) = tool_name_opt {
        let arguments = msg
            .get("params")
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or(Value::Null);
        if let CallDecision::Block { code, hint } = engine.inspect_tool_call(tool_name, &arguments) {
            eprintln!("[mcplock] BLOCKED HTTP tools/call '{}' ({}): {}", tool_name, code, hint);
            let blocked = jsonrpc_block_response(&req_id, &code, &hint);
            return send_http_json(stream, 200, &blocked.to_canonical());
        }
    }

    let (up_status, up_body) = match forward_to_upstream(up, &req.headers, &req.body) {
        Ok(pair) => pair,
        Err(e) => {
            let err_body = format!(r#"{{"error":{}}}"#, json::quote_str(&e));
            return send_http_json(stream, 502, &err_body);
        }
    };

    let mut final_body = up_body.clone();
    if (200..300).contains(&up_status) {
        if let Ok(resp_json) = json::parse(&up_body) {
            if let Some(res_val) = resp_json.get("result") {
                let decision = if method == "tools/list" {
                    engine.inspect_tools_list(res_val)
                } else if let Some(ref tool_name) = tool_name_opt {
                    engine.inspect_tool_response(tool_name, res_val)
                } else {
                    ResponseDecision::Pass
                };
                match decision {
                    ResponseDecision::Pass => {}
                    ResponseDecision::Modify {
                        new_result,
                        verdict,
                        reason,
                    } => {
                        eprintln!("[mcplock] {} HTTP response: {}", verdict, reason);
                        final_body = replace_obj_field(&resp_json, "result", new_result).to_canonical();
                    }
                    ResponseDecision::Block { code, hint } => {
                        eprintln!("[mcplock] BLOCKED HTTP response ({}): {}", code, hint);
                        final_body = jsonrpc_block_response(&req_id, &code, &hint).to_canonical();
                    }
                }
            }
        }
    }

    send_http_json(stream, up_status, &final_body)
}

pub fn run_http_proxy(
    engine: &mut FirewallEngine,
    listen_addr: &str,
    upstream_url: &str,
) -> Result<(), String> {
    let up = parse_http_upstream(upstream_url)?;
    let listener = TcpListener::bind(listen_addr)
        .map_err(|e| format!("failed to bind '{}': {}", listen_addr, e))?;
    eprintln!(
        "[mcplock] (Rattle) HTTP/1.1 MCP firewall listening on http://{} -> {}",
        listen_addr, upstream_url
    );
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                if let Err(e) = handle_conn(engine, &mut stream, &up) {
                    eprintln!("[mcplock] HTTP conn error: {}", e);
                }
            }
            Err(e) => {
                eprintln!("[mcplock] HTTP accept error: {}", e);
            }
        }
    }
}
