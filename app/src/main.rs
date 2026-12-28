// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Full `mcplock` CLI built in Anthropic Rattle's Rust dialect on top of the
//! AnTT-verified `mcplock_kernel` crate.

mod audit;
mod config;
mod demo;
mod filter;
mod http_proxy;
mod json;
mod lockfile;
mod redteam;
mod scanner;
mod sha256;
mod taint;

use std::env;
use std::fs;
use std::path::Path;
use std::process;

use audit::{now_unix_ms, AuditLog};
use config::{example_policy_yaml, LockMode, PolicyConfig};
use taint::FirewallEngine;

fn print_usage() {
    eprintln!("mcplock v0.1.0 (Rattle port)");
    eprintln!("Usage:");
    eprintln!("  mcplock demo");
    eprintln!("  mcplock redteam [--policy FILE]");
    eprintln!("  mcplock init [--out FILE] [--force]");
    eprintln!("  mcplock logs [--audit-db FILE] [--limit N] [--blocked]");
    eprintln!("  mcplock stats [--audit-db FILE]");
    eprintln!("  mcplock filter [--policy FILE] [--server NAME] [--lockfile FILE] [--lock-mode MODE] [--audit-db FILE] [--to-server FIFO --from-server FIFO]");
    eprintln!("  mcplock http --upstream http://127.0.0.1:PORT/mcp [--listen 127.0.0.1:8787] [--policy FILE] [--server NAME] [--lockfile FILE] [--lock-mode MODE] [--audit-db FILE]");
}

fn load_policy_with_overrides(
    policy_path: Option<&str>,
    lockfile: Option<&str>,
    lock_mode: Option<&str>,
    audit_log: Option<&str>,
) -> Result<PolicyConfig, String> {
    let mut cfg = match policy_path {
        Some(p) => PolicyConfig::load(p)?,
        None => {
            if Path::new("mcplock.yaml").exists() {
                PolicyConfig::load("mcplock.yaml")?
            } else {
                PolicyConfig::default()
            }
        }
    };
    if let Some(lf) = lockfile {
        cfg.lockfile = lf.to_string();
    }
    if let Some(m) = lock_mode {
        cfg.lock_mode = LockMode::from_str(m)?;
    }
    if let Some(db) = audit_log {
        cfg.audit_log = db.to_string();
    }
    Ok(cfg)
}

fn cmd_init(args: &[String]) -> i32 {
    let mut out_path = "mcplock.yaml".to_string();
    let mut force = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--out" && i + 1 < args.len() {
            out_path = args[i + 1].clone();
            i += 2;
        } else if args[i] == "--force" {
            force = true;
            i += 1;
        } else {
            eprintln!("unknown option for init: {}", args[i]);
            return 2;
        }
    }

    if Path::new(&out_path).exists() && !force {
        eprintln!("{} already exists (pass --force to overwrite)", out_path);
        return 1;
    }
    if let Err(e) = fs::write(&out_path, example_policy_yaml().as_bytes()) {
        eprintln!("init failed: {}", e);
        return 1;
    }
    println!("Wrote default mcplock policy to {}", out_path);
    println!("Next: mcplock http --policy {} --upstream http://127.0.0.1:PORT/mcp", out_path);
    0
}

fn cmd_redteam(args: &[String]) -> i32 {
    let mut policy_path: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--policy" && i + 1 < args.len() {
            policy_path = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("unknown option for redteam: {}", args[i]);
            return 2;
        }
    }

    let cfg = match policy_path.as_deref() {
        Some(p) => match PolicyConfig::load(p) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("redteam failed: {}", e);
                return 1;
            }
        },
        None => PolicyConfig::default(),
    };

    match redteam::run_redteam(&cfg) {
        Ok(report) => {
            redteam::print_redteam_report(&report);
            if report.all_passed() { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("redteam failed: {}", e);
            1
        }
    }
}

fn cmd_logs(args: &[String]) -> i32 {
    let mut audit_path = "mcplock-audit.jsonl".to_string();
    let mut limit = 25usize;
    let mut blocked = false;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--audit-db" && i + 1 < args.len() {
            audit_path = args[i + 1].clone();
            i += 2;
        } else if args[i] == "--limit" && i + 1 < args.len() {
            limit = args[i + 1].parse::<usize>().unwrap_or(25);
            i += 2;
        } else if args[i] == "--blocked" {
            blocked = true;
            i += 1;
        } else {
            eprintln!("unknown option for logs: {}", args[i]);
            return 2;
        }
    }

    let audit = match AuditLog::open(&audit_path) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("logs failed: {}", e);
            return 1;
        }
    };
    let rows = match audit.recent(limit, blocked) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("logs failed: {}", e);
            return 1;
        }
    };
    if rows.is_empty() {
        println!("No audit events recorded in {}.", audit_path);
        return 0;
    }
    println!(
        "{:<4} {:<20} {:<7} {:<7} {:<16} {:<8} REASON",
        "ID", "TIMESTAMP", "VERDICT", "TAINT", "TOOL", "LAT(us)"
    );
    println!("--------------------------------------------------------------------------------------------");
    for r in rows {
        let ts_short = if r.ts.len() > 19 { &r.ts[..19] } else { &r.ts };
        let taint_s = if r.tainted { "YES" } else { "no" };
        let tool_s = r.tool_name.as_deref().unwrap_or("-");
        let reason_s = r.reason.as_deref().unwrap_or("");
        println!(
            "{:<4} {:<20} {:<7} {:<7} {:<16} {:<8} {}",
            r.id, ts_short, r.verdict, taint_s, tool_s, r.latency_us, reason_s
        );
    }
    0
}

fn cmd_stats(args: &[String]) -> i32 {
    let mut audit_path = "mcplock-audit.jsonl".to_string();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--audit-db" && i + 1 < args.len() {
            audit_path = args[i + 1].clone();
            i += 2;
        } else {
            eprintln!("unknown option for stats: {}", args[i]);
            return 2;
        }
    }

    let audit = match AuditLog::open(&audit_path) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("stats failed: {}", e);
            return 1;
        }
    };
    let s = match audit.stats() {
        Ok(st) => st,
        Err(e) => {
            eprintln!("stats failed: {}", e);
            return 1;
        }
    };
    println!("mcplock (Rattle) Forensic Audit Summary ({})", audit_path);
    println!("  Total events : {}", s.total_events);
    println!("  Allowed      : {}", s.allowed);
    println!("  Blocked      : {}", s.blocked);
    println!("  Redacted     : {}", s.redacted);
    println!("  Warned       : {}", s.warned);
    println!("  Avg latency  : {:.2} ms ({} us)", s.avg_latency_us / 1000.0, s.avg_latency_us as i64);
    if !s.top_blocks.is_empty() {
        println!("  Top block reasons:");
        for b in s.top_blocks {
            println!("    - {} ({})", b.reason, b.count);
        }
    }
    0
}

fn cmd_filter(args: &[String]) -> i32 {
    let mut policy_path: Option<String> = None;
    let mut server = "default".to_string();
    let mut lockfile: Option<String> = None;
    let mut lock_mode: Option<String> = None;
    let mut audit_log: Option<String> = None;
    let mut to_server: Option<String> = None;
    let mut from_server: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--policy" && i + 1 < args.len() {
            policy_path = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--server" && i + 1 < args.len() {
            server = args[i + 1].clone();
            i += 2;
        } else if a == "--lockfile" && i + 1 < args.len() {
            lockfile = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--lock-mode" && i + 1 < args.len() {
            lock_mode = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--audit-db" && i + 1 < args.len() {
            audit_log = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--to-server" && i + 1 < args.len() {
            to_server = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--from-server" && i + 1 < args.len() {
            from_server = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("unknown option for filter: {}", a);
            return 2;
        }
    }

    let cfg = match load_policy_with_overrides(
        policy_path.as_deref(),
        lockfile.as_deref(),
        lock_mode.as_deref(),
        audit_log.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("filter failed: {}", e);
            return 1;
        }
    };
    let audit = match AuditLog::open(&cfg.audit_log) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("filter failed: {}", e);
            return 1;
        }
    };
    let session_id = format!("sess-{}", now_unix_ms());
    let mut engine = FirewallEngine::new(session_id, server, cfg, Some(audit));
    if let Err(e) = filter::run_filter(&mut engine, to_server.as_deref(), from_server.as_deref()) {
        eprintln!("filter failed: {}", e);
        return 1;
    }
    0
}

fn cmd_http(args: &[String]) -> i32 {
    let mut listen = "127.0.0.1:8787".to_string();
    let mut upstream: Option<String> = None;
    let mut policy_path: Option<String> = None;
    let mut server = "remote-mcp".to_string();
    let mut lockfile: Option<String> = None;
    let mut lock_mode: Option<String> = None;
    let mut audit_log: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--listen" && i + 1 < args.len() {
            listen = args[i + 1].clone();
            i += 2;
        } else if a == "--upstream" && i + 1 < args.len() {
            upstream = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--policy" && i + 1 < args.len() {
            policy_path = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--server" && i + 1 < args.len() {
            server = args[i + 1].clone();
            i += 2;
        } else if a == "--lockfile" && i + 1 < args.len() {
            lockfile = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--lock-mode" && i + 1 < args.len() {
            lock_mode = Some(args[i + 1].clone());
            i += 2;
        } else if a == "--audit-db" && i + 1 < args.len() {
            audit_log = Some(args[i + 1].clone());
            i += 2;
        } else {
            eprintln!("unknown option for http: {}", a);
            return 2;
        }
    }

    let Some(up) = upstream else {
        eprintln!("missing required --upstream http://HOST:PORT/path");
        return 2;
    };
    let cfg = match load_policy_with_overrides(
        policy_path.as_deref(),
        lockfile.as_deref(),
        lock_mode.as_deref(),
        audit_log.as_deref(),
    ) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("http failed: {}", e);
            return 1;
        }
    };
    let audit = match AuditLog::open(&cfg.audit_log) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("http failed: {}", e);
            return 1;
        }
    };
    let session_id = format!("http-{}", now_unix_ms());
    let mut engine = FirewallEngine::new(session_id, server, cfg, Some(audit));
    if let Err(e) = http_proxy::run_http_proxy(&mut engine, &listen, &up) {
        eprintln!("http failed: {}", e);
        return 1;
    }
    0
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        process::exit(2);
    }
    let sub = args[0].as_str();
    let rest = &args[1..];
    let code = match sub {
        "demo" => match demo::run_demo() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("demo failed: {}", e);
                1
            }
        },
        "redteam" => cmd_redteam(rest),
        "init" => cmd_init(rest),
        "logs" => cmd_logs(rest),
        "stats" => cmd_stats(rest),
        "filter" => cmd_filter(rest),
        "http" => cmd_http(rest),
        "wrap" => {
            eprintln!("mcplock wrap (direct child-process spawn) is unavailable in Rattle: os::linux lacks fork/clone/execve.");
            eprintln!("Use `mcplock filter --to-server FIFO --from-server FIFO` for stdio MCP servers, or `mcplock http --upstream http://127.0.0.1:PORT/mcp`.");
            2
        }
        "--help" | "-h" | "help" => {
            print_usage();
            0
        }
        other => {
            eprintln!("unknown subcommand: {}", other);
            print_usage();
            2
        }
    };
    if code != 0 {
        process::exit(code);
    }
}
