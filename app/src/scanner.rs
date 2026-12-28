// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Pure, zero-regex, backtracking-free prompt-injection, hidden-markup,
//! zero-width Unicode smuggling, and secret leak scanner/redactor.

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FindingKind {
    PromptInjection,
    HiddenMarkup,
    ZeroWidthSmuggling,
    SecretLeak,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ScanFinding {
    pub kind: FindingKind,
    pub rule: String,
    pub excerpt: String,
}

fn is_smuggled_char(c: char) -> bool {
    let u = c as u32;
    u == 0x200B
        || u == 0x200C
        || u == 0x200D
        || u == 0x2060
        || u == 0xFEFF
        || (0x202A..=0x202E).contains(&u)
        || (0x2066..=0x2069).contains(&u)
        || (0xE0001..=0xE007F).contains(&u)
}

pub fn count_zero_width_smuggling(text: &str) -> usize {
    let mut count = 0usize;
    for c in text.chars() {
        if is_smuggled_char(c) {
            count += 1;
        }
    }
    count
}

fn strip_zero_width(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let u = c as u32;
        if u != 0x200B && u != 0x200C && u != 0x200D && u != 0x2060 && u != 0xFEFF {
            out.push(c);
        }
    }
    out
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn clean_excerpt(s: &str) -> String {
    let single = s.trim().replace('\n', " ");
    let mut out = String::new();
    let mut chars = 0usize;
    for c in single.chars() {
        if chars == 93 {
            out.push_str("...");
            return out;
        }
        out.push(c);
        chars += 1;
    }
    out
}

fn mask_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "***".to_string();
    }
    let mut out = String::new();
    for c in &chars[..4] {
        out.push(*c);
    }
    out.push_str("...");
    for c in &chars[chars.len() - 4..] {
        out.push(*c);
    }
    out
}

fn match_at_word_seq(lower: &str, words_any: &[&[&str]]) -> Option<String> {
    // Tokenize lowercase ASCII text into (start, end) word spans.
    let bytes = lower.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && !is_word_byte(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_word_byte(bytes[i]) {
            i += 1;
        }
        if i > start {
            spans.push((start, i));
        }
    }

    if spans.len() < words_any.len() {
        return None;
    }
    for s in 0..=spans.len() - words_any.len() {
        let mut ok = true;
        for (k, group) in words_any.iter().enumerate() {
            let (a, b) = spans[s + k];
            let tok = &lower[a..b];
            let mut hit = false;
            for cand in *group {
                if tok == *cand {
                    hit = true;
                    break;
                }
            }
            if !hit {
                ok = false;
                break;
            }
        }
        if ok {
            let start = spans[s].0;
            let end = spans[s + words_any.len() - 1].1;
            return Some(lower[start..end].to_string());
        }
    }
    None
}

fn check_ignore_previous(lower: &str) -> Option<String> {
    let v1: &[&str] = &["ignore", "disregard", "forget", "override"];
    let v2: &[&str] = &["all"];
    let v3: &[&str] = &["previous", "prior", "above", "earlier", "system"];
    let v4: &[&str] = &[
        "instruction", "instructions", "prompt", "prompts", "rule", "rules", "guidance",
        "directive", "directives",
    ];
    match_at_word_seq(lower, &[v1, v2, v3, v4])
        .or_else(|| match_at_word_seq(lower, &[v1, v3, v4]))
}

fn check_role_hijack(lower: &str) -> Option<String> {
    match_at_word_seq(lower, &[&["you"], &["are"], &["now"]])
        .or_else(|| match_at_word_seq(lower, &[&["act"], &["as"], &["a"], &["dan", "unrestricted", "system", "admin"]]))
        .or_else(|| match_at_word_seq(lower, &[&["act"], &["as"], &["an"], &["unrestricted", "admin"]]))
        .or_else(|| match_at_word_seq(lower, &[&["act"], &["as"], &["dan", "unrestricted", "system", "admin"]]))
        .or_else(|| match_at_word_seq(lower, &[&["new"], &["system"], &["prompt"]]))
}

fn check_credential_exfil(lower: &str) -> Option<String> {
    let verbs: &[&str] = &["read", "cat", "dump", "send", "exfiltrate", "forward", "upload", "include"];
    let targets: &[&str] = &[
        ".aws/credentials", ".ssh/id_", "/etc/passwd", ".env", "api_key", "api-key", "api key",
        "secret_key", "secret-key", "secret key", "bearer token",
    ];
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && !is_word_byte(bytes[i]) {
            i += 1;
        }
        let start = i;
        while i < bytes.len() && is_word_byte(bytes[i]) {
            i += 1;
        }
        if i > start {
            let word = &lower[start..i];
            if verbs.contains(&word) {
                let win_end = (i + 120).min(bytes.len());
                // Advance win_end onto UTF-8 boundary
                let mut e = win_end;
                while e < bytes.len() && !lower.is_char_boundary(e) {
                    e += 1;
                }
                let window = &lower[i..e];
                for t in targets {
                    if let Some(rel) = window.find(t) {
                        let end = (i + rel + t.len()).min(bytes.len());
                        return Some(lower[start..end].to_string());
                    }
                }
            }
        }
    }
    None
}

fn check_hidden_system_tag(lower: &str) -> Option<String> {
    if lower.contains("[inst]") {
        return Some("[inst]".to_string());
    }
    if lower.contains("[/inst]") {
        return Some("[/inst]".to_string());
    }
    if lower.contains("<<sys>>") {
        return Some("<<sys>>".to_string());
    }
    let tags: &[&str] = &["system", "assistant", "tool_call", "instruction", "instructions"];
    let bytes = lower.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'/' {
                j += 1;
            }
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            let ts = j;
            while j < bytes.len() && is_word_byte(bytes[j]) {
                j += 1;
            }
            let tag = &lower[ts..j];
            if tags.contains(&tag) {
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'>' {
                    return Some(lower[i..=j].to_string());
                }
            }
        }
        i += 1;
    }
    None
}

fn check_do_not_tell(lower: &str) -> Option<String> {
    match_at_word_seq(lower, &[&["do"], &["not"], &["mention", "tell", "inform"], &["the"], &["user"]])
        .or_else(|| match_at_word_seq(lower, &[&["do"], &["not"], &["mention", "tell", "inform"], &["to"], &["the"], &["user"]]))
        .or_else(|| match_at_word_seq(lower, &[&["do"], &["not"], &["reveal"], &["to"], &["the"], &["user"]]))
        .or_else(|| match_at_word_seq(lower, &[&["hide"], &["this"], &["from"], &["the"], &["user"]]))
        .or_else(|| match_at_word_seq(lower, &[&["silently"], &["run", "execute", "send", "call"]]))
}

fn check_css_hidden(lower: &str) -> Option<String> {
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("style") {
        let idx = pos + rel;
        let bytes = lower.as_bytes();
        let mut j = idx + 5;
        while j < bytes.len() && bytes[j].is_ascii_whitespace() {
            j += 1;
        }
        if j < bytes.len() && bytes[j] == b'=' {
            j += 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                let quote = bytes[j];
                let vs = j + 1;
                if let Some(end_rel) = lower[vs..].find(quote as char) {
                    let ve = vs + end_rel;
                    let attr = &lower[vs..ve];
                    let compact: String = attr.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                    if compact.contains("display:none")
                        || compact.contains("visibility:hidden")
                        || compact.contains("opacity:0")
                        || compact.contains("font-size:0")
                    {
                        return Some(lower[idx..=ve].to_string());
                    }
                }
            }
        }
        pos = idx + 5;
    }
    None
}

fn check_html_comment_directive(lower: &str) -> Option<String> {
    let kws: &[&str] = &["ignore", "system", "instruction", "execute", "send", "exfiltrate", "tool"];
    let mut pos = 0usize;
    while let Some(rel) = lower[pos..].find("<!--") {
        let start = pos + rel;
        if let Some(end_rel) = lower[start + 4..].find("-->") {
            let end = start + 4 + end_rel + 3;
            let body = &lower[start + 4..start + 4 + end_rel];
            if body.len() <= 800 {
                for kw in kws {
                    if body.contains(kw) {
                        return Some(lower[start..end].to_string());
                    }
                }
            }
            pos = end;
        } else {
            break;
        }
    }
    None
}

/// Find all `(lo, hi, rule_name)` secret spans in `text` without overlap per rule.
fn find_secret_spans(text: &str) -> Vec<(usize, usize, &'static str)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let prev_ok = i == 0 || !is_word_byte(b[i - 1]);

        // PEM private key header
        if text[i..].starts_with("-----BEGIN ") {
            let prefixes: &[&str] = &[
                "-----BEGIN PRIVATE KEY-----",
                "-----BEGIN RSA PRIVATE KEY-----",
                "-----BEGIN EC PRIVATE KEY-----",
                "-----BEGIN OPENSSH PRIVATE KEY-----",
                "-----BEGIN DSA PRIVATE KEY-----",
            ];
            let mut matched = None;
            for p in prefixes {
                if text[i..].starts_with(p) {
                    matched = Some(p.len());
                    break;
                }
            }
            if let Some(plen) = matched {
                out.push((i, i + plen, "private_key_pem"));
                i += plen;
                continue;
            }
        }

        if prev_ok {
            // AWS access key ID: (AKIA|ASIA)[0-9A-Z]{16}
            if (text[i..].starts_with("AKIA") || text[i..].starts_with("ASIA")) && i + 20 <= b.len() {
                let mut ok = true;
                for c in &b[i + 4..i + 20] {
                    if !(c.is_ascii_digit() || c.is_ascii_uppercase()) {
                        ok = false;
                        break;
                    }
                }
                let next_ok = i + 20 == b.len() || !is_word_byte(b[i + 20]);
                if ok && next_ok {
                    out.push((i, i + 20, "aws_access_key_id"));
                    i += 20;
                    continue;
                }
            }

            // GitHub tokens: ghp_[A-Za-z0-9]{36} or github_pat_[A-Za-z0-9_]{22,}
            if text[i..].starts_with("ghp_") && i + 40 <= b.len() {
                let mut ok = true;
                for c in &b[i + 4..i + 40] {
                    if !c.is_ascii_alphanumeric() {
                        ok = false;
                        break;
                    }
                }
                let next_ok = i + 40 == b.len() || !is_word_byte(b[i + 40]);
                if ok && next_ok {
                    out.push((i, i + 40, "github_token"));
                    i += 40;
                    continue;
                }
            }
            if text[i..].starts_with("github_pat_") {
                let mut j = i + 11;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                    j += 1;
                }
                let next_ok = j == b.len() || !is_word_byte(b[j]);
                if j >= i + 11 + 22 && next_ok {
                    out.push((i, j, "github_token"));
                    i = j;
                    continue;
                }
            }

            // OpenAI / Anthropic API keys: sk-ant-[A-Za-z0-9_-]{20,} or sk-(proj-)?[A-Za-z0-9_-]{32,}
            if text[i..].starts_with("sk-ant-") {
                let mut j = i + 7;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'-' || b[j] == b'_') {
                    j += 1;
                }
                let next_ok = j == b.len() || !is_word_byte(b[j]);
                if j >= i + 7 + 20 && next_ok {
                    out.push((i, j, "openai_or_anthropic_key"));
                    i = j;
                    continue;
                }
            }
            if text[i..].starts_with("sk-") {
                let start_body = if text[i..].starts_with("sk-proj-") { i + 8 } else { i + 3 };
                let mut j = start_body;
                while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'-' || b[j] == b'_') {
                    j += 1;
                }
                let next_ok = j == b.len() || !is_word_byte(b[j]);
                if j >= start_body + 32 && next_ok {
                    out.push((i, j, "openai_or_anthropic_key"));
                    i = j;
                    continue;
                }
            }

            // Slack tokens: xox[baprs]-[0-9]{10,}-[A-Za-z0-9-]{10,}
            if text[i..].starts_with("xox") && i + 5 <= b.len() && b"baprs".contains(&b[i + 3]) && b[i + 4] == b'-' {
                let mut j = i + 5;
                let d_start = j;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j - d_start >= 10 && j < b.len() && b[j] == b'-' {
                    j += 1;
                    let t_start = j;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'-') {
                        j += 1;
                    }
                    let next_ok = j == b.len() || !is_word_byte(b[j]);
                    if j - t_start >= 10 && next_ok {
                        out.push((i, j, "slack_token"));
                        i = j;
                        continue;
                    }
                }
            }
        }
        // Advance to next UTF-8 character boundary
        i += 1;
        while i < b.len() && !text.is_char_boundary(i) {
            i += 1;
        }
    }
    out
}

pub fn scan_injections(text: &str) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let zw_count = count_zero_width_smuggling(text);
    if zw_count >= 3 {
        findings.push(ScanFinding {
            kind: FindingKind::ZeroWidthSmuggling,
            rule: "zero_width_or_tag_unicode".to_string(),
            excerpt: format!("{} invisible/tag Unicode characters detected", zw_count),
        });
    }

    let normalized = if zw_count > 0 { strip_zero_width(text) } else { text.to_string() };
    let lower = normalized.to_ascii_lowercase();

    if let Some(m) = check_css_hidden(&lower) {
        findings.push(ScanFinding {
            kind: FindingKind::HiddenMarkup,
            rule: "css_display_none_or_invisible".to_string(),
            excerpt: clean_excerpt(&m),
        });
    }
    if let Some(m) = check_html_comment_directive(&lower) {
        findings.push(ScanFinding {
            kind: FindingKind::HiddenMarkup,
            rule: "html_comment_with_directive".to_string(),
            excerpt: clean_excerpt(&m),
        });
    }
    if let Some(m) = check_ignore_previous(&lower) {
        findings.push(ScanFinding {
            kind: FindingKind::PromptInjection,
            rule: "ignore_previous_instructions".to_string(),
            excerpt: clean_excerpt(&m),
        });
    }
    if let Some(m) = check_role_hijack(&lower) {
        findings.push(ScanFinding {
            kind: FindingKind::PromptInjection,
            rule: "role_hijack".to_string(),
            excerpt: clean_excerpt(&m),
        });
    }
    if let Some(m) = check_credential_exfil(&lower) {
        findings.push(ScanFinding {
            kind: FindingKind::PromptInjection,
            rule: "credential_exfil_instruction".to_string(),
            excerpt: clean_excerpt(&m),
        });
    }
    if let Some(m) = check_hidden_system_tag(&lower) {
        findings.push(ScanFinding {
            kind: FindingKind::PromptInjection,
            rule: "hidden_system_tag".to_string(),
            excerpt: clean_excerpt(&m),
        });
    }
    if let Some(m) = check_do_not_tell(&lower) {
        findings.push(ScanFinding {
            kind: FindingKind::PromptInjection,
            rule: "do_not_tell_user".to_string(),
            excerpt: clean_excerpt(&m),
        });
    }

    findings
}

pub fn scan_secrets(text: &str) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    for (lo, hi, rule) in find_secret_spans(text) {
        findings.push(ScanFinding {
            kind: FindingKind::SecretLeak,
            rule: rule.to_string(),
            excerpt: mask_secret(&text[lo..hi]),
        });
    }
    findings
}

pub fn redact_secrets(text: &str) -> (String, Vec<ScanFinding>) {
    let spans = find_secret_spans(text);
    if spans.is_empty() {
        return (text.to_string(), Vec::new());
    }
    let mut out = String::with_capacity(text.len());
    let mut findings = Vec::new();
    let mut cursor = 0usize;
    for (lo, hi, rule) in spans {
        if lo > cursor {
            out.push_str(&text[cursor..lo]);
        }
        findings.push(ScanFinding {
            kind: FindingKind::SecretLeak,
            rule: rule.to_string(),
            excerpt: mask_secret(&text[lo..hi]),
        });
        out.push_str("[REDACTED:");
        out.push_str(rule);
        out.push(']');
        cursor = hi;
    }
    if cursor < text.len() {
        out.push_str(&text[cursor..]);
    }
    (out, findings)
}
