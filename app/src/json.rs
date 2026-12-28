// Copyright 2026 Prashant Deshpande
// SPDX-License-Identifier: Apache-2.0

//! Zero-dependency JSON value model, recursive parser, canonical serializer,
//! and pretty printer matching `mcplock` and `mcplock-blood`.

use std::collections::BTreeMap;

#[derive(Clone, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

impl Value {
    pub fn get(&self, key: &str) -> Option<&Value> {
        match self {
            Value::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Number(s) => s.parse::<u64>().ok(),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Number(s) => s.parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&BTreeMap<String, Value>> {
        match self {
            Value::Object(map) => Some(map),
            _ => None,
        }
    }

    /// Compact canonical JSON; BTreeMap keeps object keys sorted deterministically.
    pub fn to_canonical(&self) -> String {
        let mut out = String::new();
        write_compact(self, &mut out);
        out
    }

    /// Compute canonical JSON byte length without allocating an output String;
    /// stops counting as soon as `limit` is exceeded (returning a value > `limit`).
    pub fn canonical_len_bounded(&self, limit: usize) -> usize {
        let mut count = 0usize;
        let _ = exceeds_compact_len(self, limit, &mut count);
        count
    }

    pub fn to_pretty(&self) -> String {
        let mut out = String::new();
        write_pretty(self, 0, &mut out);
        out
    }

    pub fn collect_strings(&self, out: &mut Vec<String>) {
        match self {
            Value::Str(s) => out.push(s.clone()),
            Value::Array(items) => {
                for v in items {
                    v.collect_strings(out);
                }
            }
            Value::Object(map) => {
                for v in map.values() {
                    v.collect_strings(out);
                }
            }
            _ => {}
        }
    }

    pub fn map_strings<F>(&self, f: &mut F) -> Value
    where
        F: FnMut(&str) -> String,
    {
        match self {
            Value::Str(s) => Value::Str(f(s.as_str())),
            Value::Array(items) => {
                let mut next = Vec::with_capacity(items.len());
                for v in items {
                    next.push(v.map_strings(f));
                }
                Value::Array(next)
            }
            Value::Object(map) => {
                let mut next = BTreeMap::new();
                for (k, v) in map {
                    next.insert(k.clone(), v.map_strings(f));
                }
                Value::Object(next)
            }
            other => other.clone(),
        }
    }
}

pub fn obj_get_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

pub fn escape_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let code = c as u32;
                let hex = b"0123456789abcdef";
                out.push_str("\\u00");
                out.push(hex[((code >> 4) & 0x0f) as usize] as char);
                out.push(hex[(code & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn quote_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    escape_str(s, &mut out);
    out
}

fn escaped_str_len_exceeds(s: &str, limit: usize, count: &mut usize) -> bool {
    let bytes = s.as_bytes();
    // Escaping can only increase byte length; reject immediately if raw length exceeds limit.
    let min_len = count.saturating_add(2).saturating_add(bytes.len());
    if min_len > limit {
        *count = min_len;
        return true;
    }
    *count = count.saturating_add(2);
    let mut i = 0usize;
    let mut extra = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b >= 0x20 && b != b'"' && b != b'\\' {
            // Fast path: raw UTF-8 byte length equals escaped output byte length.
            i += 1;
            continue;
        }
        extra += match b {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' | 0x08 | 0x0c => 1,
            _ => 5, // \u00XX
        };
        if count.saturating_add(i + 1 + extra) > limit {
            *count = count.saturating_add(i + 1 + extra);
            return true;
        }
        i += 1;
    }
    *count = count.saturating_add(bytes.len().saturating_add(extra));
    *count > limit
}

fn exceeds_compact_len(v: &Value, limit: usize, count: &mut usize) -> bool {
    match v {
        Value::Null => {
            *count = count.saturating_add(4);
            *count > limit
        }
        Value::Bool(b) => {
            *count = count.saturating_add(if *b { 4 } else { 5 });
            *count > limit
        }
        Value::Number(n) => {
            *count = count.saturating_add(n.len());
            *count > limit
        }
        Value::Str(s) => escaped_str_len_exceeds(s.as_str(), limit, count),
        Value::Array(items) => {
            *count = count.saturating_add(2);
            if *count > limit {
                return true;
            }
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    *count = count.saturating_add(1);
                    if *count > limit {
                        return true;
                    }
                }
                if exceeds_compact_len(item, limit, count) {
                    return true;
                }
            }
            false
        }
        Value::Object(map) => {
            *count = count.saturating_add(2);
            if *count > limit {
                return true;
            }
            for (i, (k, val)) in map.iter().enumerate() {
                if i > 0 {
                    *count = count.saturating_add(1);
                    if *count > limit {
                        return true;
                    }
                }
                if escaped_str_len_exceeds(k.as_str(), limit, count) {
                    return true;
                }
                *count = count.saturating_add(1);
                if *count > limit {
                    return true;
                }
                if exceeds_compact_len(val, limit, count) {
                    return true;
                }
            }
            false
        }
    }
}

fn write_compact(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(n.as_str()),
        Value::Str(s) => escape_str(s.as_str(), out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            let mut first = true;
            for (k, val) in map {
                if !first {
                    out.push(',');
                }
                first = false;
                escape_str(k.as_str(), out);
                out.push(':');
                write_compact(val, out);
            }
            out.push('}');
        }
    }
}

fn push_indent(out: &mut String, depth: usize) {
    for _ in 0..depth {
        out.push_str("  ");
    }
}

fn write_pretty(v: &Value, depth: usize, out: &mut String) {
    match v {
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            for (i, item) in items.iter().enumerate() {
                push_indent(out, depth + 1);
                write_pretty(item, depth + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, depth);
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            out.push_str("{\n");
            let len = map.len();
            for (i, (k, val)) in map.iter().enumerate() {
                push_indent(out, depth + 1);
                escape_str(k.as_str(), out);
                out.push_str(": ");
                write_pretty(val, depth + 1, out);
                if i + 1 < len {
                    out.push(',');
                }
                out.push('\n');
            }
            push_indent(out, depth);
            out.push('}');
        }
        other => write_compact(other, out),
    }
}

const MAX_DEPTH: usize = 64;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.bytes.get(self.pos).copied()?;
        self.pos += 1;
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if b == b' ' || b == b'\t' || b == b'\r' || b == b'\n' {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn expect_bytes(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.pos + lit.len() > self.bytes.len() {
            return Err(format!("unexpected EOF at {}", self.pos));
        }
        if &self.bytes[self.pos..self.pos + lit.len()] != lit {
            return Err(format!("unexpected token at {}", self.pos));
        }
        self.pos += lit.len();
        Ok(())
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let mut val: u16 = 0;
        for _ in 0..4 {
            let b = self.bump().ok_or_else(|| format!("EOF in \\u escape at {}", self.pos))?;
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(format!("invalid hex digit at {}", self.pos)),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.bump() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        let mut out = String::new();
        loop {
            let b = self.bump().ok_or_else(|| "unterminated JSON string".to_string())?;
            if b == b'"' {
                return Ok(out);
            }
            if b == b'\\' {
                let esc = self.bump().ok_or_else(|| "unterminated escape".to_string())?;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&hi) {
                            self.expect_bytes(b"\\u")?;
                            let lo = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&lo) {
                                return Err(format!("invalid low surrogate at {}", self.pos));
                            }
                            let cp = 0x10000
                                + (((hi as u32) - 0xD800) << 10)
                                + ((lo as u32) - 0xDC00);
                            if let Some(ch) = char::from_u32(cp) {
                                out.push(ch);
                            } else {
                                return Err(format!("invalid unicode scalar at {}", self.pos));
                            }
                        } else if let Some(ch) = char::from_u32(hi as u32) {
                            out.push(ch);
                        } else {
                            return Err(format!("invalid unicode scalar at {}", self.pos));
                        }
                    }
                    _ => return Err(format!("invalid escape '\\{}' at {}", esc as char, self.pos)),
                }
            } else if b < 0x20 {
                return Err(format!("unescaped control byte at {}", self.pos));
            } else if b < 0x80 {
                out.push(b as char);
            } else {
                // Multi-byte UTF-8 sequence
                let start = self.pos - 1;
                let width = if (b & 0xE0) == 0xC0 {
                    2
                } else if (b & 0xF0) == 0xE0 {
                    3
                } else if (b & 0xF8) == 0xF0 {
                    4
                } else {
                    return Err(format!("invalid UTF-8 lead byte at {}", start));
                };
                if start + width > self.bytes.len() {
                    return Err(format!("truncated UTF-8 sequence at {}", start));
                }
                let slice = &self.bytes[start..start + width];
                let s = std::str::from_utf8(slice)
                    .map_err(|_| format!("invalid UTF-8 at {}", start))?;
                out.push_str(s);
                self.pos = start + width;
            }
        }
    }

    fn parse_number(&mut self) -> Result<String, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let mut digits = 0usize;
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
                digits += 1;
            } else {
                break;
            }
        }
        if digits == 0 {
            return Err(format!("invalid number at {}", start));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let mut frac = 0usize;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                    frac += 1;
                } else {
                    break;
                }
            }
            if frac == 0 {
                return Err(format!("invalid fraction at {}", self.pos));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let mut exp = 0usize;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                    exp += 1;
                } else {
                    break;
                }
            }
            if exp == 0 {
                return Err(format!("invalid exponent at {}", self.pos));
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| format!("invalid number bytes at {}", start))?;
        Ok(s.to_string())
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > MAX_DEPTH {
            return Err("JSON nesting depth exceeded".to_string());
        }
        self.skip_ws();
        match self.peek() {
            Some(b'n') => {
                self.expect_bytes(b"null")?;
                Ok(Value::Null)
            }
            Some(b't') => {
                self.expect_bytes(b"true")?;
                Ok(Value::Bool(true))
            }
            Some(b'f') => {
                self.expect_bytes(b"false")?;
                Ok(Value::Bool(false))
            }
            Some(b'"') => Ok(Value::Str(self.parse_string()?)),
            Some(b'-' | b'0'..=b'9') => Ok(Value::Number(self.parse_number()?)),
            Some(b'[') => {
                self.pos += 1;
                self.skip_ws();
                let mut items = Vec::new();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                loop {
                    let val = self.parse_value(depth + 1)?;
                    items.push(val);
                    self.skip_ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b']') => return Ok(Value::Array(items)),
                        _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                self.skip_ws();
                let mut map = BTreeMap::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                loop {
                    self.skip_ws();
                    let key = self.parse_string()?;
                    self.skip_ws();
                    if self.bump() != Some(b':') {
                        return Err(format!("expected ':' at {}", self.pos));
                    }
                    let val = self.parse_value(depth + 1)?;
                    map.insert(key, val);
                    self.skip_ws();
                    match self.bump() {
                        Some(b',') => continue,
                        Some(b'}') => return Ok(Value::Object(map)),
                        _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
                    }
                }
            }
            Some(b) => Err(format!("unexpected byte '{}' at {}", b as char, self.pos)),
            None => Err("unexpected EOF".to_string()),
        }
    }
}

pub fn parse(input: &str) -> Result<Value, String> {
    let mut p = Parser {
        bytes: input.as_bytes(),
        pos: 0,
    };
    let val = p.parse_value(0)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(format!("trailing bytes at {}", p.pos));
    }
    Ok(val)
}

pub fn parse_bytes(input: &[u8]) -> Result<Value, String> {
    let s = std::str::from_utf8(input).map_err(|_| "invalid UTF-8 JSON body".to_string())?;
    parse(s)
}
