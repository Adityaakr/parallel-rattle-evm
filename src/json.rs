//! Strict zero-dependency recursive-descent JSON parser for hardened HTTP/API input handling.
//!
//! Supports objects, arrays, strings (with all JSON escapes, including `\uXXXX`
//! and surrogate pairs), `true`/`false`/`null` and non-negative integers that fit
//! in `u64`. Fractions, exponents and negative numbers are rejected. Nesting is
//! limited to 32 levels so hostile input cannot exhaust the stack.

use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    U64(u64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            JsonValue::Object(map) => Some(map),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            JsonValue::U64(n) => Some(*n),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum JsonError {
    UnexpectedEof,
    UnexpectedChar(char, usize),
    InvalidEscape(usize),
    InvalidNumber(usize),
    TrailingData(usize),
    DepthLimitExceeded,
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonValue, JsonError> {
        self.skip_ws();
        if self.depth > 32 {
            return Err(JsonError::DepthLimitExceeded);
        }
        let b = self.peek().ok_or(JsonError::UnexpectedEof)?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.parse_literal(b"true", JsonValue::Bool(true)),
            b'f' => self.parse_literal(b"false", JsonValue::Bool(false)),
            b'n' => self.parse_literal(b"null", JsonValue::Null),
            b'0'..=b'9' => self.parse_u64().map(JsonValue::U64),
            c => Err(JsonError::UnexpectedChar(c as char, self.pos)),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(JsonError::UnexpectedChar(
                self.bytes[self.pos] as char,
                self.pos,
            ))
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, JsonError> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or(JsonError::UnexpectedEof)?;
        let text = std::str::from_utf8(digits).map_err(|_| JsonError::InvalidEscape(self.pos))?;
        let v = u32::from_str_radix(text, 16).map_err(|_| JsonError::InvalidEscape(self.pos))?;
        self.pos += 4;
        Ok(v)
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.peek() != Some(b'"') {
            return Err(JsonError::UnexpectedEof);
        }
        self.pos += 1;
        // Collect raw bytes so multi-byte UTF-8 sequences survive intact
        // (the input is a `&str`, so unescaped bytes are already valid UTF-8).
        let mut out: Vec<u8> = Vec::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => {
                    return String::from_utf8(out).map_err(|_| JsonError::InvalidEscape(self.pos));
                }
                b'\\' => {
                    let esc = *self.bytes.get(self.pos).ok_or(JsonError::UnexpectedEof)?;
                    self.pos += 1;
                    let ch = match esc {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hi = self.parse_hex4()?;
                            let code = if (0xd800..0xdc00).contains(&hi) {
                                // High surrogate: a `\uDC00`..`\uDFFF` low surrogate must follow.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(JsonError::InvalidEscape(self.pos));
                                }
                                self.pos += 2;
                                let lo = self.parse_hex4()?;
                                if !(0xdc00..0xe000).contains(&lo) {
                                    return Err(JsonError::InvalidEscape(self.pos));
                                }
                                0x10000 + ((hi - 0xd800) << 10) + (lo - 0xdc00)
                            } else {
                                hi
                            };
                            char::from_u32(code).ok_or(JsonError::InvalidEscape(self.pos))?
                        }
                        _ => return Err(JsonError::InvalidEscape(self.pos)),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                c if c < 0x20 => return Err(JsonError::UnexpectedChar(c as char, self.pos - 1)),
                c => out.push(c),
            }
        }
        Err(JsonError::UnexpectedEof)
    }

    fn parse_u64(&mut self) -> Result<u64, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(JsonError::InvalidNumber(start));
            }
            return Ok(0);
        }
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| JsonError::InvalidNumber(start))?;
        s.parse::<u64>().map_err(|_| JsonError::InvalidNumber(start))
    }

    fn parse_array(&mut self) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                Some(c) => return Err(JsonError::UnexpectedChar(c as char, self.pos)),
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, JsonError> {
        self.pos += 1;
        self.depth += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(match self.peek() {
                    Some(c) => JsonError::UnexpectedChar(c as char, self.pos),
                    None => JsonError::UnexpectedEof,
                });
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(match self.peek() {
                    Some(c) => JsonError::UnexpectedChar(c as char, self.pos),
                    None => JsonError::UnexpectedEof,
                });
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(map));
                }
                Some(c) => return Err(JsonError::UnexpectedChar(c as char, self.pos)),
                None => return Err(JsonError::UnexpectedEof),
            }
        }
    }
}

/// Parse a complete JSON value, rejecting malformed syntax or trailing characters.
pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let mut p = Parser::new(input);
    let val = p.parse_value()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(JsonError::TrailingData(p.pos));
    }
    Ok(val)
}
