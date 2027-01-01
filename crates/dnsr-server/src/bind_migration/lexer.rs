//! Line-tracking tokenizer and source-location provenance for BIND configuration files.

use serde::Serialize;

/// Relative-to-root file and 1-based line provenance for parsed BIND items and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SourceLocation {
    /// Slash-normalized path relative to the audit bundle root.
    pub file: String,
    /// 1-based line number.
    pub line: usize,
}

impl std::fmt::Display for SourceLocation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.file, self.line)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Token {
    Word(String),
    LBrace,
    RBrace,
    Semi,
}

pub(crate) fn tokenize(input: &str) -> Result<Vec<(Token, usize)>, String> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let Some(&b) = bytes.get(i) else {
            break;
        };
        if b.is_ascii_whitespace() {
            if b == b'\n' {
                line = line.saturating_add(1);
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'#' {
            while i < bytes.len() && bytes.get(i) != Some(&b'\n') {
                i = i.saturating_add(1);
            }
            continue;
        }
        if b == b'/' {
            match bytes.get(i.saturating_add(1)) {
                Some(b'/') => {
                    i = i.saturating_add(2);
                    while i < bytes.len() && bytes.get(i) != Some(&b'\n') {
                        i = i.saturating_add(1);
                    }
                    continue;
                }
                Some(b'*') => {
                    i = i.saturating_add(2);
                    let mut closed = false;
                    while i < bytes.len() {
                        if bytes.get(i) == Some(&b'\n') {
                            line = line.saturating_add(1);
                        }
                        if bytes.get(i) == Some(&b'*')
                            && bytes.get(i.saturating_add(1)) == Some(&b'/')
                        {
                            i = i.saturating_add(2);
                            closed = true;
                            break;
                        }
                        i = i.saturating_add(1);
                    }
                    if !closed {
                        return Err(String::from("unterminated `/* ... */` block comment"));
                    }
                    continue;
                }
                _ => {}
            }
        }
        match b {
            b'{' => {
                tokens.push((Token::LBrace, line));
                i = i.saturating_add(1);
            }
            b'}' => {
                tokens.push((Token::RBrace, line));
                i = i.saturating_add(1);
            }
            b';' => {
                tokens.push((Token::Semi, line));
                i = i.saturating_add(1);
            }
            b'"' => {
                let start_line = line;
                i = i.saturating_add(1);
                let mut seg_start = i;
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let Some(&ch) = bytes.get(i) else {
                        break;
                    };
                    if ch == b'\n' {
                        line = line.saturating_add(1);
                    }
                    if ch == b'\\' {
                        if let Some(seg) = input.get(seg_start..i) {
                            s.push_str(seg);
                        }
                        if let Some(rest) = input.get(i.saturating_add(1)..)
                            && let Some(next_ch) = rest.chars().next()
                        {
                            if next_ch == '\n' {
                                line = line.saturating_add(1);
                            }
                            s.push(next_ch);
                            i = i.saturating_add(1).saturating_add(next_ch.len_utf8());
                            seg_start = i;
                            continue;
                        }
                        break;
                    }
                    if ch == b'"' {
                        if let Some(seg) = input.get(seg_start..i) {
                            s.push_str(seg);
                        }
                        i = i.saturating_add(1);
                        closed = true;
                        break;
                    }
                    i = i.saturating_add(1);
                }
                if !closed {
                    return Err(String::from("unterminated quoted string in named.conf"));
                }
                tokens.push((Token::Word(s), start_line));
            }
            _ => {
                let start = i;
                let start_line = line;
                while i < bytes.len() {
                    let Some(&ch) = bytes.get(i) else {
                        break;
                    };
                    if ch.is_ascii_whitespace()
                        || matches!(ch, b'{' | b'}' | b';' | b'"' | b'#')
                        || (ch == b'/'
                            && matches!(bytes.get(i.saturating_add(1)), Some(b'/' | b'*')))
                    {
                        break;
                    }
                    i = i.saturating_add(1);
                }
                if let Some(slice) = input.get(start..i) {
                    tokens.push((Token::Word(slice.to_owned()), start_line));
                }
            }
        }
    }
    Ok(tokens)
}
