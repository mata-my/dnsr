//! Recursive BIND block/statement syntax parser preserving every nested statement inside
//! `options`, `view`, and `zone` blocks without silently dropping unknown directives.

use super::lexer::{SourceLocation, Token};

#[derive(Debug, Clone)]
pub(crate) struct Statement {
    pub(crate) head: Vec<String>,
    pub(crate) body: Option<Vec<Statement>>,
    pub(crate) location: SourceLocation,
}

pub(crate) struct Parser<'a> {
    tokens: &'a [(Token, usize)],
    pos: usize,
    file: &'a str,
}

impl<'a> Parser<'a> {
    pub(crate) const fn new(tokens: &'a [(Token, usize)], file: &'a str) -> Self {
        Self {
            tokens,
            pos: 0,
            file,
        }
    }

    fn peek(&self) -> Option<&'a (Token, usize)> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<&'a (Token, usize)> {
        let tok = self.tokens.get(self.pos)?;
        self.pos = self.pos.saturating_add(1);
        Some(tok)
    }

    pub(crate) fn parse_statements(
        &mut self,
        stop_at_rbrace: bool,
    ) -> Result<Vec<Statement>, String> {
        let mut stmts = Vec::new();
        while let Some((tok, _)) = self.peek() {
            if matches!(tok, Token::RBrace) {
                if stop_at_rbrace {
                    let _ = self.next();
                    return Ok(stmts);
                }
                return Err(String::from("unexpected `}` at top level"));
            }
            if matches!(tok, Token::Semi) {
                let _ = self.next();
                continue;
            }
            let mut head = Vec::new();
            let mut body: Option<Vec<Statement>> = None;
            let mut start_line: Option<usize> = None;
            while let Some((t, tok_line)) = self.next() {
                if start_line.is_none() {
                    start_line = Some(*tok_line);
                }
                match t {
                    Token::Word(w) => head.push(w.clone()),
                    Token::Semi => break,
                    Token::LBrace => {
                        body = Some(self.parse_statements(true)?);
                        if matches!(self.peek(), Some((Token::Semi, _))) {
                            let _ = self.next();
                        }
                        break;
                    }
                    Token::RBrace => {
                        if stop_at_rbrace {
                            if !head.is_empty() {
                                stmts.push(Statement {
                                    head,
                                    body: None,
                                    location: SourceLocation {
                                        file: self.file.to_owned(),
                                        line: start_line.unwrap_or(1),
                                    },
                                });
                            }
                            return Ok(stmts);
                        }
                        return Err(String::from("unexpected `}` inside statement"));
                    }
                }
            }
            if !head.is_empty() {
                stmts.push(Statement {
                    head,
                    body,
                    location: SourceLocation {
                        file: self.file.to_owned(),
                        line: start_line.unwrap_or(1),
                    },
                });
            }
        }
        if stop_at_rbrace {
            return Err(String::from("unterminated `{ ... }` block in named.conf"));
        }
        Ok(stmts)
    }
}
