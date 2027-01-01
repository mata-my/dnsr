//! Read-only multi-file BIND `named.conf` bundle auditor, risk assessor, migration completeness
//! reporter, and starter `dnsrd.toml` generator.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Component, Path, PathBuf};

use serde::Serialize;

use crate::args::BindAuditArgs;
use crate::run::{EXIT_OK, QueryOutcome};

const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_INCLUDE_FILES: usize = 256;
const MAX_INCLUDE_FILE_BYTES: u64 = 8 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CidrNet {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl CidrNet {
    fn parse(raw: &str) -> Option<Self> {
        let (addr_str, prefix_str) = match raw.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (raw, None),
        };
        let ip: IpAddr = addr_str.parse().ok()?;
        match ip {
            IpAddr::V4(v4) => {
                let prefix = match prefix_str {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 32,
                };
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                Some(Self::V4 {
                    network: u32::from(v4) & mask,
                    mask,
                })
            }
            IpAddr::V6(v6) => {
                let prefix = match prefix_str {
                    Some(p) => p.parse::<u8>().ok()?,
                    None => 128,
                };
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                Some(Self::V6 {
                    network: u128::from(v6) & mask,
                    mask,
                })
            }
        }
    }

    fn overlaps(self, other: Self) -> bool {
        match (self, other) {
            (
                Self::V4 {
                    network: a,
                    mask: ma,
                },
                Self::V4 {
                    network: b,
                    mask: mb,
                },
            ) => {
                let common = ma & mb;
                (a & common) == (b & common)
            }
            (
                Self::V6 {
                    network: a,
                    mask: ma,
                },
                Self::V6 {
                    network: b,
                    mask: mb,
                },
            ) => {
                let common = ma & mb;
                (a & common) == (b & common)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for CidrNet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match *self {
            Self::V4 { network, mask } => {
                write!(f, "{}/{}", Ipv4Addr::from(network), mask.count_ones())
            }
            Self::V6 { network, mask } => {
                write!(f, "{}/{}", Ipv6Addr::from(network), mask.count_ones())
            }
        }
    }
}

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

/// One classified entry inside [`MigrationCompleteness`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MigrationItem {
    /// Item category (`acl`, `key`, `view`, `zone`, `forwarder`, `shared_zone_set`, `directive`).
    pub category: String,
    /// Item identifier or directive name.
    pub name: String,
    /// Optional source location relative to `--root`.
    pub location: Option<SourceLocation>,
    /// Concise migration note or manual conversion guidance.
    pub note: String,
}

/// One missing include, cycle, path escape, limit violation, or undefined reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnresolvedDependency {
    /// Dependency error class (`missing_include`, `include_cycle`, `path_escape`,
    /// `include_limit`, `undefined_acl`, `unknown_tsig_key`).
    pub kind: String,
    /// Target path, ACL name, or TSIG key name.
    pub target: String,
    /// Source location of the offending statement.
    pub location: Option<SourceLocation>,
    /// Actionable explanation.
    pub detail: String,
}

/// Structured migration completeness breakdown emitted alongside [`BindAuditReport`].
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MigrationCompleteness {
    /// Configuration files read during audit (relative to `--root`).
    pub included_files: Vec<String>,
    /// Items mapped automatically into starter `dnsrd.toml`.
    pub supported_items: Vec<MigrationItem>,
    /// Directives requiring manual conversion, with exact `file:line` provenance.
    pub manual_conversion_items: Vec<MigrationItem>,
    /// Missing includes, cycles, escapes, limits, and undefined ACL/key references.
    pub unresolved_dependencies: Vec<UnresolvedDependency>,
    /// Percentage of tracked items mapped automatically (`0.0..=100.0`).
    pub completeness_pct: f64,
}

/// Structured output emitted by `dnsr bind-audit`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BindAuditReport {
    /// Schema version (`1`).
    pub schema_version: u32,
    /// Path inspected (read-only).
    pub source_path: String,
    /// Discovered top-level ACL definitions (raw entries preserved).
    pub acls: BTreeMap<String, Vec<String>>,
    /// Discovered TSIG keys (shared secrets are always redacted).
    pub keys: Vec<BindKeySummary>,
    /// Ordered views parsed from the configuration bundle.
    pub views: Vec<BindViewSummary>,
    /// Top-level zones defined outside any `view` block.
    pub top_level_zones: Vec<BindZoneSummary>,
    /// Zone origins referenced across two or more views (`[zone_sets]` candidates).
    pub shared_zones: Vec<SharedZoneCandidate>,
    /// Actionable migration diagnostics (shadowing, overlaps, unknown refs, includes).
    pub diagnostics: Vec<String>,
    /// Unrecognized or unsupported BIND directives encountered during audit.
    pub unsupported_directives: Vec<String>,
    /// Structured migration completeness report with `file:line` provenance.
    pub completeness: MigrationCompleteness,
    /// Comment-annotated starter `dnsrd.toml` skeleton derived from the parsed inventory.
    pub starter_toml: String,
}

/// Redacted summary of one BIND `key` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BindKeySummary {
    /// TSIG key owner name.
    pub name: String,
    /// Configured HMAC algorithm (`"unknown"` if omitted).
    pub algorithm: String,
    /// Always `true`; raw secrets are never stored or printed.
    pub secret_redacted: bool,
    /// Source location of this `key` block.
    pub location: Option<SourceLocation>,
}

/// Parsed inventory for one BIND `view` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BindViewSummary {
    /// View name.
    pub name: String,
    /// Expanded client selector entries (named ACLs expanded recursively).
    pub clients: Vec<String>,
    /// Expanded destination selector entries (named ACLs expanded recursively).
    pub destinations: Vec<String>,
    /// TSIG key names referenced inside `match-clients`.
    pub tsig_keys: Vec<String>,
    /// Optional `match-recursive-only` flag.
    pub match_recursive_only: Option<bool>,
    /// Optional `recursion` setting.
    pub recursion: Option<bool>,
    /// Upstream forwarders declared on the view (if any).
    pub forwarders: Vec<String>,
    /// RPZ zone names declared inside `response-policy`.
    pub rpz_zones: Vec<String>,
    /// Zones declared inside the view.
    pub zones: Vec<BindZoneSummary>,
    /// Source location of this `view` block.
    pub location: Option<SourceLocation>,
}

/// Summary of one BIND `zone` block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BindZoneSummary {
    /// Zone origin name.
    pub origin: String,
    /// Zone type (`primary`, `master`, `secondary`, `slave`, `forward`, etc.).
    pub zone_type: String,
    /// Optional master/backing file path.
    pub file: Option<String>,
    /// Zone-level forwarders (for `type forward` zones).
    pub forwarders: Vec<String>,
    /// Source location of this `zone` block.
    pub location: Option<SourceLocation>,
}

/// Zone origin referenced across two or more views (candidate for `[zone_sets]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SharedZoneCandidate {
    /// Normalized zone origin.
    pub origin: String,
    /// Views referencing this origin.
    pub views: Vec<String>,
    /// `true` when every referencing view uses the exact same backing file path.
    pub same_file: bool,
    /// Common backing file path when `same_file` is `true`.
    pub common_file: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Word(String),
    LBrace,
    RBrace,
    Semi,
}

fn tokenize(input: &str) -> Result<Vec<(Token, usize)>, String> {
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
        // Line comment `# ...`
        if b == b'#' {
            while i < bytes.len() && bytes.get(i) != Some(&b'\n') {
                i = i.saturating_add(1);
            }
            continue;
        }
        // Line comment `// ...` or block comment `/* ... */`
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
                let mut s = String::new();
                let mut closed = false;
                while i < bytes.len() {
                    let Some(&ch) = bytes.get(i) else {
                        break;
                    };
                    if ch == b'\n' {
                        line = line.saturating_add(1);
                    }
                    if ch == b'\\'
                        && let Some(&next) = bytes.get(i.saturating_add(1))
                    {
                        if next == b'\n' {
                            line = line.saturating_add(1);
                        }
                        s.push(char::from(next));
                        i = i.saturating_add(2);
                        continue;
                    }
                    if ch == b'"' {
                        i = i.saturating_add(1);
                        closed = true;
                        break;
                    }
                    s.push(char::from(ch));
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

#[derive(Debug, Clone)]
struct Statement {
    head: Vec<String>,
    body: Option<Vec<Statement>>,
    location: SourceLocation,
}

struct Parser<'a> {
    tokens: &'a [(Token, usize)],
    pos: usize,
    file: &'a str,
}

impl<'a> Parser<'a> {
    fn new(tokens: &'a [(Token, usize)], file: &'a str) -> Self {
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

    fn parse_statements(&mut self, stop_at_rbrace: bool) -> Result<Vec<Statement>, String> {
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

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn format_relative_path(root: &Path, path: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.to_string_lossy().replace('\\', "/")
}

struct IncludeLoader {
    root_canon: PathBuf,
    active_stack: Vec<PathBuf>,
    included_files: Vec<String>,
    included_set: BTreeSet<String>,
    files_loaded: usize,
    unresolved: Vec<UnresolvedDependency>,
    diagnostics: Vec<String>,
}

impl IncludeLoader {
    fn new(root_canon: PathBuf) -> Self {
        Self {
            root_canon,
            active_stack: Vec::new(),
            included_files: Vec::new(),
            included_set: BTreeSet::new(),
            files_loaded: 0,
            unresolved: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn load_file(
        &mut self,
        candidate: &Path,
        raw_target: &str,
        include_loc: Option<&SourceLocation>,
        depth: usize,
    ) -> Result<Vec<Statement>, String> {
        let canon = match fs::canonicalize(candidate) {
            Ok(p) => p,
            Err(_) => {
                let lex = normalize_lexical(candidate);
                let is_escape = !lex.starts_with(&self.root_canon);
                let (kind, detail) = if is_escape {
                    (
                        "path_escape",
                        format!("include `{raw_target}` escapes root directory"),
                    )
                } else {
                    (
                        "missing_include",
                        format!("included file `{raw_target}` was not found"),
                    )
                };
                if let Some(loc) = include_loc {
                    self.diagnostics.push(format!("{loc}: {detail}"));
                } else {
                    self.diagnostics.push(detail.clone());
                }
                self.unresolved.push(UnresolvedDependency {
                    kind: String::from(kind),
                    target: raw_target.to_owned(),
                    location: include_loc.cloned(),
                    detail,
                });
                return Ok(Vec::new());
            }
        };

        if !canon.starts_with(&self.root_canon) {
            let detail = format!("include `{raw_target}` escapes root directory");
            if let Some(loc) = include_loc {
                self.diagnostics.push(format!("{loc}: {detail}"));
            } else {
                self.diagnostics.push(detail.clone());
            }
            self.unresolved.push(UnresolvedDependency {
                kind: String::from("path_escape"),
                target: raw_target.to_owned(),
                location: include_loc.cloned(),
                detail,
            });
            return Ok(Vec::new());
        }

        let rel_name = format_relative_path(&self.root_canon, &canon);

        if self.active_stack.contains(&canon) {
            let mut chain: Vec<String> = self
                .active_stack
                .iter()
                .map(|p| format_relative_path(&self.root_canon, p))
                .collect();
            chain.push(rel_name.clone());
            let detail = format!("include cycle detected: {}", chain.join(" -> "));
            if let Some(loc) = include_loc {
                self.diagnostics.push(format!("{loc}: {detail}"));
            } else {
                self.diagnostics.push(detail.clone());
            }
            self.unresolved.push(UnresolvedDependency {
                kind: String::from("include_cycle"),
                target: rel_name,
                location: include_loc.cloned(),
                detail,
            });
            return Ok(Vec::new());
        }

        if depth > MAX_INCLUDE_DEPTH {
            let detail =
                format!("include `{raw_target}` exceeds max include depth {MAX_INCLUDE_DEPTH}");
            self.unresolved.push(UnresolvedDependency {
                kind: String::from("include_limit"),
                target: rel_name,
                location: include_loc.cloned(),
                detail: detail.clone(),
            });
            self.diagnostics.push(detail);
            return Ok(Vec::new());
        }

        if self.files_loaded >= MAX_INCLUDE_FILES {
            let detail = format!(
                "include `{raw_target}` exceeds max included file count {MAX_INCLUDE_FILES}"
            );
            self.unresolved.push(UnresolvedDependency {
                kind: String::from("include_limit"),
                target: rel_name,
                location: include_loc.cloned(),
                detail: detail.clone(),
            });
            self.diagnostics.push(detail);
            return Ok(Vec::new());
        }

        let meta = fs::metadata(&canon)
            .map_err(|err| format!("failed to stat `{}`: {err}", canon.display()))?;
        if meta.len() > MAX_INCLUDE_FILE_BYTES {
            let detail = format!(
                "include `{raw_target}` exceeds max file size {MAX_INCLUDE_FILE_BYTES} bytes"
            );
            self.unresolved.push(UnresolvedDependency {
                kind: String::from("include_limit"),
                target: rel_name,
                location: include_loc.cloned(),
                detail: detail.clone(),
            });
            self.diagnostics.push(detail);
            return Ok(Vec::new());
        }

        let bytes = fs::read(&canon)
            .map_err(|err| format!("failed to read `{}`: {err}", canon.display()))?;
        if bytes.len() as u64 > MAX_INCLUDE_FILE_BYTES {
            let detail = format!(
                "include `{raw_target}` exceeds max file size {MAX_INCLUDE_FILE_BYTES} bytes"
            );
            self.unresolved.push(UnresolvedDependency {
                kind: String::from("include_limit"),
                target: rel_name,
                location: include_loc.cloned(),
                detail: detail.clone(),
            });
            self.diagnostics.push(detail);
            return Ok(Vec::new());
        }
        let text = String::from_utf8(bytes)
            .map_err(|err| format!("file `{rel_name}` is not valid UTF-8: {err}"))?;

        self.files_loaded = self.files_loaded.saturating_add(1);
        if self.included_set.insert(rel_name.clone()) {
            self.included_files.push(rel_name.clone());
        }
        self.active_stack.push(canon.clone());
        let parent_dir = canon.parent().unwrap_or(&self.root_canon).to_path_buf();
        let tokens = tokenize(&text).map_err(|err| format!("{rel_name}: {err}"))?;
        let mut parser = Parser::new(&tokens, &rel_name);
        let parsed = parser
            .parse_statements(false)
            .map_err(|err| format!("{rel_name}: {err}"))?;
        let expanded = self.expand_statements(parsed, &parent_dir, depth)?;
        let _ = self.active_stack.pop();
        Ok(expanded)
    }

    fn expand_statements(
        &mut self,
        stmts: Vec<Statement>,
        current_dir: &Path,
        depth: usize,
    ) -> Result<Vec<Statement>, String> {
        let mut out = Vec::with_capacity(stmts.len());
        for mut stmt in stmts {
            if stmt.head.first().is_some_and(|kw| kw == "include") {
                let raw_target = stmt.head.get(1).map_or("", String::as_str);
                if raw_target.is_empty() {
                    let detail = String::from("include directive is missing a file path");
                    self.unresolved.push(UnresolvedDependency {
                        kind: String::from("missing_include"),
                        target: String::new(),
                        location: Some(stmt.location.clone()),
                        detail: detail.clone(),
                    });
                    self.diagnostics
                        .push(format!("{}: {detail}", stmt.location));
                    continue;
                }
                let target_path = Path::new(raw_target);
                let candidate = if target_path.is_absolute() {
                    target_path.to_path_buf()
                } else {
                    current_dir.join(target_path)
                };
                let included = self.load_file(
                    &candidate,
                    raw_target,
                    Some(&stmt.location),
                    depth.saturating_add(1),
                )?;
                out.extend(included);
                continue;
            }
            if let Some(body) = stmt.body.take() {
                stmt.body = Some(self.expand_statements(body, current_dir, depth)?);
            }
            out.push(stmt);
        }
        Ok(out)
    }
}

fn parse_yes_no(val: &str) -> Option<bool> {
    match val.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn flatten_statement_words(stmts: &[Statement]) -> Vec<String> {
    let mut out = Vec::new();
    for s in stmts {
        out.push(s.head.join(" "));
    }
    out
}

fn parse_zone_stmt(stmt: &Statement) -> BindZoneSummary {
    let origin = stmt.head.get(1).cloned().unwrap_or_default();
    let mut zone_type = String::from("unknown");
    let mut file: Option<String> = None;
    let mut forwarders = Vec::new();
    if let Some(ref body) = stmt.body {
        for sub in body {
            match sub.head.first().map(String::as_str) {
                Some("type") => {
                    if let Some(t) = sub.head.get(1) {
                        zone_type = t.to_ascii_lowercase();
                    }
                }
                Some("file") => {
                    if let Some(f) = sub.head.get(1) {
                        file = Some(f.clone());
                    }
                }
                Some("forwarders") => {
                    if let Some(ref fbody) = sub.body {
                        forwarders = flatten_statement_words(fbody);
                    }
                }
                _ => {}
            }
        }
    }
    BindZoneSummary {
        origin,
        zone_type,
        file,
        forwarders,
        location: Some(stmt.location.clone()),
    }
}

fn directive_guidance(kw: &str) -> &'static str {
    match kw {
        "dns64" => "Map to `[dns64]` prefix synthesis configuration in `dnsrd.toml`.",
        "rate-limit" => "Map to `[security.rrl]` response rate limiting settings.",
        "include" => "Pass `--root <DIR>` to expand recursive `include` directives safely.",
        "controls" | "rndc" => "Replace with `dnsrd` authenticated admin HTTP endpoint.",
        _ => "Review directive manually and map to the nearest `dnsrd.toml` equivalent.",
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_match_entries(
    raw_entries: &[String],
    acls: &BTreeMap<String, Vec<String>>,
    known_keys: &BTreeSet<String>,
    visited: &mut BTreeSet<String>,
    out_addrs: &mut Vec<String>,
    out_keys: &mut Vec<String>,
    diagnostics: &mut Vec<String>,
    unresolved: &mut Vec<UnresolvedDependency>,
    view_name: &str,
    clause: &str,
    loc: &SourceLocation,
) {
    for entry in raw_entries {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.first().is_some_and(|p| p.eq_ignore_ascii_case("key"))
            && let Some(key_name) = parts.get(1)
        {
            let k = (*key_name).to_owned();
            if !known_keys.contains(&k) {
                let detail =
                    format!("view `{view_name}` `{clause}` references unknown TSIG key `{k}`");
                diagnostics.push(format!("{loc}: {detail}"));
                unresolved.push(UnresolvedDependency {
                    kind: String::from("unknown_tsig_key"),
                    target: k.clone(),
                    location: Some(loc.clone()),
                    detail,
                });
            }
            if !out_keys.contains(&k) {
                out_keys.push(k);
            }
            continue;
        }
        if let Some(acl_entries) = acls.get(trimmed) {
            if visited.insert(trimmed.to_owned()) {
                expand_match_entries(
                    acl_entries,
                    acls,
                    known_keys,
                    visited,
                    out_addrs,
                    out_keys,
                    diagnostics,
                    unresolved,
                    view_name,
                    clause,
                    loc,
                );
                visited.remove(trimmed);
            } else {
                diagnostics.push(format!(
                    "{loc}: view `{view_name}` `{clause}` has cyclic ACL reference `{trimmed}`"
                ));
            }
            continue;
        }
        if !matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "any" | "none" | "localhost" | "localnets"
        ) && parse_ip_or_net(trimmed).is_none()
            && !trimmed.starts_with('!')
        {
            let detail = format!(
                "view `{view_name}` `{clause}` references unknown ACL or non-CIDR token `{trimmed}`"
            );
            diagnostics.push(format!("{loc}: {detail}"));
            unresolved.push(UnresolvedDependency {
                kind: String::from("undefined_acl"),
                target: trimmed.to_owned(),
                location: Some(loc.clone()),
                detail,
            });
        }
        out_addrs.push(trimmed.to_owned());
    }
}

fn parse_ip_or_net(raw: &str) -> Option<CidrNet> {
    if raw.eq_ignore_ascii_case("any") {
        return CidrNet::parse("0.0.0.0/0");
    }
    CidrNet::parse(raw)
}

fn normalize_origin(raw: &str) -> String {
    let mut s = raw.trim().to_ascii_lowercase();
    if !s.is_empty() && !s.ends_with('.') {
        s.push('.');
    }
    s
}

fn sanitize_toml_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        String::from("view")
    } else {
        out
    }
}

fn build_starter_toml(
    keys: &[BindKeySummary],
    views: &[BindViewSummary],
    top_level_zones: &[BindZoneSummary],
    shared_zones: &[SharedZoneCandidate],
) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Generated read-only starter skeleton from `dnsr bind-audit`."
    );
    let _ = writeln!(
        out,
        "# Review selectors, replace secret placeholders, and verify paths before deployment."
    );
    let _ = writeln!(out, "schema_version = 1\n");
    let _ = writeln!(out, "[listeners]");
    let _ = writeln!(out, "udp = [\"127.0.0.1:5353\"]");
    let _ = writeln!(out, "tcp = [\"127.0.0.1:5353\"]\n");

    let dedup_shared: Vec<&SharedZoneCandidate> = shared_zones
        .iter()
        .filter(|s| s.same_file && s.common_file.is_some())
        .collect();
    let shared_set: BTreeSet<&str> = dedup_shared.iter().map(|s| s.origin.as_str()).collect();
    if !dedup_shared.is_empty() {
        for s in &dedup_shared {
            let file = s.common_file.as_deref().unwrap_or("ZONE_FILE");
            let _ = writeln!(out, "[[zone_sets.shared]]");
            let _ = writeln!(out, "origin = \"{}\"", s.origin);
            let _ = writeln!(out, "file = \"{file}\"\n");
        }
    }

    for k in keys {
        let _ = writeln!(out, "[[tsig_keys]]");
        let _ = writeln!(out, "name = \"{}\"", normalize_origin(&k.name));
        let _ = writeln!(out, "algorithm = \"{}\"", k.algorithm);
        let _ = writeln!(out, "secret_b64 = \"REPLACE_WITH_SECRET_B64\"\n");
    }

    if views.is_empty() {
        let _ = writeln!(out, "[[views]]");
        let _ = writeln!(out, "name = \"default\"");
        let _ = writeln!(out, "default = true\n");
        for z in top_level_zones {
            let _ = writeln!(out, "[[views.zones]]");
            let _ = writeln!(out, "origin = \"{}\"", normalize_origin(&z.origin));
            let _ = writeln!(
                out,
                "file = \"{}\"\n",
                z.file.as_deref().unwrap_or("ZONE_FILE")
            );
        }
        return out;
    }

    for v in views {
        let _ = writeln!(out, "[[views]]");
        let _ = writeln!(out, "name = \"{}\"", sanitize_toml_ident(&v.name));
        let cidrs: Vec<String> = v
            .clients
            .iter()
            .filter_map(|c| {
                if c.eq_ignore_ascii_case("any") {
                    None
                } else {
                    parse_ip_or_net(c).map(|n| format!("\"{n}\""))
                }
            })
            .collect();
        let is_default = v.clients.iter().any(|c| c.eq_ignore_ascii_case("any"))
            && v.destinations.is_empty()
            && v.tsig_keys.is_empty()
            && v.match_recursive_only != Some(true);
        if is_default {
            let _ = writeln!(out, "default = true");
        } else {
            if !cidrs.is_empty() {
                let _ = writeln!(out, "match_clients = [{}]", cidrs.join(", "));
            }
            let dests: Vec<String> = v
                .destinations
                .iter()
                .filter_map(|d| parse_ip_or_net(d).map(|n| format!("\"{n}\"")))
                .collect();
            if !dests.is_empty() {
                let _ = writeln!(out, "match_destinations = [{}]", dests.join(", "));
            }
            if !v.tsig_keys.is_empty() {
                let klist: Vec<String> = v
                    .tsig_keys
                    .iter()
                    .map(|k| format!("\"{}\"", normalize_origin(k)))
                    .collect();
                let _ = writeln!(out, "match_tsig_keys = [{}]", klist.join(", "));
            }
            if v.match_recursive_only == Some(true) {
                let _ = writeln!(out, "match_recursive_only = true");
            }
        }
        let uses_shared = v
            .zones
            .iter()
            .any(|z| shared_set.contains(normalize_origin(&z.origin).as_str()));
        if uses_shared {
            let _ = writeln!(out, "zone_sets = [\"shared\"]");
        }
        if let Some(rec) = v.recursion {
            let _ = writeln!(out, "\n[views.resolution]");
            let _ = writeln!(out, "recursion = {rec}");
        }
        let _ = writeln!(out);
        for z in &v.zones {
            let norm = normalize_origin(&z.origin);
            if uses_shared && shared_set.contains(norm.as_str()) {
                continue;
            }
            if z.zone_type == "forward" {
                let _ = writeln!(
                    out,
                    "# TODO: migrate forward zone `{norm}` -> forwarding group {:?}",
                    z.forwarders
                );
                continue;
            }
            let _ = writeln!(out, "[[views.zones]]");
            let _ = writeln!(out, "origin = \"{norm}\"");
            let _ = writeln!(
                out,
                "file = \"{}\"\n",
                z.file.as_deref().unwrap_or("ZONE_FILE")
            );
        }
    }
    out
}

fn analyze_statements(
    source_path: &str,
    top_stmts: &[Statement],
    included_files: Vec<String>,
    mut diagnostics: Vec<String>,
    mut unresolved: Vec<UnresolvedDependency>,
    includes_followed: bool,
) -> BindAuditReport {
    let mut acls: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut keys: Vec<BindKeySummary> = Vec::new();
    let mut known_keys: BTreeSet<String> = BTreeSet::new();
    let mut unsupported_set: BTreeSet<String> = BTreeSet::new();
    let mut supported_items: Vec<MigrationItem> = Vec::new();
    let mut manual_items: Vec<MigrationItem> = Vec::new();
    let mut top_level_zones: Vec<BindZoneSummary> = Vec::new();

    // Pass 1: collect ACLs and keys first across the full flattened bundle.
    for stmt in top_stmts {
        match stmt.head.first().map(String::as_str) {
            Some("acl") => {
                if let Some(name) = stmt.head.get(1)
                    && let Some(ref body) = stmt.body
                {
                    acls.insert(name.clone(), flatten_statement_words(body));
                    supported_items.push(MigrationItem {
                        category: String::from("acl"),
                        name: name.clone(),
                        location: Some(stmt.location.clone()),
                        note: String::from("Expanded into view selector CIDRs."),
                    });
                }
            }
            Some("key") => {
                if let Some(name) = stmt.head.get(1) {
                    let mut algorithm = String::from("unknown");
                    if let Some(ref body) = stmt.body {
                        for sub in body {
                            if sub.head.first().is_some_and(|w| w == "algorithm")
                                && let Some(alg) = sub.head.get(1)
                            {
                                algorithm = alg.to_ascii_lowercase();
                            }
                        }
                    }
                    known_keys.insert(name.clone());
                    keys.push(BindKeySummary {
                        name: name.clone(),
                        algorithm: algorithm.clone(),
                        secret_redacted: true,
                        location: Some(stmt.location.clone()),
                    });
                    supported_items.push(MigrationItem {
                        category: String::from("key"),
                        name: name.clone(),
                        location: Some(stmt.location.clone()),
                        note: format!(
                            "Mapped to `[[tsig_keys]]` placeholder ({algorithm}; secret redacted)."
                        ),
                    });
                }
            }
            Some("include") if !includes_followed => {
                unsupported_set.insert(String::from("include"));
                let target = stmt.head.get(1).map_or("<unknown>", String::as_str);
                let detail = format!(
                    "directive `include \"{target}\"` was not followed (read-only single-file audit)"
                );
                diagnostics.push(format!("{}: {detail}", stmt.location));
                manual_items.push(MigrationItem {
                    category: String::from("directive"),
                    name: format!("include \"{target}\""),
                    location: Some(stmt.location.clone()),
                    note: String::from(directive_guidance("include")),
                });
                unresolved.push(UnresolvedDependency {
                    kind: String::from("missing_include"),
                    target: target.to_owned(),
                    location: Some(stmt.location.clone()),
                    detail,
                });
            }
            Some("options") => {
                if let Some(ref body) = stmt.body {
                    for sub in body {
                        let kw = sub.head.first().map_or("", String::as_str);
                        if !matches!(
                            kw,
                            "directory"
                                | "pid-file"
                                | "listen-on"
                                | "listen-on-v6"
                                | "allow-query"
                                | "allow-recursion"
                                | "recursion"
                                | "forwarders"
                                | "forward"
                                | "response-policy"
                                | "minimal-responses"
                                | "dnssec-validation"
                                | "notify"
                                | "dump-file"
                                | "statistics-file"
                                | "memstatistics-file"
                                | "session-keyfile"
                        ) && !kw.is_empty()
                        {
                            unsupported_set.insert(kw.to_owned());
                            manual_items.push(MigrationItem {
                                category: String::from("directive"),
                                name: kw.to_owned(),
                                location: Some(sub.location.clone()),
                                note: String::from(directive_guidance(kw)),
                            });
                        }
                    }
                }
            }
            Some("view") | Some("zone") | Some("controls") | Some("logging") | Some("include") => {}
            Some(other) => {
                unsupported_set.insert(other.to_owned());
                manual_items.push(MigrationItem {
                    category: String::from("directive"),
                    name: other.to_owned(),
                    location: Some(stmt.location.clone()),
                    note: String::from(directive_guidance(other)),
                });
            }
            None => {}
        }
    }

    // Pass 2: parse views and top-level zones with cross-file expanded ACLs and TSIG keys.
    let mut views: Vec<BindViewSummary> = Vec::new();
    for stmt in top_stmts {
        match stmt.head.first().map(String::as_str) {
            Some("zone") => {
                let z = parse_zone_stmt(stmt);
                supported_items.push(MigrationItem {
                    category: String::from("zone"),
                    name: normalize_origin(&z.origin),
                    location: z.location.clone(),
                    note: format!("Top-level zone ({}).", z.zone_type),
                });
                top_level_zones.push(z);
            }
            Some("view") => {
                let name = stmt.head.get(1).cloned().unwrap_or_default();
                let mut raw_clients = Vec::new();
                let mut raw_dests = Vec::new();
                let mut match_recursive_only: Option<bool> = None;
                let mut recursion: Option<bool> = None;
                let mut forwarders = Vec::new();
                let mut rpz_zones = Vec::new();
                let mut zones = Vec::new();
                let mut clients_loc = stmt.location.clone();
                let mut dests_loc = stmt.location.clone();

                if let Some(ref body) = stmt.body {
                    for sub in body {
                        match sub.head.first().map(String::as_str) {
                            Some("match-clients") => {
                                clients_loc = sub.location.clone();
                                if let Some(ref mbody) = sub.body {
                                    raw_clients.extend(flatten_statement_words(mbody));
                                }
                            }
                            Some("match-destinations") => {
                                dests_loc = sub.location.clone();
                                if let Some(ref mbody) = sub.body {
                                    raw_dests.extend(flatten_statement_words(mbody));
                                }
                            }
                            Some("match-recursive-only") => {
                                if let Some(v) = sub.head.get(1) {
                                    match_recursive_only = parse_yes_no(v);
                                }
                            }
                            Some("recursion") => {
                                if let Some(v) = sub.head.get(1) {
                                    recursion = parse_yes_no(v);
                                }
                            }
                            Some("forwarders") => {
                                if let Some(ref fbody) = sub.body {
                                    let f = flatten_statement_words(fbody);
                                    supported_items.push(MigrationItem {
                                        category: String::from("forwarder"),
                                        name: format!("{name}:forwarders"),
                                        location: Some(sub.location.clone()),
                                        note: format!("Mapped {} upstream forwarder(s).", f.len()),
                                    });
                                    forwarders.extend(f);
                                }
                            }
                            Some("response-policy") => {
                                if let Some(ref rbody) = sub.body {
                                    for rsub in rbody {
                                        if rsub.head.first().is_some_and(|w| w == "zone")
                                            && let Some(zname) = rsub.head.get(1)
                                        {
                                            rpz_zones.push(zname.clone());
                                        }
                                    }
                                }
                            }
                            Some("zone") => {
                                let z = parse_zone_stmt(sub);
                                supported_items.push(MigrationItem {
                                    category: String::from("zone"),
                                    name: format!("{name}:{}", normalize_origin(&z.origin)),
                                    location: z.location.clone(),
                                    note: format!("View zone ({}).", z.zone_type),
                                });
                                zones.push(z);
                            }
                            Some(
                                "allow-query" | "allow-recursion" | "allow-transfer" | "forward"
                                | "minimal-responses" | "include",
                            ) => {}
                            Some(other) => {
                                unsupported_set.insert(other.to_owned());
                                manual_items.push(MigrationItem {
                                    category: String::from("directive"),
                                    name: format!("{name}:{other}"),
                                    location: Some(sub.location.clone()),
                                    note: String::from(directive_guidance(other)),
                                });
                            }
                            None => {}
                        }
                    }
                }

                let mut clients = Vec::new();
                let mut tsig_keys = Vec::new();
                let mut visited = BTreeSet::new();
                expand_match_entries(
                    &raw_clients,
                    &acls,
                    &known_keys,
                    &mut visited,
                    &mut clients,
                    &mut tsig_keys,
                    &mut diagnostics,
                    &mut unresolved,
                    &name,
                    "match-clients",
                    &clients_loc,
                );

                let mut destinations = Vec::new();
                let mut ignored_dest_keys = Vec::new();
                visited.clear();
                expand_match_entries(
                    &raw_dests,
                    &acls,
                    &known_keys,
                    &mut visited,
                    &mut destinations,
                    &mut ignored_dest_keys,
                    &mut diagnostics,
                    &mut unresolved,
                    &name,
                    "match-destinations",
                    &dests_loc,
                );

                supported_items.push(MigrationItem {
                    category: String::from("view"),
                    name: name.clone(),
                    location: Some(stmt.location.clone()),
                    note: format!("Mapped view with {} zone(s).", zones.len()),
                });

                views.push(BindViewSummary {
                    name,
                    clients,
                    destinations,
                    tsig_keys,
                    match_recursive_only,
                    recursion,
                    forwarders,
                    rpz_zones,
                    zones,
                    location: Some(stmt.location.clone()),
                });
            }
            _ => {}
        }
    }

    // Shared zone deduplication candidates (`>= 2` views).
    let mut zone_usage: BTreeMap<String, Vec<(String, Option<String>)>> = BTreeMap::new();
    for v in &views {
        for z in &v.zones {
            if z.zone_type == "forward" {
                continue;
            }
            zone_usage
                .entry(normalize_origin(&z.origin))
                .or_default()
                .push((v.name.clone(), z.file.clone()));
        }
    }
    let mut shared_zones = Vec::new();
    for (origin, refs) in zone_usage {
        if refs.len() < 2 {
            continue;
        }
        let first_file = refs.first().and_then(|(_, f)| f.clone());
        let same_file =
            first_file.is_some() && refs.iter().all(|(_, f)| f.as_ref() == first_file.as_ref());
        let view_names: Vec<String> = refs.into_iter().map(|(vn, _)| vn).collect();
        if same_file {
            supported_items.push(MigrationItem {
                category: String::from("shared_zone_set"),
                name: origin.clone(),
                location: None,
                note: format!(
                    "Shared across {} views; deduplicated under `[[zone_sets.shared]]`.",
                    view_names.len()
                ),
            });
        }
        shared_zones.push(SharedZoneCandidate {
            origin,
            views: view_names,
            same_file,
            common_file: if same_file { first_file } else { None },
        });
    }

    // Detect shadowing / overlapping CIDRs across ordered views.
    let mut seen_catch_all: Option<String> = None;
    for (idx, v) in views.iter().enumerate() {
        if let Some(ref earlier) = seen_catch_all {
            diagnostics.push(format!(
                "view `{}` is shadowed by earlier catch-all view `{earlier}`",
                v.name
            ));
        }
        let is_catch_all = v.clients.iter().any(|c| c.eq_ignore_ascii_case("any"))
            && v.destinations.is_empty()
            && v.tsig_keys.is_empty()
            && v.match_recursive_only != Some(true);
        if is_catch_all && seen_catch_all.is_none() {
            seen_catch_all = Some(v.name.clone());
        }
        let cur_nets: Vec<CidrNet> = v
            .clients
            .iter()
            .filter_map(|c| parse_ip_or_net(c))
            .collect();
        for earlier in views.iter().take(idx) {
            if !v.tsig_keys.is_empty()
                || !earlier.tsig_keys.is_empty()
                || v.match_recursive_only != earlier.match_recursive_only
            {
                continue;
            }
            let prev_nets: Vec<CidrNet> = earlier
                .clients
                .iter()
                .filter_map(|c| parse_ip_or_net(c))
                .collect();
            let overlaps = cur_nets
                .iter()
                .any(|cn| prev_nets.iter().any(|pn| pn.overlaps(*cn)));
            if overlaps && seen_catch_all.as_deref() != Some(earlier.name.as_str()) {
                diagnostics.push(format!(
                    "view `{}` has client CIDRs overlapping earlier view `{}` (first-match order applies)",
                    v.name, earlier.name
                ));
            }
        }
    }

    let total_tracked = supported_items
        .len()
        .saturating_add(manual_items.len())
        .saturating_add(unresolved.len());
    let completeness_pct = if total_tracked == 0 {
        100.0
    } else {
        ((supported_items.len() as f64) / (total_tracked as f64) * 1000.0).round() / 10.0
    };

    let starter_toml = build_starter_toml(&keys, &views, &top_level_zones, &shared_zones);
    BindAuditReport {
        schema_version: 1,
        source_path: source_path.to_owned(),
        acls,
        keys,
        views,
        top_level_zones,
        shared_zones,
        diagnostics,
        unsupported_directives: unsupported_set.into_iter().collect(),
        completeness: MigrationCompleteness {
            included_files,
            supported_items,
            manual_conversion_items: manual_items,
            unresolved_dependencies: unresolved,
            completeness_pct,
        },
        starter_toml,
    }
}

/// Parses raw single-file BIND `named.conf` text into a structured [`BindAuditReport`] with
/// secrets redacted (does not touch the filesystem to follow `include` directives).
#[cfg(test)]
pub fn audit_named_conf(source_path: &str, text: &str) -> Result<BindAuditReport, String> {
    let tokens = tokenize(text)?;
    let mut parser = Parser::new(&tokens, source_path);
    let top_stmts = parser.parse_statements(false)?;
    Ok(analyze_statements(
        source_path,
        &top_stmts,
        vec![source_path.to_owned()],
        Vec::new(),
        Vec::new(),
        false,
    ))
}

/// Audits a multi-file BIND configuration bundle bounded strictly within `root`.
///
/// Recursively follows `include "..."` directives at top level and inside `view { ... }` blocks,
/// rejecting path traversals, symlink escapes, cycles, and oversized/deep bundles while recording
/// exact relative-to-root `file:line` provenance.
pub fn audit_named_conf_bundle(
    named_conf: &Path,
    root: Option<&Path>,
) -> Result<BindAuditReport, String> {
    let root_path = match root {
        Some(r) => r.to_path_buf(),
        None => named_conf
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf),
    };
    let root_canon = fs::canonicalize(&root_path).map_err(|err| {
        format!(
            "failed to canonicalize root `{}`: {err}",
            root_path.display()
        )
    })?;
    let mut loader = IncludeLoader::new(root_canon.clone());
    let entry_raw = named_conf.display().to_string();
    let stmts = loader.load_file(named_conf, &entry_raw, None, 0)?;
    if loader.files_loaded == 0 && !loader.unresolved.is_empty() {
        return Err(format!(
            "failed to read `{}`: {}",
            named_conf.display(),
            loader
                .unresolved
                .first()
                .map_or("unreadable entry file", |u| u.detail.as_str())
        ));
    }
    let source_label = fs::canonicalize(named_conf)
        .map_or_else(|_| entry_raw, |p| format_relative_path(&root_canon, &p));
    Ok(analyze_statements(
        &source_label,
        &stmts,
        loader.included_files,
        loader.diagnostics,
        loader.unresolved,
        true,
    ))
}

fn format_human_report(report: &BindAuditReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "BIND Audit: {}", report.source_path);
    let _ = writeln!(
        out,
        "  Files: {}  ACLs: {}  Keys: {} (secrets redacted)  Views: {}  Shared zones: {}",
        report.completeness.included_files.len(),
        report.acls.len(),
        report.keys.len(),
        report.views.len(),
        report.shared_zones.len()
    );
    let _ = writeln!(
        out,
        "\nMigration Completeness: {:.1}% (supported={} manual={} unresolved={})",
        report.completeness.completeness_pct,
        report.completeness.supported_items.len(),
        report.completeness.manual_conversion_items.len(),
        report.completeness.unresolved_dependencies.len()
    );
    if !report.completeness.included_files.is_empty() {
        let _ = writeln!(
            out,
            "  Included files: {}",
            report.completeness.included_files.join(", ")
        );
    }
    if !report.views.is_empty() {
        let _ = writeln!(out, "\nViews:");
        for v in &report.views {
            let loc = v
                .location
                .as_ref()
                .map_or_else(String::new, |l| format!(" [{l}]"));
            let _ = writeln!(
                out,
                "  - {}{loc} (clients={} dests={} tsig={} zones={} rpz={} rd_only={:?} recursion={:?})",
                v.name,
                v.clients.len(),
                v.destinations.len(),
                v.tsig_keys.len(),
                v.zones.len(),
                v.rpz_zones.len(),
                v.match_recursive_only,
                v.recursion
            );
        }
    }
    if !report.shared_zones.is_empty() {
        let _ = writeln!(out, "\nShared [zone_sets] candidates:");
        for s in &report.shared_zones {
            let _ = writeln!(
                out,
                "  - {} ({} views, same_file={})",
                s.origin,
                s.views.len(),
                s.same_file
            );
        }
    }
    if !report.completeness.manual_conversion_items.is_empty() {
        let _ = writeln!(out, "\nManual conversion items:");
        for item in &report.completeness.manual_conversion_items {
            let loc = item
                .location
                .as_ref()
                .map_or_else(String::new, |l| format!(" [{l}]"));
            let _ = writeln!(out, "  * {}{loc}: {}", item.name, item.note);
        }
    }
    if !report.completeness.unresolved_dependencies.is_empty() {
        let _ = writeln!(out, "\nUnresolved dependencies:");
        for dep in &report.completeness.unresolved_dependencies {
            let loc = dep
                .location
                .as_ref()
                .map_or_else(String::new, |l| format!(" [{l}]"));
            let _ = writeln!(out, "  ! {}{loc}: {}", dep.kind, dep.detail);
        }
    }
    if !report.diagnostics.is_empty() {
        let _ = writeln!(out, "\nDiagnostics:");
        for d in &report.diagnostics {
            let _ = writeln!(out, "  ! {d}");
        }
    }
    if !report.unsupported_directives.is_empty() {
        let _ = writeln!(
            out,
            "\nUnsupported directives: {}",
            report.unsupported_directives.join(", ")
        );
    }
    out.trim_end().to_owned()
}

/// Executes `dnsr bind-audit` purely read-only (writing only `--emit-toml` when supplied).
pub fn execute_bind_audit(args: &BindAuditArgs) -> Result<QueryOutcome, String> {
    let report = audit_named_conf_bundle(&args.named_conf, args.root.as_deref())?;
    if let Some(ref emit_path) = args.emit_toml {
        fs::write(emit_path, &report.starter_toml).map_err(|err| {
            format!(
                "failed to write starter TOML `{}`: {err}",
                emit_path.display()
            )
        })?;
    }
    let output = if args.json {
        sonic_rs::to_string_pretty(&report).map_err(|err| err.to_string())?
    } else {
        format_human_report(&report)
    };
    Ok(QueryOutcome {
        output,
        exit_code: EXIT_OK,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use sonic_rs::JsonValueTrait as _;

    use super::*;

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(1);
            let dir = std::env::temp_dir().join(format!(
                "dnsr-bind-audit-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const SAMPLE_NAMED_CONF: &str = r#"
// Enterprise BIND 9 views configuration
# hash comment
/* block comment */
acl "base-corp" { 10.0.0.0/8; };
acl "corp-net" { base-corp; 172.16.0.0/12; };
acl "cycle-a" { cycle-b; };
acl "cycle-b" { cycle-a; };

key "staff-key." {
  algorithm hmac-sha256;
  secret "SUPER_SECRET_MUST_NEVER_APPEAR_IN_OUTPUT==";
};

options {
  directory "/var/cache/bind";
  dns64 64:ff9b::/96 { clients { any; }; };
};

include "/etc/bind/extra.conf";

view "staff" {
  match-clients { key "staff-key."; corp-net; };
  recursion yes;
  forwarders { 1.1.1.1; };
  response-policy { zone "rpz.local"; };
  zone "common.corp.example." IN { type primary; file "common.zone"; };
  zone "portal.corp.example." IN { type master; file "portal-staff.zone"; };
};

view "catch-all" {
  match-clients { any; };
  recursion no;
  zone "common.corp.example." IN { type primary; file "common.zone"; };
  zone "portal.corp.example." IN { type primary; file "portal-pub.zone"; };
};

view "unreachable-narrow" {
  match-clients { 10.1.0.0/16; unknown-acl; };
  match-destinations { 127.0.0.2; };
  match-recursive-only yes;
  zone "common.corp.example." IN { type primary; file "common.zone"; };
};
"#;

    #[test]
    fn bind_audit_redacts_secrets_expands_acls_detects_shadowing_and_emits_toml() {
        let dir = TempDirGuard::new();
        let conf_path = dir.0.join("named.conf");
        let out_toml = dir.0.join("starter.toml");
        fs::write(&conf_path, SAMPLE_NAMED_CONF).unwrap();

        let args = BindAuditArgs {
            named_conf: conf_path,
            root: None,
            json: true,
            emit_toml: Some(out_toml.clone()),
        };
        let outcome = execute_bind_audit(&args).unwrap();
        assert_eq!(outcome.exit_code, EXIT_OK);
        assert!(
            !outcome
                .output
                .contains("SUPER_SECRET_MUST_NEVER_APPEAR_IN_OUTPUT"),
            "raw TSIG secret leaked into JSON output!"
        );

        let parsed: sonic_rs::Value = sonic_rs::from_str(&outcome.output).unwrap();
        assert!(parsed.is_object());

        let report = audit_named_conf("named.conf", SAMPLE_NAMED_CONF).unwrap();
        assert_eq!(report.keys.len(), 1);
        let key = report.keys.first().unwrap();
        assert_eq!(key.name, "staff-key.");
        assert_eq!(key.algorithm, "hmac-sha256");
        assert!(key.secret_redacted);
        assert_eq!(report.views.len(), 3);
        let staff = report.views.first().unwrap();
        assert_eq!(staff.tsig_keys, vec!["staff-key."]);
        assert!(staff.clients.contains(&String::from("10.0.0.0/8")));
        assert!(staff.clients.contains(&String::from("172.16.0.0/12")));
        assert_eq!(staff.rpz_zones, vec!["rpz.local"]);

        // Shared zone detection (`common` has same file; `portal` differs).
        let common = report
            .shared_zones
            .iter()
            .find(|s| s.origin == "common.corp.example.")
            .unwrap();
        assert!(common.same_file);
        assert_eq!(common.views.len(), 3);
        let portal = report
            .shared_zones
            .iter()
            .find(|s| s.origin == "portal.corp.example.")
            .unwrap();
        assert!(!portal.same_file);

        // Shadowed view, unknown ACL, include, and dns64 flagged with completeness metadata.
        assert!(
            report
                .diagnostics
                .iter()
                .any(|d| d.contains("unreachable-narrow") && d.contains("shadowed"))
        );
        assert!(report.diagnostics.iter().any(|d| d.contains("unknown-acl")));
        assert!(report.unsupported_directives.iter().any(|u| u == "include"));
        assert!(report.unsupported_directives.iter().any(|u| u == "dns64"));
        assert!(report.completeness.completeness_pct > 0.0);
        assert!(report.completeness.completeness_pct < 100.0);

        // Starter TOML written cleanly with secrets redacted.
        let toml_text = fs::read_to_string(&out_toml).unwrap();
        assert!(toml_text.contains("[[zone_sets.shared]]"));
        assert!(toml_text.contains("REPLACE_WITH_SECRET_B64"));
        assert!(!toml_text.contains("SUPER_SECRET_MUST_NEVER_APPEAR_IN_OUTPUT"));
    }

    #[test]
    fn bind_audit_follows_nested_includes_resolves_cross_file_acls_and_tracks_provenance() {
        let dir = TempDirGuard::new();
        fs::create_dir_all(dir.0.join("views")).unwrap();
        fs::create_dir_all(dir.0.join("zones")).unwrap();

        fs::write(
            dir.0.join("named.conf"),
            "include \"acls.conf\";\n\
             include \"keys.conf\";\n\
             include \"views/internal.conf\";\n\
             view \"public\" {\n\
               match-clients { any; };\n\
               include \"zones/shared.conf\";\n\
             };\n",
        )
        .unwrap();
        fs::write(
            dir.0.join("acls.conf"),
            "acl \"corp\" { 10.10.0.0/16; 192.0.2.0/24; };\n",
        )
        .unwrap();
        fs::write(
            dir.0.join("keys.conf"),
            "key \"ops-key.\" {\n\
               algorithm hmac-sha256;\n\
               secret \"BUNDLE_SECRET_SHOULD_STAY_REDACTED==\";\n\
             };\n",
        )
        .unwrap();
        fs::write(
            dir.0.join("views/internal.conf"),
            "view \"internal\" {\n\
               match-clients { key \"ops-key.\"; corp; };\n\
               recursion yes;\n\
               include \"../zones/shared.conf\";\n\
             };\n",
        )
        .unwrap();
        fs::write(
            dir.0.join("zones/shared.conf"),
            "zone \"shared.example.\" IN { type primary; file \"shared.zone\"; };\n",
        )
        .unwrap();

        let args = BindAuditArgs {
            named_conf: dir.0.join("named.conf"),
            root: Some(dir.0.clone()),
            json: true,
            emit_toml: None,
        };
        let json_out = execute_bind_audit(&args).unwrap();
        assert!(
            !json_out
                .output
                .contains("BUNDLE_SECRET_SHOULD_STAY_REDACTED")
        );

        let human_args = BindAuditArgs {
            json: false,
            ..args.clone()
        };
        let human_out = execute_bind_audit(&human_args).unwrap();
        assert!(human_out.output.contains("Migration Completeness: 100.0%"));
        assert!(
            !human_out
                .output
                .contains("BUNDLE_SECRET_SHOULD_STAY_REDACTED")
        );

        let report = audit_named_conf_bundle(&dir.0.join("named.conf"), Some(&dir.0)).unwrap();
        assert_eq!(report.completeness.included_files.len(), 5);
        assert!(report.completeness.unresolved_dependencies.is_empty());
        assert!(report.completeness.manual_conversion_items.is_empty());
        assert!((report.completeness.completeness_pct - 100.0).abs() < f64::EPSILON);

        let internal = report.views.iter().find(|v| v.name == "internal").unwrap();
        assert_eq!(
            internal.location,
            Some(SourceLocation {
                file: String::from("views/internal.conf"),
                line: 1,
            })
        );
        assert!(internal.clients.contains(&String::from("10.10.0.0/16")));
        assert_eq!(internal.tsig_keys, vec!["ops-key."]);
        let shared = report
            .shared_zones
            .iter()
            .find(|z| z.origin == "shared.example.")
            .unwrap();
        assert!(shared.same_file);
        assert_eq!(shared.views.len(), 2);
        assert!(report.starter_toml.contains("[[zone_sets.shared]]"));
        assert!(
            !report
                .starter_toml
                .contains("BUNDLE_SECRET_SHOULD_STAY_REDACTED")
        );
    }

    #[test]
    fn bind_audit_detects_include_cycles_path_traversal_and_symlink_escape() {
        let root = TempDirGuard::new();
        let outside = TempDirGuard::new();
        let secret_file = outside.0.join("outside.conf");
        fs::write(
            &secret_file,
            "key \"leak.\" { algorithm hmac-sha256; secret \"OUTSIDE_LEAK_SECRET\"; };\n",
        )
        .unwrap();

        fs::write(
            root.0.join("a.conf"),
            "include \"b.conf\";\n\
             include \"../outside-missing.conf\";\n",
        )
        .unwrap();
        fs::write(root.0.join("b.conf"), "include \"a.conf\";\n").unwrap();

        #[cfg(unix)]
        let symlink_line = {
            std::os::unix::fs::symlink(&secret_file, root.0.join("escape.conf")).unwrap();
            "include \"escape.conf\";\n"
        };
        #[cfg(not(unix))]
        let symlink_line = "";

        fs::write(
            root.0.join("named.conf"),
            format!("include \"a.conf\";\n{symlink_line}"),
        )
        .unwrap();

        let report = audit_named_conf_bundle(&root.0.join("named.conf"), Some(&root.0)).unwrap();
        assert!(
            report
                .completeness
                .unresolved_dependencies
                .iter()
                .any(|d| d.kind == "include_cycle"
                    && d.detail.contains("a.conf -> b.conf -> a.conf"))
        );
        assert!(
            report
                .completeness
                .unresolved_dependencies
                .iter()
                .any(|d| d.kind == "path_escape" && d.target.contains("outside-missing.conf"))
        );
        #[cfg(unix)]
        assert!(
            report
                .completeness
                .unresolved_dependencies
                .iter()
                .any(|d| d.kind == "path_escape" && d.target == "escape.conf")
        );
        assert!(report.keys.is_empty());
        assert!(!report.starter_toml.contains("OUTSIDE_LEAK_SECRET"));
    }
}
