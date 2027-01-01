//! Bounded recursive `include` loader with strict canonical containment inside `--root`,
//! cycle detection, and hard depth/file/size limits.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::Read as _;
use std::path::{Component, Path, PathBuf};

use serde::Serialize;

use super::lexer::{SourceLocation, tokenize};
use super::parser::{Parser, Statement};

pub(crate) const MAX_INCLUDE_DEPTH: usize = 16;
pub(crate) const MAX_INCLUDE_FILES: usize = 256;
pub(crate) const MAX_INCLUDE_FILE_BYTES: u64 = 8 * 1024 * 1024;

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

pub(crate) struct LoadedBundle {
    pub(crate) source_label: String,
    pub(crate) statements: Vec<Statement>,
    pub(crate) included_files: Vec<String>,
    pub(crate) unresolved: Vec<UnresolvedDependency>,
    pub(crate) diagnostics: Vec<String>,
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
    root_raw_norm: PathBuf,
    root_canon: PathBuf,
    active_stack: Vec<PathBuf>,
    included_files: Vec<String>,
    included_set: BTreeSet<String>,
    files_loaded: usize,
    unresolved: Vec<UnresolvedDependency>,
    diagnostics: Vec<String>,
}

impl IncludeLoader {
    fn new(root_raw: &Path, root_canon: PathBuf) -> Self {
        Self {
            root_raw_norm: normalize_lexical(root_raw),
            root_canon,
            active_stack: Vec::new(),
            included_files: Vec::new(),
            included_set: BTreeSet::new(),
            files_loaded: 0,
            unresolved: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn record_unresolved(
        &mut self,
        kind: &str,
        target: String,
        include_loc: Option<&SourceLocation>,
        detail: String,
    ) {
        if let Some(loc) = include_loc {
            self.diagnostics.push(format!("{loc}: {detail}"));
        } else {
            self.diagnostics.push(detail.clone());
        }
        self.unresolved.push(UnresolvedDependency {
            kind: String::from(kind),
            target,
            location: include_loc.cloned(),
            detail,
        });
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
                let in_root =
                    lex.starts_with(&self.root_canon) || lex.starts_with(&self.root_raw_norm);
                let (kind, detail) = if !in_root {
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
                self.record_unresolved(kind, raw_target.to_owned(), include_loc, detail);
                return Ok(Vec::new());
            }
        };

        if !canon.starts_with(&self.root_canon) {
            self.record_unresolved(
                "path_escape",
                raw_target.to_owned(),
                include_loc,
                format!("include `{raw_target}` escapes root directory"),
            );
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
            self.record_unresolved(
                "include_cycle",
                rel_name,
                include_loc,
                format!("include cycle detected: {}", chain.join(" -> ")),
            );
            return Ok(Vec::new());
        }

        if depth > MAX_INCLUDE_DEPTH {
            self.record_unresolved(
                "include_limit",
                rel_name,
                include_loc,
                format!("include `{raw_target}` exceeds max include depth {MAX_INCLUDE_DEPTH}"),
            );
            return Ok(Vec::new());
        }

        if self.files_loaded >= MAX_INCLUDE_FILES {
            self.record_unresolved(
                "include_limit",
                rel_name,
                include_loc,
                format!(
                    "include `{raw_target}` exceeds max included file count {MAX_INCLUDE_FILES}"
                ),
            );
            return Ok(Vec::new());
        }

        let meta = fs::metadata(&canon)
            .map_err(|err| format!("failed to stat `{}`: {err}", canon.display()))?;
        if !meta.is_file() {
            self.record_unresolved(
                "non_regular_include",
                rel_name,
                include_loc,
                format!("include `{raw_target}` is not a regular file"),
            );
            return Ok(Vec::new());
        }
        if meta.len() > MAX_INCLUDE_FILE_BYTES {
            self.record_unresolved(
                "include_limit",
                rel_name,
                include_loc,
                format!(
                    "include `{raw_target}` exceeds max file size {MAX_INCLUDE_FILE_BYTES} bytes"
                ),
            );
            return Ok(Vec::new());
        }

        let file = File::open(&canon)
            .map_err(|err| format!("failed to open `{}`: {err}", canon.display()))?;
        let mut bytes = Vec::with_capacity(
            usize::try_from(meta.len().min(MAX_INCLUDE_FILE_BYTES)).unwrap_or(0),
        );
        let read_limit = MAX_INCLUDE_FILE_BYTES.saturating_add(1);
        file.take(read_limit)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("failed to read `{}`: {err}", canon.display()))?;
        if bytes.len() as u64 > MAX_INCLUDE_FILE_BYTES {
            self.record_unresolved(
                "include_limit",
                rel_name,
                include_loc,
                format!(
                    "include `{raw_target}` exceeds max file size {MAX_INCLUDE_FILE_BYTES} bytes"
                ),
            );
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
                    self.record_unresolved(
                        "missing_include",
                        String::new(),
                        Some(&stmt.location),
                        String::from("include directive is missing a file path"),
                    );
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

pub(crate) fn load_bundle(named_conf: &Path, root: Option<&Path>) -> Result<LoadedBundle, String> {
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
    let mut loader = IncludeLoader::new(&root_path, root_canon.clone());
    let entry_raw = named_conf.display().to_string();
    let statements = loader.load_file(named_conf, &entry_raw, None, 0)?;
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
    let source_label =
        fs::canonicalize(named_conf).map_or(entry_raw, |p| format_relative_path(&root_canon, &p));
    Ok(LoadedBundle {
        source_label,
        statements,
        included_files: loader.included_files,
        unresolved: loader.unresolved,
        diagnostics: loader.diagnostics,
    })
}
