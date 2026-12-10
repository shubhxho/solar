use crate::ALL_LINT_IDS;
use solar_interface::{Span, source_map::SourceFile};
use solar_lint::LintPolicy;
use std::{collections::HashSet, sync::Arc};

/// User configuration for the post-quantum lints.
#[derive(Clone, Debug, Default)]
pub struct PqLintConfig {
    disabled: HashSet<String>,
}

impl PqLintConfig {
    /// Creates a configuration with every lint enabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Disables a lint by ID.
    ///
    /// Returns an error for IDs this crate does not define, so typos do not silently do nothing.
    pub fn disable(&mut self, id: &str) -> Result<&mut Self, UnknownLint> {
        if !ALL_LINT_IDS.contains(&id) {
            return Err(UnknownLint(id.to_owned()));
        }
        self.disabled.insert(id.to_owned());
        Ok(self)
    }

    /// Returns whether a lint is enabled.
    pub fn is_enabled(&self, id: &str) -> bool {
        !self.disabled.contains(id)
    }
}

/// A lint ID that this crate does not define.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownLint(pub String);

impl std::fmt::Display for UnknownLint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unknown post-quantum lint `{}`; known lints: {}",
            self.0,
            ALL_LINT_IDS.join(", ")
        )
    }
}

impl std::error::Error for UnknownLint {}

/// One inline suppression comment.
#[derive(Debug)]
struct Suppression {
    /// Zero-based line the suppression applies to.
    line: usize,
    /// Lint IDs it covers; empty means all of them.
    ids: Vec<String>,
}

/// Per-file policy: the config plus inline `// pq-lint:` comments.
///
/// Two comment forms are understood, with an optional comma-separated list of IDs:
///
/// ```solidity
/// // pq-lint: disable-next-line(pq-ecrecover)
/// address a = ecrecover(h, v, r, s);
/// address b = ecrecover(h, v, r, s); // pq-lint: disable-line
/// ```
#[derive(Debug)]
pub(crate) struct SourcePolicy {
    config: Arc<PqLintConfig>,
    file: Option<Arc<SourceFile>>,
    suppressions: Vec<Suppression>,
}

impl SourcePolicy {
    pub(crate) fn new(config: Arc<PqLintConfig>, file: Option<Arc<SourceFile>>) -> Self {
        let suppressions = file.as_deref().map(parse_suppressions).unwrap_or_default();
        Self { config, file, suppressions }
    }
}

impl LintPolicy for SourcePolicy {
    fn is_lint_enabled(&self, id: &str) -> bool {
        self.config.is_enabled(id)
    }

    fn is_lint_suppressed(&self, id: &str, span: Span) -> bool {
        let Some(file) = &self.file else { return false };
        if self.suppressions.is_empty() || !file.contains(span.lo()) {
            return false;
        }
        let Some(line) = file.lookup_line(file.relative_position(span.lo())) else {
            return false;
        };
        self.suppressions
            .iter()
            .any(|s| s.line == line && (s.ids.is_empty() || s.ids.iter().any(|i| i == id)))
    }
}

fn parse_suppressions(file: &SourceFile) -> Vec<Suppression> {
    let mut out = Vec::new();
    for (line, text) in file.src.lines().enumerate() {
        let Some(comment) = text.find("//").map(|i| &text[i + 2..]) else { continue };
        let Some(directive) = comment.trim_start().strip_prefix("pq-lint:") else { continue };
        let directive = directive.trim();
        let (target, rest) = if let Some(rest) = directive.strip_prefix("disable-next-line") {
            (line + 1, rest)
        } else if let Some(rest) = directive.strip_prefix("disable-line") {
            (line, rest)
        } else {
            continue;
        };
        let ids = rest
            .trim()
            .strip_prefix('(')
            .and_then(|r| r.split_once(')'))
            .map(|(list, _)| {
                list.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        out.push(Suppression { line: target, ids });
    }
    out
}
