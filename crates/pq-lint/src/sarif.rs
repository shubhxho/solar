//! SARIF 2.1.0 output, for code-scanning dashboards such as GitHub's.

use crate::lints::{ALL_LINTS, PqLint};
use serde_json::{Value, json};
use solar_interface::{
    SourceMap,
    diagnostics::{Diag, Level},
};
use solar_lint::Lint;

/// One lint finding, with a resolved location.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// Lint ID, such as `pq-ecrecover`.
    pub rule_id: String,
    /// Diagnostic level.
    pub level: Level,
    /// Rendered message.
    pub message: String,
    /// File path as displayed by the compiler.
    pub file: String,
    /// 1-based start line.
    pub start_line: usize,
    /// 1-based start column, in Unicode code points.
    pub start_column: usize,
    /// 1-based end line.
    pub end_line: usize,
    /// 1-based end column (exclusive), in Unicode code points.
    pub end_column: usize,
}

impl Finding {
    /// Converts a diagnostic emitted by this crate. Returns `None` for any other diagnostic, or
    /// one without a primary span.
    pub fn from_diag(diag: &Diag, source_map: &SourceMap) -> Option<Self> {
        let rule_id = diag.id()?;
        if !ALL_LINTS.iter().any(|lint| lint.id() == rule_id) {
            return None;
        }
        let span = diag.span.primary_span()?;
        let lo = source_map.lookup_char_pos(span.lo());
        let hi = source_map.lookup_char_pos(span.hi());
        Some(Self {
            rule_id: rule_id.to_owned(),
            level: diag.level(),
            message: diag.label().into_owned(),
            file: lo.file.name.display().to_string(),
            start_line: lo.data.line,
            start_column: lo.data.col.0 + 1,
            end_line: hi.data.line,
            end_column: hi.data.col.0 + 1,
        })
    }
}

fn sarif_level(level: Level) -> &'static str {
    match level {
        Level::Note | Level::Help | Level::OnceNote | Level::OnceHelp => "note",
        Level::Warning => "warning",
        _ => "error",
    }
}

fn rule(lint: &PqLint) -> Value {
    json!({
        "id": lint.id(),
        "shortDescription": { "text": lint.description() },
        "helpUri": lint.help(),
        "defaultConfiguration": { "level": sarif_level(lint.level()) },
    })
}

/// Builds a SARIF 2.1.0 log with one run.
///
/// Every lint is listed under `tool.driver.rules`, so an empty result set still documents what
/// was checked.
pub fn to_sarif(findings: &[Finding]) -> Value {
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let rule_index = ALL_LINTS.iter().position(|l| l.id() == f.rule_id);
            json!({
                "ruleId": f.rule_id,
                "ruleIndex": rule_index,
                "level": sarif_level(f.level),
                "message": { "text": f.message },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file.replace('\\', "/") },
                        "region": {
                            "startLine": f.start_line,
                            "startColumn": f.start_column,
                            "endLine": f.end_line,
                            "endColumn": f.end_column,
                        },
                    },
                }],
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "solar-pq-lint",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/paradigmxyz/solar/tree/main/crates/pq-lint",
                    "rules": ALL_LINTS.iter().map(|l| rule(l)).collect::<Vec<_>>(),
                },
            },
            "columnKind": "unicodeCodePoints",
            "results": results,
        }],
    })
}
