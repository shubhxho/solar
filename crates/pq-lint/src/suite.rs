use crate::{
    lints::{
        ECRECOVER_IDS, EcrecoverPass, PRECOMPILE_IDS, PrecompileCallPass, SIGNATURE_LIBRARY_IDS,
        SignatureLibraryPass,
    },
    policy::{PqLintConfig, SourcePolicy},
};
use solar_interface::Span;
use solar_lint::{LintPolicy, LintRegistry, LintSource, LintSuite};
use std::sync::Arc;

/// The post-quantum lint suite.
pub struct PqLintSuite {
    registry: LintRegistry,
    policy: Policy,
}

enum Policy {
    /// A config plus inline suppression comments.
    Config(Arc<PqLintConfig>),
    /// A caller-supplied policy, used as is.
    Custom(Arc<dyn LintPolicy>),
}

impl Default for PqLintSuite {
    fn default() -> Self {
        Self::new()
    }
}

impl PqLintSuite {
    /// Creates the suite with every lint enabled.
    ///
    /// Inline `// pq-lint: disable-line` and `// pq-lint: disable-next-line` comments are honored.
    pub fn new() -> Self {
        Self::with_config(PqLintConfig::default())
    }

    /// Creates the suite with a lint configuration. Inline suppression comments are honored.
    pub fn with_config(config: PqLintConfig) -> Self {
        Self::build(Policy::Config(Arc::new(config)))
    }

    /// Creates the suite with a caller-supplied policy, which replaces config and comment
    /// handling entirely.
    pub fn with_policy(policy: Arc<dyn LintPolicy>) -> Self {
        Self::build(Policy::Custom(policy))
    }

    fn build(policy: Policy) -> Self {
        let mut registry = LintRegistry::new();
        registry.register_late_pass(ECRECOVER_IDS, EcrecoverPass::default);
        registry.register_late_pass(SIGNATURE_LIBRARY_IDS, SignatureLibraryPass::default);
        registry.register_late_pass(PRECOMPILE_IDS, PrecompileCallPass::default);
        Self { registry, policy }
    }
}

impl LintSuite for PqLintSuite {
    fn registry(&self) -> &LintRegistry {
        &self.registry
    }

    fn source_policy(&self, source: LintSource<'_, '_>) -> Arc<dyn LintPolicy> {
        match &self.policy {
            Policy::Config(config) => {
                Arc::new(SourcePolicy::new(config.clone(), Some(source.file.clone())))
            }
            Policy::Custom(policy) => policy.clone(),
        }
    }

    fn project_policy(&self) -> Arc<dyn LintPolicy> {
        match &self.policy {
            Policy::Config(config) => Arc::new(SourcePolicy::new(config.clone(), None)),
            Policy::Custom(policy) => policy.clone(),
        }
    }
}

/// A policy that enables every lint and suppresses nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAll;

impl LintPolicy for AllowAll {
    fn is_lint_enabled(&self, _id: &str) -> bool {
        true
    }

    fn is_lint_suppressed(&self, _id: &str, _span: Span) -> bool {
        false
    }
}
