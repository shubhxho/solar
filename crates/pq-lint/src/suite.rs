use crate::lints::{
    CLASSICAL_PRECOMPILE_IDS, ClassicalPrecompilePass, ECRECOVER_IDS, EcrecoverPass,
    SIGNATURE_LIBRARY_IDS, SignatureLibraryPass,
};
use solar_interface::Span;
use solar_lint::{LintPolicy, LintRegistry, LintSource, LintSuite};
use std::sync::Arc;

/// The post-quantum lint suite.
pub struct PqLintSuite {
    registry: LintRegistry,
    policy: Arc<dyn LintPolicy>,
}

impl Default for PqLintSuite {
    fn default() -> Self {
        Self::new()
    }
}

impl PqLintSuite {
    /// Creates the suite with every lint enabled.
    pub fn new() -> Self {
        Self::with_policy(Arc::new(AllowAll))
    }

    /// Creates the suite with a caller-supplied policy.
    pub fn with_policy(policy: Arc<dyn LintPolicy>) -> Self {
        let mut registry = LintRegistry::new();
        registry.register_late_pass(ECRECOVER_IDS, EcrecoverPass::default);
        registry.register_late_pass(SIGNATURE_LIBRARY_IDS, SignatureLibraryPass::default);
        registry.register_late_pass(CLASSICAL_PRECOMPILE_IDS, ClassicalPrecompilePass::default);
        Self { registry, policy }
    }
}

impl LintSuite for PqLintSuite {
    fn registry(&self) -> &LintRegistry {
        &self.registry
    }

    fn source_policy(&self, _source: LintSource<'_, '_>) -> Arc<dyn LintPolicy> {
        self.policy.clone()
    }

    fn project_policy(&self) -> Arc<dyn LintPolicy> {
        self.policy.clone()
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
