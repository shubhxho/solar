use solar_interface::diagnostics::Level;
use solar_lint::{LateLintPass, Lint, LintContext};
use solar_sema::{Gcx, builtins::Builtin, hir};

/// Static description of one post-quantum lint.
#[derive(Debug)]
pub struct PqLint {
    id: &'static str,
    level: Level,
    description: &'static str,
}

impl Lint for PqLint {
    fn id(&self) -> &'static str {
        self.id
    }

    fn level(&self) -> Level {
        self.level
    }

    fn description(&self) -> &'static str {
        self.description
    }

    fn help(&self) -> &'static str {
        "https://github.com/paradigmxyz/solar/blob/main/crates/pq-lint/README.md"
    }
}

/// Calls to the `ecrecover` builtin.
pub static ECRECOVER: PqLint = PqLint {
    id: "pq-ecrecover",
    level: Level::Warning,
    description: "`ecrecover` trusts a secp256k1 ECDSA signature, which a large quantum computer \
                  could forge",
};

/// Every lint ID this crate can emit.
pub static ALL_LINT_IDS: &[&str] = &[ECRECOVER.id];

pub(crate) static ECRECOVER_IDS: &[&str] = &[ECRECOVER.id];

/// Flags direct calls to the `ecrecover` builtin.
#[derive(Default)]
pub(crate) struct EcrecoverPass;

impl<'gcx> LateLintPass<'gcx> for EcrecoverPass {
    fn check_expr(
        &mut self,
        ctx: &LintContext<'_, '_>,
        _gcx: Gcx<'gcx>,
        expr: &'gcx hir::Expr<'gcx>,
    ) {
        let hir::ExprKind::Call(callee, ..) = &expr.kind else { return };
        if is_builtin(callee, Builtin::EcRecover) {
            ctx.emit(&ECRECOVER, callee.span);
        }
    }
}

/// Returns `true` if `expr` is a bare identifier that resolves to `builtin`.
pub(crate) fn is_builtin(expr: &hir::Expr<'_>, builtin: Builtin) -> bool {
    let hir::ExprKind::Ident(res) = expr.peel_parens().kind else { return false };
    res.iter().any(|res| matches!(res, hir::Res::Builtin(b) if *b == builtin))
}
