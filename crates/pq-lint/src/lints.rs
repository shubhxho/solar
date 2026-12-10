use crate::precompiles::{self, classical_precompile, draft_pq_precompile};
use solar_interface::diagnostics::Level;
use solar_lint::{LateLintPass, Lint, LintContext};
use solar_sema::{Gcx, builtins::Builtin, hir};

/// A known signature library: its name, the functions that verify signatures, and the scheme.
struct KnownLibrary {
    name: &'static str,
    functions: &'static [&'static str],
    scheme: &'static str,
}

/// Libraries from OpenZeppelin Contracts and Solady that wrap classical signature checks.
///
/// Matching is by library and function name, so a vendored or renamed copy is only caught if it
/// keeps the original names. Hash helpers such as `toEthSignedMessageHash` are not listed.
static KNOWN_LIBRARIES: &[KnownLibrary] = &[
    KnownLibrary {
        name: "ECDSA",
        functions: &["recover", "tryRecover", "recoverCalldata", "tryRecoverCalldata"],
        scheme: "secp256k1 ECDSA",
    },
    KnownLibrary {
        name: "SignatureChecker",
        functions: &["isValidSignatureNow", "isValidSignatureNowCalldata"],
        scheme: "secp256k1 ECDSA (or whatever an ERC-1271 wallet uses)",
    },
    KnownLibrary {
        name: "SignatureCheckerLib",
        functions: &["isValidSignatureNow", "isValidSignatureNowCalldata"],
        scheme: "secp256k1 ECDSA (or whatever an ERC-1271 wallet uses)",
    },
    KnownLibrary {
        name: "P256",
        functions: &["verify", "verifySolidity", "verifyNative", "recovery", "verifySignature"],
        scheme: "secp256r1 (P-256) ECDSA",
    },
    KnownLibrary {
        name: "WebAuthn",
        functions: &["verify", "tryDecodeAuth"],
        scheme: "P-256 WebAuthn",
    },
    KnownLibrary { name: "RSA", functions: &["pkcs1Sha256"], scheme: "RSA PKCS#1 v1.5" },
];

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

/// Calls into well-known elliptic-curve or RSA signature libraries.
pub static SIGNATURE_LIBRARY: PqLint = PqLint {
    id: "pq-signature-library",
    level: Level::Warning,
    description: "this library call verifies a signature scheme that a large quantum computer \
                  could forge",
};

/// Low-level calls to elliptic-curve precompiles.
pub static CLASSICAL_PRECOMPILE: PqLint = PqLint {
    id: "pq-classical-precompile",
    level: Level::Warning,
    description: "this call reaches an elliptic-curve precompile that a large quantum computer \
                  could break",
};

/// Calls to addresses that draft EIPs reserve for post-quantum signature verification.
pub static DRAFT_PRECOMPILE: PqLint = PqLint {
    id: "pq-draft-precompile",
    level: Level::Warning,
    description: "this call targets an address that only a draft EIP assigns to a post-quantum \
                  precompile",
};

/// Every lint this crate can emit.
pub static ALL_LINTS: &[&PqLint] =
    &[&ECRECOVER, &SIGNATURE_LIBRARY, &CLASSICAL_PRECOMPILE, &DRAFT_PRECOMPILE];

/// Every lint ID this crate can emit.
pub static ALL_LINT_IDS: &[&str] =
    &[ECRECOVER.id, SIGNATURE_LIBRARY.id, CLASSICAL_PRECOMPILE.id, DRAFT_PRECOMPILE.id];

pub(crate) static ECRECOVER_IDS: &[&str] = &[ECRECOVER.id];
pub(crate) static SIGNATURE_LIBRARY_IDS: &[&str] = &[SIGNATURE_LIBRARY.id];
pub(crate) static PRECOMPILE_IDS: &[&str] = &[CLASSICAL_PRECOMPILE.id, DRAFT_PRECOMPILE.id];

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

/// Flags calls to functions of well-known signature libraries, including `using for` calls.
#[derive(Default)]
pub(crate) struct SignatureLibraryPass;

impl<'gcx> LateLintPass<'gcx> for SignatureLibraryPass {
    fn check_expr(
        &mut self,
        ctx: &LintContext<'_, '_>,
        gcx: Gcx<'gcx>,
        expr: &'gcx hir::Expr<'gcx>,
    ) {
        let hir::ExprKind::Call(callee, ..) = &expr.kind else { return };
        let Some(function) = gcx.resolved_call(expr).and_then(|c| c.res.as_function()) else {
            return;
        };
        let function = gcx.hir.function(function);
        let (Some(name), Some(contract)) = (function.name, function.contract) else { return };
        let contract = gcx.hir.contract(contract);
        if !contract.kind.is_library() {
            return;
        }
        let library = contract.name.as_str();
        let name = name.as_str();
        let Some(known) = KNOWN_LIBRARIES
            .iter()
            .find(|known| known.name == library && known.functions.contains(&name))
        else {
            return;
        };
        ctx.emit_with_msg(
            &SIGNATURE_LIBRARY,
            callee.span,
            format!(
                "`{library}.{name}` checks a {} signature, which a large quantum computer could \
                 forge",
                known.scheme
            ),
        );
    }
}

/// Flags calls to a classical precompile or to a draft post-quantum precompile address, from
/// Solidity (`address(N).staticcall(...)`) or from
/// inline assembly (`staticcall(gas(), N, ...)`).
#[derive(Default)]
pub(crate) struct PrecompileCallPass;

impl<'gcx> LateLintPass<'gcx> for PrecompileCallPass {
    fn check_expr(
        &mut self,
        ctx: &LintContext<'_, '_>,
        gcx: Gcx<'gcx>,
        expr: &'gcx hir::Expr<'gcx>,
    ) {
        let hir::ExprKind::Call(callee, args, ..) = &expr.kind else { return };
        let callee = callee.split_call_options().0;
        let address = match gcx.resolved_builtin(callee) {
            // `address(N).staticcall(...)`
            Some(
                Builtin::AddressCall | Builtin::AddressStaticcall | Builtin::AddressDelegatecall,
            ) => {
                let hir::ExprKind::Member(target, _) = callee.kind else { return };
                const_address(gcx, target)
            }
            // `staticcall(gas(), N, ...)` in inline assembly: the address is the second argument.
            Some(
                Builtin::YulCall
                | Builtin::YulStaticcall
                | Builtin::YulDelegatecall
                | Builtin::YulCallcode,
            ) => {
                let hir::CallArgsKind::Unnamed(args) = args.kind else { return };
                args.get(1).and_then(|arg| const_address(gcx, arg))
            }
            _ => return,
        };
        let Some(address) = address else { return };
        if let Some(draft) = draft_pq_precompile(address) {
            ctx.emit_with_msg(
                &DRAFT_PRECOMPILE,
                callee.span,
                format!(
                    "call to {:#04x}, which {} as a post-quantum verifier; no precompile is \
                     deployed there on Ethereum mainnet, and a call to an empty account succeeds \
                     with empty return data",
                    draft.address, draft.proposed_by
                ),
            );
            return;
        }
        let Some(p) = classical_precompile(address) else { return };
        ctx.emit_with_msg(
            &CLASSICAL_PRECOMPILE,
            callee.span,
            format!(
                "call to precompile {:#04x} ({}, {}): {} is not quantum-safe",
                p.address,
                p.name,
                precompiles::origin(p),
                p.what
            ),
        );
    }
}

/// Evaluates `expr` to a constant address that fits in 64 bits.
///
/// Yul number literals are matched directly; anything else goes through the constant evaluator,
/// which also folds `address(uint160(N))` and `constant` variables.
pub(crate) fn const_address(gcx: Gcx<'_>, expr: &hir::Expr<'_>) -> Option<u64> {
    let expr = expr.peel_parens();
    let word = match expr.kind {
        hir::ExprKind::Lit(hir::Lit { kind: solar_sema::ast::LitKind::Number(n), .. }) => *n,
        _ => gcx.const_eval().eval_expr(expr).ok()?.as_word()?,
    };
    let limbs = word.as_limbs();
    (limbs[1..] == [0, 0, 0]).then_some(limbs[0])
}
