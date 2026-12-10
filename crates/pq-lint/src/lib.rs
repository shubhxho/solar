//! Experimental lints that point at code relying on quantum-vulnerable signature schemes.
//!
//! Everything here is advisory. The lints find places where a contract trusts secp256k1 ECDSA
//! (or another elliptic-curve scheme), so that a team planning a post-quantum migration knows
//! where to look. They do not make a contract post-quantum, and Ethereum itself (transaction
//! signatures, validator BLS keys) is not post-quantum today.
//!
//! The suite plugs into [`solar_lint`]: build a [`PqLintSuite`] and pass it to
//! [`solar_lint::run_lints`].

mod lints;
pub use lints::{
    ALL_LINT_IDS, ALL_LINTS, CLASSICAL_PRECOMPILE, DRAFT_PRECOMPILE, ECRECOVER, PqLint,
    SIGNATURE_LIBRARY,
};

pub mod precompiles;
pub mod sarif;

mod policy;
pub use policy::{PqLintConfig, UnknownLint};

mod suite;
pub use suite::{AllowAll, PqLintSuite};
