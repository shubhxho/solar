//! Precompile addresses whose cryptography a large quantum computer could break.

/// A precompile whose security rests on elliptic-curve discrete logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassicalPrecompile {
    /// Precompile address, as the low bytes of the 20-byte address.
    pub address: u64,
    /// Name used in the EIP that introduced it.
    pub name: &'static str,
    /// What it verifies or computes.
    pub what: &'static str,
    /// EIP that introduced it.
    pub eip: u32,
}

/// Mainnet precompiles that rely on elliptic-curve cryptography.
///
/// Hash and arithmetic precompiles (SHA-256, RIPEMD-160, identity, MODEXP, BLAKE2F) are not
/// listed: hashing is not broken by Shor's algorithm. MODEXP is plain arithmetic; RSA built on
/// top of it is caught by the `RSA` library check instead.
pub static CLASSICAL_PRECOMPILES: &[ClassicalPrecompile] = &[
    ClassicalPrecompile {
        address: 0x01,
        name: "ECRECOVER",
        what: "secp256k1 ECDSA public key recovery",
        eip: 0,
    },
    ClassicalPrecompile { address: 0x06, name: "ECADD", what: "BN254 point addition", eip: 196 },
    ClassicalPrecompile {
        address: 0x07,
        name: "ECMUL",
        what: "BN254 scalar multiplication",
        eip: 196,
    },
    ClassicalPrecompile {
        address: 0x08,
        name: "ECPAIRING",
        what: "BN254 pairing check (Groth16/PLONK verifiers)",
        eip: 197,
    },
    ClassicalPrecompile {
        address: 0x0a,
        name: "POINT_EVALUATION",
        what: "KZG proof verification over BLS12-381",
        eip: 4844,
    },
    ClassicalPrecompile {
        address: 0x0b,
        name: "BLS12_G1ADD",
        what: "BLS12-381 G1 addition",
        eip: 2537,
    },
    ClassicalPrecompile { address: 0x0c, name: "BLS12_G1MSM", what: "BLS12-381 G1 MSM", eip: 2537 },
    ClassicalPrecompile {
        address: 0x0d,
        name: "BLS12_G2ADD",
        what: "BLS12-381 G2 addition",
        eip: 2537,
    },
    ClassicalPrecompile { address: 0x0e, name: "BLS12_G2MSM", what: "BLS12-381 G2 MSM", eip: 2537 },
    ClassicalPrecompile {
        address: 0x0f,
        name: "BLS12_PAIRING_CHECK",
        what: "BLS12-381 pairing check (BLS signatures)",
        eip: 2537,
    },
    ClassicalPrecompile {
        address: 0x10,
        name: "BLS12_MAP_FP_TO_G1",
        what: "BLS12-381 hash-to-curve (G1)",
        eip: 2537,
    },
    ClassicalPrecompile {
        address: 0x11,
        name: "BLS12_MAP_FP2_TO_G2",
        what: "BLS12-381 hash-to-curve (G2)",
        eip: 2537,
    },
    ClassicalPrecompile {
        address: 0x100,
        name: "P256VERIFY",
        what: "secp256r1 (P-256) ECDSA verification",
        eip: 7951,
    },
];

/// Looks up a classical precompile by address.
pub fn classical_precompile(address: u64) -> Option<&'static ClassicalPrecompile> {
    CLASSICAL_PRECOMPILES.iter().find(|p| p.address == address)
}

/// An address that a draft EIP proposes for post-quantum signature verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DraftPqPrecompile {
    /// Proposed address.
    pub address: u64,
    /// Which drafts propose it, and for what.
    pub proposed_by: &'static str,
}

/// Addresses claimed by draft post-quantum precompile EIPs.
///
/// None of these is scheduled for a mainnet fork: EIP-8051 was not picked for Glamsterdam, and
/// the drafts disagree with each other about what lives at 0x12 and 0x13. EIP-8052 (Falcon)
/// leaves its addresses TBD, so it has no entry. Re-check this table when a fork schedules one.
pub static DRAFT_PQ_PRECOMPILES: &[DraftPqPrecompile] = &[
    DraftPqPrecompile {
        address: 0x12,
        proposed_by: "EIP-8051 (draft) proposes for VERIFY_MLDSA and EIP-8355 (draft) for \
                      VERIFY_MLDSA44",
    },
    DraftPqPrecompile {
        address: 0x13,
        proposed_by: "EIP-8051 (draft) proposes for VERIFY_MLDSA_ETH and EIP-8355 (draft) for \
                      VERIFY_MLDSA65",
    },
    DraftPqPrecompile {
        address: 0x14,
        proposed_by: "EIP-8355 (draft) proposes for VERIFY_MLDSA87",
    },
];

/// Looks up a draft post-quantum precompile by address.
pub fn draft_pq_precompile(address: u64) -> Option<&'static DraftPqPrecompile> {
    DRAFT_PQ_PRECOMPILES.iter().find(|p| p.address == address)
}

/// Formats where a precompile came from, for diagnostics.
pub(crate) fn origin(p: &ClassicalPrecompile) -> String {
    if p.eip == 0 { "Frontier".to_owned() } else { format!("EIP-{}", p.eip) }
}
