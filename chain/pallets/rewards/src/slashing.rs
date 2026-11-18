use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_runtime::RuntimeDebug;

#[derive(
    Clone,
    Copy,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub enum SlashReason {
    AuditFailure,
    ByzantineGradient,
    MalformedProof,
    Inactivity,
    SketchMismatch,
    PayloadInconsistency,
    MissingSketchOpening,
    /// Attributable silence, distinct from a committee fraud verdict.
    MissingAuditReveal,
}

impl SlashReason {
    pub fn base_bps(&self) -> u16 {
        match self {
            Self::AuditFailure => 1_000,
            Self::MissingAuditReveal => 1_000,
            Self::ByzantineGradient => 3_500,
            Self::MalformedProof => 1_500,
            Self::Inactivity => 200,
            Self::SketchMismatch => 2_500,
            Self::PayloadInconsistency => 3_000,
            Self::MissingSketchOpening => 1_000,
        }
    }

    pub fn escalation_bps(&self) -> u16 {
        match self {
            Self::AuditFailure => 250,
            Self::MissingAuditReveal => 250,
            Self::ByzantineGradient => 500,
            Self::MalformedProof => 300,
            Self::Inactivity => 50,
            Self::SketchMismatch => 400,
            Self::PayloadInconsistency => 500,
            Self::MissingSketchOpening => 250,
        }
    }

    pub fn reputation_penalty(&self) -> u32 {
        match self {
            Self::AuditFailure => 2_000,
            Self::MissingAuditReveal => 2_000,
            Self::ByzantineGradient => 4_000,
            Self::MalformedProof => 2_500,
            Self::Inactivity => 750,
            Self::SketchMismatch => 3_000,
            Self::PayloadInconsistency => 3_500,
            Self::MissingSketchOpening => 2_000,
        }
    }
}

#[derive(
    Clone,
    Copy,
    Eq,
    PartialEq,
    Encode,
    Decode,
    DecodeWithMemTracking,
    TypeInfo,
    MaxEncodedLen,
    RuntimeDebug,
)]
pub struct SlashOutcome {
    pub remaining_balance: u128,
    pub slashed_amount: u128,
    pub applied_bps: u16,
    pub prior_offences: u32,
}

pub fn apply_slash(balance: u128, reason: &SlashReason, prior_offences: u32) -> SlashOutcome {
    let applied_bps = ((reason.base_bps() as u32)
        .saturating_add(prior_offences.saturating_mul(reason.escalation_bps() as u32)))
    .min(8_000) as u16;

    let slashed_amount = balance.saturating_mul(applied_bps as u128) / 10_000u128;
    SlashOutcome {
        remaining_balance: balance.saturating_sub(slashed_amount),
        slashed_amount,
        applied_bps,
        prior_offences,
    }
}
