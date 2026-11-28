//! Confidentiality-preserving responsible-disclosure gate (paper §2.3).
//!
//! `CVSS(E) >= 9.0  =>  phi <- 1` and `E` is sequestered into an isolated
//! append-only local store while suppressing outbound public bus replication.

/// CVSS threshold triggering mandatory disclosure sequestration.
pub const EMBARGO_CVSS_THRESHOLD: f64 = 9.0;

/// Disclosure routing decision for one telemetry event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disclosure {
    /// Event may be replicated onto primary memory/HTTP telemetry buses.
    Public,
    /// Event must be sequestered locally; public sinks are suppressed.
    Embargo,
}

impl Disclosure {
    pub fn as_str(self) -> &'static str {
        match self {
            Disclosure::Public => "public",
            Disclosure::Embargo => "embargo",
        }
    }
}

/// Applies the disclosure invariant to an optional CVSS score.
pub fn disclosure_for(cvss: Option<f64>) -> Disclosure {
    match cvss {
        Some(score) if score.is_finite() && score >= EMBARGO_CVSS_THRESHOLD => Disclosure::Embargo,
        _ => Disclosure::Public,
    }
}

/// Returns the boolean operator-escalation flag `phi` (`requires_human`).
pub fn requires_operator_for(cvss: Option<f64>) -> bool {
    disclosure_for(cvss) == Disclosure::Embargo
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_is_inclusive_at_9() {
        assert_eq!(disclosure_for(Some(9.0)), Disclosure::Embargo);
        assert_eq!(disclosure_for(Some(9.9)), Disclosure::Embargo);
        assert_eq!(disclosure_for(Some(8.9)), Disclosure::Public);
    }

    #[test]
    fn missing_or_nan_score_is_public() {
        assert_eq!(disclosure_for(None), Disclosure::Public);
        assert_eq!(disclosure_for(Some(f64::NAN)), Disclosure::Public);
    }

    #[test]
    fn embargo_sets_operator_flag() {
        assert!(requires_operator_for(Some(9.5)));
        assert!(!requires_operator_for(Some(1.0)));
    }
}
