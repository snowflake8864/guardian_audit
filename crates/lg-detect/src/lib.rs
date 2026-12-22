//! Normalization, checksum validators, regex detectors and context/risk scoring.

pub mod catalog;
pub mod detectors;
pub mod normalize;
pub mod risk;
pub mod validators;

pub use detectors::{detect_text, DetectionEngine};
pub use normalize::{extract_digit_runs, fingerprint, mask_value, normalize_text};
pub use risk::assess_risk;
