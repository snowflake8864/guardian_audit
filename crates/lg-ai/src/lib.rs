//! Local AI/classifier adapters for LeakGuard.

pub mod fake;
pub mod onnx;

pub use fake::FakeClassifier;
pub use onnx::{OnnxClassifier, OnnxClassifierConfig, WordPieceTokenizer};
