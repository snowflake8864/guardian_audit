//! Policy loading, validation and pure-function decision engine.

pub mod engine;
pub mod error;
pub mod loader;

pub use engine::DefaultPolicyEngine;
pub use error::PolicyError;
pub use loader::{load_policy_dir, load_policy_file, validate_policies};
