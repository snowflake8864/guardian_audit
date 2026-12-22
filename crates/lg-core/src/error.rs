use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("extraction error: {0}")]
    Extraction(String),
    #[error("analysis error: {0}")]
    Analysis(String),
    #[error("policy error: {0}")]
    Policy(String),
    #[error("enforcement error: {0}")]
    Enforcement(String),
    #[error("audit error: {0}")]
    Audit(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

pub type CoreResult<T> = Result<T, CoreError>;
