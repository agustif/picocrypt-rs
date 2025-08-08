use thiserror::Error;

#[derive(Debug, Error)]
pub enum PcError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("format error: {0}")]
    Format(&'static str),
    #[error("auth failed")]
    AuthFailed,
    #[error("insufficient space")]
    InsufficientSpace,
}
