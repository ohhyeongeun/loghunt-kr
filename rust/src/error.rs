use thiserror::Error;

/// 사용자에게 그대로 보여 줄 수 있는 오류.
#[derive(Debug, Error)]
pub enum LoghuntError {
    #[error("{0}")]
    Message(String),

    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl LoghuntError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self::Message(msg.into())
    }
}

pub type Result<T> = std::result::Result<T, LoghuntError>;
