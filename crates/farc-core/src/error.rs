use thiserror::Error;

pub type Result<T> = std::result::Result<T, FarcError>;

#[derive(Debug, Error)]
pub enum FarcError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid FreeArc signature (expected 'ArC\\x01')")]
    InvalidSignature,

    #[error("FreeArc footer block not found in archive")]
    FooterNotFound,

    #[error("corrupted block at offset {offset:#x}: {reason}")]
    CorruptedBlock { offset: u64, reason: String },

    #[error("CRC-32 mismatch: expected {expected:#010x}, got {actual:#010x}")]
    CrcMismatch { expected: u32, actual: u32 },

    #[error("invalid compression method chain '{input}': {reason}")]
    InvalidMethodChain { input: String, reason: String },

    #[error("unsupported or unavailable codec: '{0}'")]
    UnsupportedCodec(String),

    #[error("unexpected end of input while parsing {0}")]
    UnexpectedEof(&'static str),

    #[error("operation cancelled by signal")]
    Cancelled,
}
