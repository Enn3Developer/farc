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

    /// Tail slice passed to `open_archive_from_tail*` did not reach back far enough to cover
    /// the archive's footer or directory control blocks. Fetch from `required_offset` to EOF
    /// and retry.
    #[error(
        "tail slice starting at offset {tail_start:#x} is too short; need archive bytes starting at offset {required_offset:#x}"
    )]
    NeedMoreTailBytes {
        required_offset: u64,
        tail_start: u64,
    },

    /// A codec stage of a solid-block pipeline failed; wraps the stage's own error.
    #[error("stage #{index} '{codec}' failed: {source}")]
    Stage {
        index: usize,
        codec: String,
        #[source]
        source: Box<FarcError>,
    },
}

impl FarcError {
    /// Innermost error, unwrapping any [`FarcError::Stage`] context layers.
    pub fn root_cause(&self) -> &FarcError {
        let mut cur = self;
        while let FarcError::Stage { source, .. } = cur {
            cur = source;
        }
        cur
    }

    /// `true` when this error is only a side effect of a *downstream* consumer going away
    /// (`BrokenPipe` on an inter-stage pipe), never the root cause of a pipeline failure.
    pub fn is_downstream_closed(&self) -> bool {
        matches!(self.root_cause(), FarcError::Io(e) if e.kind() == std::io::ErrorKind::BrokenPipe)
    }
}
