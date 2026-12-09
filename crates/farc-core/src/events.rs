use serde::{Deserialize, Serialize};

/// Structured, headless progress events emitted as NDJSON (`--json-events`)
/// so external launchers, GUIs, and automation scripts can track extraction cleanly.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ProgressEvent {
    ArchiveOpened {
        path: String,
        archive_size: u64,
        block_count: usize,
    },
    StageStarted {
        stage: String,
        codec: String,
    },
    Progress {
        bytes_read: u64,
        bytes_written: u64,
        total_bytes: Option<u64>,
        throughput_mb_s: f64,
    },
    FileExtracted {
        path: String,
        size: u64,
        crc_verified: bool,
    },
    Warning {
        message: String,
    },
    Completed {
        elapsed_ms: u64,
        total_written: u64,
    },
    Failed {
        error: String,
    },
}

/// Current JSON / NDJSON schema version emitted by `farc` (`--json` / `--json-events`).
pub const SCHEMA_VERSION: u32 = 1;

/// Envelope wrapping a [`ProgressEvent`] with `"schema_version": 1` for NDJSON consumers.
#[derive(Debug, Clone, Serialize)]
pub struct VersionedEvent<'a> {
    pub schema_version: u32,
    #[serde(flatten)]
    pub event: &'a ProgressEvent,
}

impl ProgressEvent {
    /// Wrap this event in a versioned envelope (`"schema_version": 1`).
    pub fn versioned(&self) -> VersionedEvent<'_> {
        VersionedEvent {
            schema_version: SCHEMA_VERSION,
            event: self,
        }
    }
}
