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
