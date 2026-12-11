pub mod codec;
pub mod codecs;
pub mod crc;
pub mod error;
pub mod events;
pub mod format;
pub mod method;
pub mod pipeline;
pub mod postprocess;

pub use codec::{CodecDecoder, CodecInfo, CodecKind, CodecRegistry, LzmaCodec, StoringCodec};
pub use codecs::{DeltaCodec, DisPackCodec, ExeCodec, FourByFourCodec, SREP_SIGNATURE, SrepCodec};
pub use crc::{
    CRC32_POLY_IEEE, CRC32_POLY_REPACK_FG, Crc32Hasher, Crc32Mode, KNOWN_POLYNOMIALS,
    StreamingCrc32,
};
pub use error::{FarcError, Result};
pub use events::{ProgressEvent, SCHEMA_VERSION, VersionedEvent};
pub use format::{
    ARC_MAGIC, ArchiveMetadata, BlockDescriptor, BlockType, DataBlockInfo, FileEntry, MemoryBuffer,
    OpenOptions, compute_crc32, find_footer_descriptor, open_archive, open_archive_from_tail,
    open_archive_from_tail_with_options, open_archive_with_options,
};
pub use method::{CodecSpec, MethodChain};
pub use postprocess::{PostprocessReport, apply_installer_patches};
pub use pipeline::{
    discover_volumes,
    OverwriteMode,
    ExtractOptions, ExtractReport, block_has_selected_files, extract_archive,
    extract_archive_from_stream, extract_block_from_reader,
};
