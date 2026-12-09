#ifndef FARC_H
#define FARC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status / error codes returned by libfarc functions. */
#define FARC_OK                    0
#define FARC_ERR_IO                1
#define FARC_ERR_INVALID_ARG       2
#define FARC_ERR_CORRUPT           3
#define FARC_ERR_UNSUPPORTED_CODEC 4
#define FARC_ERR_CANCELLED         130

/* Overwrite policies for FarcExtractOptions.overwrite_mode */
#define FARC_OVERWRITE_ALWAYS 0
#define FARC_OVERWRITE_SKIP   1
#define FARC_OVERWRITE_NEWER  2
#define FARC_OVERWRITE_ERROR  3

typedef struct FarcArchive FarcArchive;

typedef struct FarcExtractOptions {
    /* Worker thread count (0 = automatic). */
    uint32_t threads;
    /* Soft SREP RAM limit in MiB (0 = unlimited). */
    uint64_t ram_limit_mb;
    /* Non-zero to verify per-file CRC-32 checksums. */
    int32_t verify_crc;
    /* Non-zero to restore file modification timestamps (mtime). */
    int32_t preserve_mtime;
    /* One of FARC_OVERWRITE_* constants. */
    int32_t overwrite_mode;
} FarcExtractOptions;

/*
 * Optional progress callback invoked with a null-terminated versioned JSON
 * event string (schema_version: 1). Returning a non-zero value cancels
 * extraction promptly.
 */
typedef int32_t (*FarcProgressCallback)(const char *event_json, void *user_data);

/* Returns the library version string (static, do not free). */
const char *farc_version(void);

/* Returns the last error message on the current thread (static/TLS, do not free), or NULL. */
const char *farc_last_error(void);

/* Frees a heap-allocated string returned by libfarc (e.g. farc_inspect_json). */
void farc_free_string(char *s);

/* Opens a FreeArc (.arc / .bin) archive for inspection or extraction. Returns NULL on error. */
FarcArchive *farc_open(const char *archive_path);

/* Closes an archive handle previously returned by farc_open. Safe to call with NULL. */
void farc_close(FarcArchive *archive);

/* Returns the number of file/directory entries in the archive, or 0 if archive is NULL. */
size_t farc_file_count(const FarcArchive *archive);

/* Returns the total uncompressed payload size in bytes, or 0 if archive is NULL. */
uint64_t farc_total_orig_size(const FarcArchive *archive);

/* Returns the number of solid data blocks in the archive, or 0 if archive is NULL. */
size_t farc_block_count(const FarcArchive *archive);

/*
 * Serializes archive metadata as a versioned JSON object (schema_version: 1).
 * On FARC_OK, *out_json is allocated and must be freed with farc_free_string().
 */
int32_t farc_inspect_json(const FarcArchive *archive, char **out_json);

/*
 * Extracts all solid blocks of `archive` into `output_dir`.
 * `options` and `on_event` may be NULL for defaults.
 */
int32_t farc_extract(
    FarcArchive *archive,
    const char *output_dir,
    const FarcExtractOptions *options,
    FarcProgressCallback on_event,
    void *user_data
);

#ifdef __cplusplus
}
#endif

#endif /* FARC_H */
