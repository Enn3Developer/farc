# farc — TODO & Roadmap

## Traguardo 1 (`v0.1.0`) — Completato ✅

### Fase 1 — Container `.arc` completo (Parser & Listing)
- [x] **Decodifica completa `FOOTER_BLOCK`**: descrittori di blocco, offset relativi, dimensioni compresse/originali, CRC-32, flag locked/comment.
- [x] **Decodifica `DIR_BLOCK`**: albero cartelle, nomi file, dimensioni, CRC, mappatura file ↔ solid block e decompressione LZMA1 nativa.
- [x] **Comando `farc list <archive> [--json]`**: listing completo di `.arc`/`.bin` reali.
- [x] **Verifica su archivi reali + CRC auto-detect**: validato su `fg-01.bin`..`fg-04.bin` (fino a 12,79 GiB / 28.666 file), incluso supporto CRC-32 IEEE (`0xEDB88320`), polinomio repack custom (`0x0895171B`, auto-rilevato) e `--crc-poly`.

### Fase 2 — Motore pipeline multi-thread & I/O veloce
- [x] **Pipeline streaming in RAM**: canali bounded multi-thread tra stadi (`stage N -> stage N-1 -> writer`) senza file temporanei su disco (`pipeline.rs`).
- [x] **Wrapper `4x4` parallelo**: decodifica multi-thread dei blocchi indipendenti con ricomposizione ordinata (`codecs/four_by_four.rs`).
- [x] **Writer su disco ottimizzato**: pre-allocazione file (`set_len`), `BufWriter` 256 KiB, protezione path traversal e verifica **CRC-32 al volo** (IEEE e custom poly).
- [x] **Contratto headless base**: `--json`, `--json-events` (NDJSON con MB/s) ed exit code dedicati (`0`, `1`, `3` CRC/corrotto, `4` codec mancante).

### Fase 3 (Core) — Primi codec nativi in Rust
- [x] **`LZMA1` (FreeArc raw stream)**: decoder nativo in Rust (`lzma-rs`) con parsing parametri (`d`, `lc`, `lp`, `pb`).
- [x] **`SREP` nativo in-process**: decoder streaming Future-LZ v3 (`srep:m3f`/`m3yf`) + IO-LZ v1/v2 con copia LZ77 doubling e zero file temporanei (`codecs/srep.rs`).
- [x] **`delta` nativo**: filtro tabelle binarie FreeArc (`unreorder_table` + `undiff_table`, `codecs/delta.rs`).

### Fase 4 (Base) — Bridge worker esterni (`farc-cls`)
- [x] **Runner `arc.ini` cross-platform**: supporto `[External compressor:*]` + alias multipli, modalità streaming `<stdin>/<stdout>` e temp-file RAII (`$$arcpackedfile$$.tmp`/`$$arcdatafile$$.tmp`), bridge **Wine** trasparente su Linux/macOS (`--plugin-dir`, `--arc-ini`, `--wine-bin`).
- [x] **Micro-benchmark nativo**: `cargo run --release -p farc-core --example bench`.

---

## Traguardo 2 (`v0.2.0`) — Estrazione repack completa & Performance Tuning

### Ottimizzazioni prestazioni
- [ ] **CRC-32 custom slice-by-8**: accelerare i polinomi custom (es. `0x0895171B`) da 1-byte/iter a slice-by-8 (~4–6× più veloce sui file multi-GB).
- [ ] **SREP RAM limiter & spillover su disco (`--ram-limit-mb`)**: gestire archivi >32 GiB con budget RAM configurabile + `mmap`/VM-file opzionale (come `VIRTUAL_MEMORY_MANAGER` in SREP) e supporto **Index-LZ v4**.
- [ ] **SREP block hash verification**: verificare opzionalmente i checksum di blocco SREP (VMAC / Blake2 / MD5).
- [ ] **LZMA1/LZMA2 nativo ad alte prestazioni**: valutare decoder C/SIMD opzionale (feature flag `fast-lzma` via `liblzma` / `lzma-rust2`) per velocizzare ulteriormente i blocchi LZMA grandi.
- [ ] **I/O asincrono / thread writer dedicato**: separare scrittura su SSD e calcolo CRC-32 in thread separati con pool di buffer riusabili (zero allocazioni per chunk).

### Codec nativi mancanti
- [ ] **`exe` (BCJ/x86 filter)**: filtro eseguibili x86 (`0xE8`/`0xE9`) nativo in Rust.
- [ ] **`tor` (Tornado)**: decoder LZ77 veloce di FreeArc.
- [ ] **`rep`**: deduplicazione classica FreeArc.
- [ ] **`mm` (multimedia) / `ppmd`**: codec FreeArc legacy per massima compatibilità con `.arc` storici.

### Bridge CLS & Repack reali (`farc-cls`)
- [ ] **Host CLS nativo (`ClsMain` ABI)**: caricamento dinamico via `libloading` di `cls-*.dll` (Windows) e `cls-*.so`/`.dylib` (Unix) senza overhead di spawn processo.
- [ ] **Test end-to-end su `fg-04.bin` / `fg-03.bin` / `fg-02.bin` / `fg-01.bin`**: estrazione completa con worker esterni (`rzs`, `rzw`, `dispack070`, `xtool`, `lolz`/`magic2`) e verifica MD5/CRC finale.
- [ ] **Cancellazione pulita (`SIGINT` / `SIGTERM`)**: terminare subito eventuali worker figli (anche sotto Wine) e ripulire directory temporanee senza lasciare processi orfani.
- [ ] **Archivi cifrati & password**: decifratura header/blocchi FreeArc (AES / Twofish / Serpent) con `--password`, `FARC_PASSWORD` o stdin.

---

## Traguardo 3 (`v0.3.0`) — Produzione, Integrazione & Cross-Platform

### Affidabilità & UX Headless
- [ ] **Schema JSON/NDJSON versionato (`schema_version: 1`)**: documentare formalmente tutti gli eventi e i payload per launcher/GUI esterni.
- [ ] **Estrazione selettiva & filtri**: `--filter <glob>`, `--exclude <glob>`, `--overwrite` / `--skip-existing`, preservazione `mtime` e permessi Unix.
- [ ] **Archivi multi-volume / split**: supporto automatico a sequenze `fg-01.bin`, `fg-02.bin`, ... in un unico comando `farc extract`.
- [ ] **Fuzzing & test di corruzione**: `cargo-fuzz` su `MemoryBuffer`, `FOOTER_BLOCK`, `DIR_BLOCK`, `delta`, `4x4` e `srep` (zero panic su input malformati).

### Benchmark, Packaging & CI
- [ ] **Benchmark comparativo vs `unarc`**: script riproducibile con tempi, throughput (MiB/s) e picco RSS su archivi reali.
- [ ] **CI Cross-Platform (GitHub Actions)**: build + test automatici su `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin` + release binaries.
- [ ] **C ABI / shared library (`libfarc`)**: opzionale per embedding diretto in launcher C/C++/Python/Electron senza spawn CLI.
