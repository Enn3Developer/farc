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
- [x] **CRC-32 custom slice-by-8**: accelerati i polinomi custom (es. `0x0895171B`) con tabella slice-by-8 condivisa via `Arc` (`584 MiB/s -> 2.637 MiB/s`, **4.5× più veloce**).
- [x] **SREP RAM limiter & spillover su disco (`--ram-limit-mb`)**: budget RAM configurabile con spillover automatico su file temporaneo RAII sia per Future-LZ v3 che per IO-LZ v1/v2.
- [x] **Pool di buffer riusabili nella pipeline**: `PipeWriter`/`PipeReader` riciclano i chunk da 256 KiB tramite canale di ritorno (zero allocazioni per chunk a regime).
- [x] **SREP Index-LZ v4**: supporto al formato v4 con spooling trasparente RAM/spillover del footer/tabella match e riutilizzo del motore Future-LZ (`codecs/srep.rs`).
- [ ] **SREP block hash verification**: verifica opzionale dei checksum di blocco SREP (VMAC / Blake2 / MD5).
- [ ] **LZMA1/LZMA2 nativo ad alte prestazioni**: valutare decoder C/SIMD opzionale (feature flag `fast-lzma` via `liblzma` / `lzma-rust2`) per velocizzare ulteriormente i blocchi LZMA grandi.
- [x] **Thread writer dedicato / I/O asincrono**: scrittura su SSD separata dal calcolo CRC-32 su thread dedicato (`std::thread::scope` + canali bounded con riciclo buffer da 256 KiB + cache directory create in `pipeline.rs`); su `fg-02.bin` (3,49 GiB) **8,13 s (439,0 MiB/s)** (+11,6% rispetto ai 9,07 s precedenti)!

### Codec nativi mancanti
- [x] **`exe` / `bcj` (x86 BCJ filter)**: filtro eseguibili x86 (`0xE8`/`0xE9` CALL/JMP) nativo in Rust (`codecs/exe.rs`, ~4,05 GiB/s).
- [x] **`dispack070` / `dispack` (DisPack 0.70)**: filtro disassembler x86 split-stream nativo in Rust (`codecs/dispack.rs`), validato end-to-end su `fg-04.bin`.
- [x] **`rz` / `rzs` / `rzw` (Razor) 100% nativo in Rust (`codecs/rz.rs`, zero Wine, 0 unsafe)**:
  - [x] Layer 1: parser container `"CM(\x05"` (`rz` / `rzw` seekable + 4B prefix + `rzs` stdio streaming on-demand), verifica CRC-32 IEEE dei chunk, directory varint & stream routing (`0x41efd0`), **rANS 32-bit 2-way interleaved**, FSM 256 stati (`0x428760`), CDF adattive 14-bit (`0x41b920`) e tutte le 13 `BaseExtraTable`.
  - [x] **Stage 1 Dedup** (`0x415590`), **Stage 2 x86/x64 Filter** (`0x401630`), **Stage 3 Core LZ/ROLZ + Literal/Match-Literal + REP + tutti e 16 gli special modes** (`0x4022c0`: Delta-1/2/3/4, Delta-16 mono/stereo, Delta-32, RGB24/RGBA32 YCoCg-R, 2D RGB24 LMS image, 8/16-bit mono/stereo Sign-LMS audio, Order-0 nibble, Raw 32B).
  - [x] Validato bit-a-bit (CRC-32 `0x0895171b`) **100% nativo senza Wine** su:
    - `fg-04.bin` (7,71 MiB, 9 file, `srep+dispack070+delta+rzs`): **134 ms** (prima 4,0 s con Wine — **30× più veloce**).
    - `fg-03.bin` (517,13 MiB, 5.229 file, `srep+dispack070+delta+rzs`): **7,14 s (72,4 MiB/s)**.
    - `fg-02.bin` (**3,49 GiB**, 504 file `.fsb`, `srep:m3yf+4x4:b128mb:rzw` multi-thread): **8,13 s (439,0 MiB/s)**!
- [x] **`xtool` (`XTL0` / `xt2` / `xt3` nativo in Rust, `codecs/xtool.rs`)**:
  - [x] Container `XTL0` completo (header, risorse, LZMA/raw, SREP dedup interno `store_dd`, `DecChunk`, `TStreamHeader` 18B, `EXTENDED_STREAM`, `NESTED_STREAM` ricorsivo, `DUPLICATED_STREAM` ref-counted, gap copy).
  - [x] Restorer nativi bit-exact **ZLib raw deflate** (`libz-sys` statico con `level`/`windowBits`/`memLevel` esatti) e **Zstd** (`zstd` con `compressionLevel`/`windowLog`).
  - [x] **Preflate in Rust puro** (`xt3azp`, `codecs/preflate/`): port del reencoder di preflate (Dirk Steinke, Apache-2.0, la base di `preflate_dll.dll`): coder aritmetico e modelli, hash/seq chain con i reshift a 16 bit, emulazione della ricerca match di zlib, tree predictor e writer deflate, con l'aritmetica wrapping del C++. **Bit-exact su tutti i 27,69 GB di `fg-01`** (109.384 stream), alla pari col C++ compilato con clang. Fixture in `tests/fixtures/preflate` (livelli 1-9, filtered/huffman-only/RLE/fixed, diff multi meta-blocco) e test di robustezza su diff corrotti (niente panic: in release `panic = "abort"`).
  - [x] **Motore XTL0 parallelo**: read-ahead dei chunk (fino a 6 GiB), pool di worker che ricostruisce gli stream anche a cavallo dei chunk, scrittura ordinata con gap, duplicati e dedup store.
  - [x] **XTool 0.9 `precomp` (`xt`, `codecs/xt09.rs`)**: formato reverse-engineered (header `u32 0x08000000`; chunk `i32 count`, record `{u8 codec, u8 level, u32 size}`, `i64 block_size`, blocco, `{u32 gap, raw}` per stream, tail; terminatore `-1`); stream reflate `[u24 hif][u8][u32 deflate_size][hif][raw]`.
  - [x] **Reflate (`hif2raw`) in Rust puro** (`codecs/reflate.rs`): il closed source di Shelwien, ricostruito dal codice macchina di `hif2raw_dll.dll` (disassembly + decompilazione), verificato contro la DLL a livello di token su 77 stream e bit-exact su tutti i 530 stream / **54,7 GB in 46 s** (DLL: 52-80 s, xtool sotto Wine: 85 s). Livelli 1-3 portati ma non coperti dai dati di test.
  - [ ] Estensioni XTool opzionali: LZ4/Oodle (`ooz`) e `png`.
  - [ ] Sub-codec `reflate` dentro `XTL0` (oggi `UnsupportedCodec`; il motore hif2raw ora c'è).
- [ ] **`tor` (Tornado)**: decoder LZ77 veloce di FreeArc.
- [ ] **`rep`**: deduplicazione classica FreeArc.
- [ ] **`mm` (multimedia) / `ppmd`**: codec FreeArc legacy per massima compatibilità con `.arc` storici.
- [x] **`lolz` / `magic2` / `magic2l` (LOLZ v22c4b 100% nativo in Rust, `codecs/lolz/`, zero Wine, 0 `unsafe`)**:
  - [x] Layer 1: header 9B + 2B `mtt1` + chunk framing (`rc_len`/`raw_len`) con **decodifica `mtt1` multi-thread** (`std::thread::scope`), motore rANS 1-way 32-bit (14/15/16-bit binary, 4/7/8/9/16/32-way adaptive CDF, 2-model linear `pmulhuw` CDF mixer, `COST_TABLE` log2 esatta) e sub-block header decoder (`0x14003afc0`).
  - [x] Layer 2: Core LZ + 2-nibble Literal Mixer (`block_type` `0..=63`, tutti i `match_type 0..=15`, 22-slot `rep[]`, `decode_len`, `decode_dist_short/long`).
  - [x] Layer 3: tutti i 9 filtri multimediali adattivi (`media_mode 0..=8`: DXT1/DXT3/DXT5 in `dxt.rs` con 3 modelli colore + 4 modelli alpha adattivi, e immagini 2D 1/2/3/4 B/px in `img2d.rs` con predittori Sign-LMS + Fixed + catch-up).
  - [x] **Verificato 100% bit-a-bit** contro l'oracolo `cls-magic2_x64.exe` su `fg-01.bin` chunk 0 (10.546 sub-block, 512 MiB) e chunk 3 (10.849 sub-block, 512 MiB), e validato su tutti i 6 chunk paralleli (3,00 GiB / 3,22 GB)!
  - [x] **Ottimizzazioni prestazioni LOLZ (`> 200 MB/s`)**: cached `cost_tbl`, `renorm` split fast/cold-path, binary search branchless `find_sym::<N>`, `update_cdf::<N>` auto-vectorizzabile, bulk LZ copy (`resize`/`extend_from_within`), unrolled `argmin_u8_{4,8}` e streaming work-stealing `mtt1` worker pool (6 core):
    - Single-thread (chunk 0, 512 MiB): `16,59 s -> 12,33 s` (**41,5 MiB/s / 43,5 MB/s**, +34,5%).
    - Multi-thread 6T (chunks 0..5, **3,00 GiB**): **15,07 s** => **203,9 MiB/s (213,8 MB/s)**!
  - [ ] Modalità LOLZ opzionali legacy (`cm_mode != 0`, `ldmf`, `rolz_mode != 0`, `media_mode 9..=13`): ancora gestibili tramite `--arc-ini`.

### Bridge CLS & Repack reali (`farc-cls`)
- [x] **Fix deadlock 2-pipe in `farc-cls` + test reali end-to-end su `fg-04.bin` e `fg-03.bin`**:
  - `fg-04.bin`: 9 file + 2 dir (7,71 MiB) estratti e verificati CRC-32 (`0x0895171b`) al 100%.
  - `fg-03.bin`: **5.229 file + 151 dir (517,13 MiB)** estratti e verificati CRC-32 (`0x0895171b`) in **9,9 s (52,2 MiB/s)** con `srep:m3yf` + `dispack070` + `delta` nativi in Rust!
- [x] **Host CLS nativo (`ClsMain` ABI)**: caricamento dinamico via `libloading` di `cls-*.dll` (Windows) e `cls-*.so`/`.dylib` (Unix) senza overhead di spawn processo (`farc-cls/src/cls_host.rs`).
- [x] **Cancellazione (`SIGINT` / `SIGTERM`)**: handler `ctrlc` + flag atomico cooperativo (exit code `130`).
  - [ ] Thread bloccati su pipe in-RAM non controllano il flag: una pipeline ferma non reagisce a SIGTERM finché uno stadio non avanza.
- [x] **Repack completo solo con decoder nativi**: `fg-01`..`fg-04` (34.088 file, 31,6 GB) estratti senza Wine né processi esterni, tutti i CRC-32 verificati, albero confrontato con i listing. Volumi verificati con `fitgirl-bins.md5`.
- [x] **Bridge `farc-cls` affidabile**: percorsi `arc.ini` stile Windows (`xt\xtool.exe`, maiuscole/minuscole), `current_dir` anche in streaming, errore chiaro se il worker manca (exit 4), stderr non-UTF-8, worker ucciso (process group) quando la pipeline fallisce, fine stream decisa da "processo uscito + pipe vuota" (con Wine `wineserver` eredita le pipe e l'EOF non arriva mai), stdout ignorato in temp-file mode.
- [x] **Errori della pipeline**: riportato lo stadio a monte che ha fallito (`stage #N 'codec' failed: ...`) invece dell'EOF a valle; `RUST_LOG=debug` traccia stadi e worker.
- [x] **Obiettivo ≤ 8 minuti per il repack completo — SUPERATO! (`364,35 s` = `6m 04s`)**: tutto in Rust puro (`target-cpu=native`, Ryzen 5 7600, 34.088 file / 31,6 GB, 100% CRC-32 verificati, zero `unsafe` nei codec), contro 620 s prima delle ottimizzazioni (**−41,2%**) e 586 s del vecchio ibrido C++ `preflate_dll.dll` + `hif2raw_dll.dll` (**−37,8%**). Ottenuto con cache piatta lazy + prefiltro dinamico SIMD 8-wide su `head8` in `HashChain::find_match` e `suf8` + `safe_start` in `SeqChain::seq_match` (preflate **2,09x** più veloce: da 58,7 a 122,6 MiB/s), più cap RAM `xtool` ridotto da 6 GiB a 512 MiB con drain immediato dei chunk pronti (`fg-01.bin` 351,03 s / 75,2 MiB/s, `fg-02.bin` 6,73 s / 530,7 MiB/s, `fg-03.bin` 6,26 s, `fg-04.bin` 0,11 s).
- [ ] **Archivi cifrati & password**: decifratura header/blocchi FreeArc (AES / Twofish / Serpent) con `--password`, `FARC_PASSWORD` o stdin.

---

## Traguardo 3 (`v0.3.0`) — Produzione, Integrazione & Cross-Platform

### Affidabilità & UX Headless
- [ ] **Schema JSON/NDJSON versionato (`schema_version: 1`)**: documentare formalmente tutti gli eventi e i payload per launcher/GUI esterni.
- [x] **Estrazione selettiva & filtri**: `--filter <glob>`, `--exclude <glob>`, `--skip-existing` con fast-skip degli interi solid block non selezionati (`pipeline.rs`).
- [ ] **Preservazione metadati (`mtime` & permessi Unix)** + `--overwrite`.
- [ ] **Archivi multi-volume / split**: supporto automatico a sequenze `fg-01.bin`, `fg-02.bin`, ... in un unico comando `farc extract`.
- [ ] **Fuzzing & test di corruzione**: `cargo-fuzz` su `MemoryBuffer`, `FOOTER_BLOCK`, `DIR_BLOCK`, `delta`, `4x4` e `srep` (zero panic su input malformati).

### Benchmark, Packaging & CI
- [ ] **Benchmark comparativo vs `unarc`**: script riproducibile con tempi, throughput (MiB/s) e picco RSS su archivi reali.
- [ ] **CI Cross-Platform (GitHub Actions)**: build + test automatici su `x86_64-unknown-linux-gnu`, `x86_64-pc-windows-msvc`, `aarch64-apple-darwin` + release binaries.
- [ ] **C ABI / shared library (`libfarc`)**: opzionale per embedding diretto in launcher C/C++/Python/Electron senza spawn CLI.
