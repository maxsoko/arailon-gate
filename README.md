# Arailon Gate (`arailon-gate`)

**Arailon Gate** is a standalone, zero-dependency, formally verified streaming JSONL/UTF-8 dataset sanitization engine written in pure **Rattle** (`anthropics/rattle`) with machine-checked **AnTT** formal proofs. Designed to sit at the front of an AI training-data ingestion pipeline (`arailon.com`), it validates RFC-3629 UTF-8 and RFC-8259 JSONL records (including strict UTF-16 surrogate pairing), strips PII and credentials inside JSON string values using verified AVX2 SIMD fast-paths and `\uXXXX` escape decoding, quarantines malformed or oversized inputs, and emits a deterministic per-run JSON audit receipt.

- **Static-pie Linux x86-64 binary** (`bin/arailon-gate`), zero runtime dependencies (`statically linked`), zero C/Rust FFI in the verified core.
- **2,483 lines** of Pure Rattle `.rt` implementation + **6,240 lines** of machine-checked AnTT specs, lemmas, loop invariants, and proofs.
- **Zero `sorry` / holes, zero admitted axioms, zero `unsafe`, zero `.axioms` files** across all 4 crates (`detectors`, `simd_scan`, `sanitizer`, `cli`).
- **Verified AVX2 SIMD acceleration** (`u8x32` pre-filters for detector triggers, JSON clean spans, JSON delimiters, and ASCII UTF-8 runs), 100% byte-identical to verified scalar mode.

---

## Architecture

```mermaid
flowchart LR
    IN["Chunked Stdin / File<br/>(--chunk-size N, --max-line-bytes M)"] --> GATE["JsonlStreamGate / ChunkSanitizer<br/>(crates/sanitizer)"]
    GATE -->|Line > max-line-bytes| QUAR["Quarantine & Drop Record<br/>(status = QUARANTINE)"]
    GATE --> UTF8["Verified UTF-8 Validator<br/>AVX2 ASCII fast-path<br/>(is_valid_utf8_simd)"]
    UTF8 -->|Invalid UTF-8| QUAR
    UTF8 -->|Valid RFC-3629| JSON["Iterative RFC-8259 JSON Scanner<br/>(stack [u8; 512], #[total])"]
    JSON -->|Malformed JSON / lone surrogate| QUAR
    JSON -->|Object Keys / Numbers / Syntax| OUT["Sanitized JSONL Output<br/>(verbatim JSON syntax)"]
    JSON -->|JSON String Values| SIMD["Verified AVX2 u8x32 Pre-Filters<br/>(simd_find_next_json_stop &<br/>simd_find_next_json_delim)"]
    SIMD -->|Clean span: proved copy_clean_json_span| OUT
    SIMD -->|Contains \uXXXX escape| DEC["Decode UTF-16 Surrogates & Escapes<br/>-> sanitize_span -> Re-escape"]
    DEC --> OUT
    SIMD -->|Trigger / 2-byte escape wall| DET["5 Verified Byte Automata<br/>Secret > Card > Email > SSN > IPv4<br/>(crates/detectors)"]
    DET -->|Match -> [REDACTED_*]| OUT
    DET -->|No match -> verbatim byte| OUT
    GATE --> REC["Deterministic JSON Audit Receipt<br/>(stderr or --receipt)"]
```

### Crate Layout

| Crate | Role | Key Files |
| :--- | :--- | :--- |
| `crates/detectors` | Pure integer/byte deterministic detectors (`MAX_TOKEN_LEN = 2048`), verified Luhn checker, leftmost-longest selector, and detector meta-theorems (bounds, window locality, wall/tag non-interference, 2-byte JSON escape wall lemma) | `src/{chars,ssn,ipv4,card,email,secret,lib}.rt`, `specs/*.antt`, `lemmas/{Bounds,Window,NonLeak}.antt`, `proofs/*.antt` |
| `crates/simd_scan` | Inline AVX2 `u8x32` vectorized pre-filters (`simd_find_next_trigger`, `simd_find_next_json_stop`, `simd_find_next_json_delim`, `simd_find_non_ascii`) with lane-by-lane equivalence proofs | `src/lib.rt`, `specs/Lib.antt`, `proofs/*.antt` |
| `crates/sanitizer` | Verified UTF-8 validator, scalar & SIMD span sanitizers, zero-reallocation `ChunkSanitizer` (`OVERLAP_WINDOW = 2049`, in-place `copy_run` + `truncate`), iterative JSONL scanner with `[u8; 512]` stack and `\uXXXX` decode/re-escape, bounded-memory `JsonlStreamGate`, and end-to-end Non-Leakage, Chunk-Boundary Equivalence, and Clean JSON Fast-Path proofs | `src/{utf8,span,chunk,jsonl,lib}.rt`, `specs/{Utf8,Span,Lib}.antt`, `lemmas/Theorems.antt`, `proofs/*.antt` |
| `crates/cli` | Zero-dependency `#![never_panics]` CLI binary (`arailon_gate`, `-O3`, `--whole-program`) supporting Unix pipes, file flags, `--max-line-bytes`, and fail-fast CLI validation | `src/main.rt`, `proofs/*.antt` |

---

## Formally Specified Detectors & Semantics

All detectors are pure byte/integer automata (zero floating-point arithmetic, zero heap allocation, bounded by `MAX_TOKEN_LEN = 2048` bytes) with leftmost-longest resolution and fixed priority tie-breaking:

**Precedence:** `Secret > Card > Email > SSN > IPv4`

| Priority | Class | Replacement Tag | Formal Byte-Level Specification |
| :---: | :--- | :--- | :--- |
| 1 | **Prefixed Secrets** | `[REDACTED_SECRET]` | Left boundary `!is_alnum(prev) && prev != '_'`, right boundary `!is_alnum(next)`:<br>• `sk-` (`>= 19` chars, `<= 2048`, `>= 4` distinct body bytes)<br>• `ghp_` (`>= 24` chars, `<= 2048`, `>= 4` distinct body bytes)<br>• `AKIA` (exact 20 chars: `AKIA` + 16 `[A-Z0-9]`)<br>• JWT `eyJ...` (3 dot-separated base64url segments, `<= 2048` chars — covers production RS256/OIDC JWTs) |
| 2 | **Payment Cards** | `[REDACTED_CARD]` | 13–19 ASCII digits with optional single `' '` or `'-'` separator (max 37 bytes), bounded by `!is_alnum` on both sides, passing verified Luhn mod-10 checksum |
| 3 | **Email** | `[REDACTED_EMAIL]` | RFC-subset `local@domain.tld`: local `<= 64` bytes starting/ending alphanumeric, total `<= 2048` bytes, multi-label domain ending in `>= 2` alpha TLD, bounded by `!is_alnum` on both sides (catches `.alice@`, `-alice@`, `_alice@`, and `foo@bar@example.com`) |
| 4 | **US SSN** | `[REDACTED_SSN]` | Exact 11-byte `DDD-DD-DDDD` bounded by `!is_alnum` on both sides |
| 5 | **Strict IPv4** | `[REDACTED_IP]` | Four canonical `0..=255` decimal octets (no leading zeros like `01`), dot-separated, bounded by `!is_alnum` |

### JSON-String-Aware Quarantine, Escape Handling & Audit Receipt

- Every JSONL line is bounded by `--max-line-bytes` (default 16 MiB, max 256 MiB); oversized lines are discarded without buffering and quarantined.
- Valid-sized lines are validated against RFC-3629 UTF-8 (rejecting overlong encodings, UTF-16 surrogates `U+D800..U+DFFF`, values `> U+10FFFF`, truncated sequences, and stray continuation bytes) and RFC-8259 JSON using a fixed stack-allocated `[u8; 512]` container stack (up to nesting depth 512).
- **Only JSON string values** are scanned and redacted; JSON syntax, object keys (with strict `\uXXXX` surrogate-pair validation), numeric literals, booleans, and `null` are preserved verbatim.
- **Hybrid JSON escape handling:**
  - Strings with no `\` and no stop/trigger bytes take a formally verified zero-copy AVX2 fast-path (`copy_clean_json_span`).
  - Strings containing only 2-byte escapes (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`) are scanned segment-by-segment with zero extra copying—formally justified by `detect_wall_json_esc2` proving all 8 decoded bytes act as left/right detector walls.
  - Strings containing `\uXXXX` escapes are fully decoded (enforcing strict UTF-16 surrogate pairing and rejecting lone surrogates), passed as a single contiguous UTF-8 buffer to `sanitize_span` (with live `ensures no_leakage`), and canonically re-escaped—blocking `\uXXXX` evasion (`"alice\u0040example.com"`, `"sk\u002d..."`, `"123\u002d45\u002d6789"`) and boundary distortion (`"foo\u0061123-45-6789"`).
- Malformed JSON, lone UTF-16 surrogates, invalid UTF-8, or oversized lines are dropped cleanly, incrementing `quarantined_records` and setting `"status": "QUARANTINE"`.
- Audit receipt format (emitted to `stderr` or `--receipt <path>`):
  ```json
  {"status":"PASS","total_bytes":1024,"total_records":4,"passed_records":4,"quarantined_records":0,"redactions":{"secret":1,"card":1,"email":1,"ssn":1,"ip":0}}
  ```

---

## Machine-Checked Formal Proofs (AnTT)

Every crate (`detectors`, `simd_scan`, `sanitizer`, `cli`) passes Rattle's `contracts`, `theorem`, `typing`, and `.tests` checks with **zero `sorry`s, zero proof holes, and zero axioms**.

| Property | Where Proven | Exact Formal Statement / Mechanism |
| :--- | :--- | :--- |
| **1. Memory & Arithmetic Safety** | Crate-wide (`#![never_panics]`, `#![total]` on all core crates) | Zero panics, zero out-of-bounds slice/buffer/stack indexing, zero integer overflow/underflow on all offset/length/surrogate arithmetic across arbitrary adversarial inputs. |
| **2. Guaranteed Linear Termination (`O(n)`)** | `#![total]` + explicit decreasing loop measures in `crates/*/proofs/Invariants.antt` | Every detector, Luhn loop, UTF-8 loop, SIMD scan, span sanitizer, chunker, JSONL parser, escape decoder/re-escaper, and oversized-line dropper carries a proved strictly decreasing measure bounded linearly in input length. |
| **3. Non-Leakage Postcondition** | `crates/detectors/lemmas/NonLeak.antt`, `crates/sanitizer/lemmas/Theorems.antt`, wired into `sanitize_span` (`crates/sanitizer/src/span.rt`) and `copy_clean_json_span` (`crates/sanitizer/src/jsonl.rt`) | `sanitize_span_non_leakage : (buf : List ℕ) → NoLeakage (sanitize_span 0 buf).0` and live `ensures no_leakage` on executable `sanitize_span` and `copy_clean_json_span`. Also proved across arbitrary chunk splits (`stream_chunks_non_leakage`) and for 2-byte JSON escape walls (`detect_wall_json_esc2`). |
| **4. Chunk-Boundary Equivalence & In-Place Shift** | `crates/detectors/lemmas/Window.antt`, `crates/sanitizer/lemmas/Theorems.antt`, `crates/sanitizer/src/chunk.rt` | `stream_chunks_equiv : (chunks : List (List ℕ)) → stream_chunks_go 0 [] chunks ≡ sanitize_span 0 (concat_chunks chunks)` with `OVERLAP_WINDOW = 2049`. `ChunkSanitizer::push` (using zero-allocation in-place `core::slice::copy_run` + `truncate`) and `finish` are proved `≡ specs.stream_step` and `≡ specs.sanitize_span`. |
| **5. AVX2 SIMD Equivalence** | `crates/simd_scan/{src/lib.rt,proofs/Lib.antt}`, `crates/detectors/lemmas/Bounds.antt`, `crates/sanitizer/{src/{span,utf8,jsonl}.rt,lemmas/Theorems.antt}` | `simd_find_next_trigger`, `simd_find_next_json_stop`, `simd_find_next_json_delim`, and `simd_find_non_ascii` prove exact candidate-set equivalence (`bounds` + `clean` + `hit`). Combined with `detect_zero_of_no_trigger` (`TRIGGER_LOOKAHEAD = 64`) and `clean_json_span_identity`, `sanitize_prefix_simd`, `is_valid_utf8_simd`, and `parse_json_string`'s clean SIMD fast-path (`copy_clean_json_span`) are formally proved equivalent to the scalar specifications. |
| **6. Bounded Line Memory & Receipt Accounting** | `crates/sanitizer/src/jsonl.rt`, `crates/sanitizer/proofs/{Invariants,Lib}.antt`, `crates/cli/proofs/Invariants.antt` | `JsonlStreamGate::{new, new_with_limit, push_chunk, finish}` formally prove `length pending_line ≤ max_line_bytes`, `passed_records + quarantined_records ≡ total_records`, and `quarantined ≡ ltb 0 quarantined_records` across every chunk. |

---

## Honest Trusted Computing Base (TCB) & Caveats

Per Rattle's [`THREAT_MODEL.md`](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md), Rattle is an **unaudited research preview**. A verified verdict guarantees memory safety, absence of undefined behavior, and adherence to proven contracts subject to:

1. **Proof Checker & Compiler TCB (external to Arailon Gate):** AnTT kernel/elaborator/cache, Rattle front-end MIR lowering, x86-64-v3 & Linux machine model, and container build tooling (`dmitriiz/rattle@sha256:5d91e2df0739b9cf20e796fa23d7b18a548431472e8bbff7022b156f0b732471`).
2. **Resource Exhaustion Semantics:** Rattle's backend theorem permits clean trap aborts on stack overflow or heap OOM. `JsonlStreamGate` bounds per-line buffering via `--max-line-bytes` (default 16 MiB).
3. **CLI `#[unconfined]` I/O Boundary (`crates/cli/src/main.rt`):** `main`, `write_fd_all`, `write_file_all`, `flush_output`, and `open_path_string` are marked `#[unconfined]` under `#![never_panics]`.
4. **Specification Scope:**
   - `NoLeakage` proves zero unredacted matches against the **formal byte-level detector specifications**. Unstructured natural-language PII (e.g., person names) and unprefixed random secrets are outside the deterministic byte-automaton specification.
   - `sanitize_jsonl_line` proves memory safety, panic-freedom, `#![total]` linear termination, verified UTF-8 validation, verified `copy_clean_json_span` SIMD fast-path soundness, verified `sanitize_span` (with live `ensures no_leakage` on every scanned/decoded string value), and exact receipt/buffer-bound invariants. End-to-end JSON grammar conformance, `\uXXXX` decode/re-escape parity, and JSONL chunk-boundary equivalence are additionally verified by `tests/adversarial_test.py`.

---

## CLI Usage

```bash
# 1. Unix filter mode (stdin -> stdout, JSON audit receipt -> stderr)
cat dataset.jsonl | ./bin/arailon-gate > clean.jsonl 2> receipt.json

# 2. Explicit file mode (AVX2 SIMD enabled by default, 16 MiB line limit)
./bin/arailon-gate --in dataset.jsonl --out clean.jsonl --receipt receipt.json

# 3. Custom line-length cap & fail-closed pipeline gating (exit code 3 on quarantine)
./bin/arailon-gate --max-line-bytes 1048576 --strict-exit --in dataset.jsonl --out clean.jsonl --receipt receipt.json

# 4. Force verified scalar reference path (guaranteed byte-identical to --simd)
./bin/arailon-gate --scalar --in dataset.jsonl --out clean.jsonl --receipt receipt.json

# 5. Raw streaming byte-span mode (ChunkSanitizer with OVERLAP_WINDOW = 2049)
./bin/arailon-gate --span-mode --chunk-size 64 --in raw.txt --out raw_clean.txt
```

### Flags & Exit Codes

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--in <path>` | `stdin` | Input file path |
| `--out <path>` | `stdout` | Sanitized output file path |
| `--receipt <path>` | `stderr` | Deterministic JSON audit receipt path (JSONL mode only) |
| `--simd` / `--scalar` | `--simd` | Select verified AVX2 `u8x32` fast-path or scalar reference path |
| `--chunk-size <N>` | `65536` | Streaming read chunk size (`1..=1048576` bytes) |
| `--max-line-bytes <N>` | `16777216` | Maximum JSONL line size (`1..=268435456` bytes; oversized lines are quarantined, JSONL mode only) |
| `--span-mode` | off | Run raw `ChunkSanitizer` stream mode instead of JSONL mode (incompatible with `--receipt`, `--strict-exit`, `--max-line-bytes`) |
| `--strict-exit` | off | Exit with status `3` if any record was quarantined (JSONL mode only) |

Exit codes: `0` = success (PASS, or QUARANTINE without `--strict-exit`), `1` = I/O error, `2` = invalid CLI arguments or incompatible flag combination, `3` = quarantined records under `--strict-exit`.

---

## Reproduction Commands

```bash
# 1. Full Rattle + AnTT verification & O3 whole-program verified binary build
#    (requires >= 16 GiB RAM inside x86-64 Linux Rattle container to check @rattle//library/{core,std} theorems + verdict)
bazel build \
  //crates/detectors:detectors \
  //crates/simd_scan:simd_scan \
  //crates/sanitizer:sanitizer \
  //crates/cli:arailon_gate

# Export standalone verified static binary
cp bazel-bin/crates/cli/arailon_gate bin/arailon-gate && chmod 755 bin/arailon-gate

# 2. Run adversarial tests, \uXXXX evasion & surrogate tests, --max-line-bytes tests, & chunk-boundary sweep
python3 tests/adversarial_test.py bin/arailon-gate

# 3. Generate 100 MiB corpus and run full 5-way benchmark comparison (see BENCHMARKS.md)
python3 bench/generate_corpus.py bench/corpus_100mb.jsonl
cargo build --release --manifest-path bench/rust_baseline/Cargo.toml
cargo build --release --manifest-path bench/rust_streaming_baseline/Cargo.toml
python3 bench/run_benchmarks.py \
  bench/corpus_100mb.jsonl \
  bin/arailon-gate \
  bench/rust_baseline/target/release/rust-baseline \
  bench/python_baseline.py \
  bench/rust_streaming_baseline/target/release/rust-streaming-baseline
```

See [`VERIFICATION_LOG.txt`](VERIFICATION_LOG.txt) for captured verification logs and [`BENCHMARKS.md`](BENCHMARKS.md) for benchmark methodology and results.
