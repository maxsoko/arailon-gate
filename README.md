<div align="center">

# Arailon Gate

**Formally Verified, Zero-Dependency Streaming JSONL/UTF-8 PII & Secret Sanitization Engine**

Built in pure [**Rattle**](https://github.com/anthropics/rattle) with machine-checked **AnTT** formal proofs and verified **AVX2 SIMD** acceleration.

[![Language: Pure Rattle](https://img.shields.io/badge/language-Pure%20Rattle%20%2B%20AnTT-5B4B8A?style=flat-square)](https://github.com/anthropics/rattle)
[![Proofs: Zero Sorry & Zero Axioms](https://img.shields.io/badge/proofs-0%20sorry%20%7C%200%20axioms%20%7C%200%20unsafe-2E8B57?style=flat-square)](VERIFICATION_LOG.txt)
[![Target: x86-64-v3 AVX2](https://img.shields.io/badge/ISA-x86--64--v3%20AVX2-007ACC?style=flat-square)](crates/simd_scan/src/lib.rt)
[![Throughput: 169.2 MiB/s](https://img.shields.io/badge/throughput-169.2%20MiB%2Fs-D97706?style=flat-square)](BENCHMARKS.md)
[![Binary: Static PIE Linux](https://img.shields.io/badge/binary-static--pie%20x86__64%20Linux-4B5563?style=flat-square)](crates/cli/BUILD.bazel)

</div>

---

**Arailon Gate** (`arailon-gate`) sits at the front of an AI training-data ingestion pipeline ([arailon.com](https://arailon.com)) to mathematically guarantee that ingested text and code corpora are validated for RFC-3629 UTF-8 and RFC-8259 JSONL, stripped of PII and prefixed credentials inside JSON string values, and quarantined on malformed or oversized records—with **zero memory-safety bugs**, **zero panics**, **strictly $O(n)$ linear termination**, **zero chunk-boundary leaks**, and **verified AVX2 SIMD parity**.

### Contents

- [Key Guarantees & Numbers](#key-guarantees--numbers)
- [100 MiB Benchmark Highlights](#100-mib-benchmark-highlights)
- [Quickstart Example](#quickstart-example)
- [Architecture](#architecture)
- [Detectors & Hybrid JSON Escape Handling](#detectors--hybrid-json-escape-handling)
- [Machine-Checked Formal Proofs (AnTT)](#machine-checked-formal-proofs-antt)
- [Honest Trusted Computing Base (TCB) & Caveats](#honest-trusted-computing-base-tcb--caveats)
- [CLI Reference](#cli-reference)
- [Build, Verification & Benchmark Reproduction](#build-verification--benchmark-reproduction)

---

## Key Guarantees & Numbers

- **Zero-dependency static-pie binary** (`x86-64-v3` Linux ELF, zero C/Rust FFI in the verified core, zero runtime shared libraries).
- **8,723 total lines** across 4 crates: **2,483 LOC** of Pure Rattle (`.rt`) + **6,240 LOC** of machine-checked AnTT specifications, lemmas, loop invariants, and proofs (`.antt`).
- **Zero `sorry` / proof holes, zero admitted axioms, zero `unsafe`, zero `.axioms` files** across all 4 crates (`detectors`, `simd_scan`, `sanitizer`, `cli`).
- **Defends against real-world sanitizer bypasses:**
  - **ReDoS / backtracking:** Mathematically ruled out via `#![total]` with strictly decreasing linear loop measures.
  - **Chunk-split leaks:** Formally proved identical across arbitrary chunk splits via `OVERLAP_WINDOW = 2049` (`stream_chunks_equiv`).
  - **JSON `\uXXXX` escape evasion:** Strings containing `\uXXXX` escapes are fully decoded (enforcing strict UTF-16 surrogate pairing), sanitized contiguously under live `ensures no_leakage`, and canonically re-escaped.
  - **Memory exhaustion DoS:** Hard per-line memory bound (`--max-line-bytes`, default 16 MiB) formally proved in `JsonlStreamGate` (`length pending_line ≤ max_line_bytes`).
  - **SIMD false negatives:** Every AVX2 `u8x32` lane mask is proved exact against its scalar byte predicate, and `sanitize_prefix_simd` / `is_valid_utf8_simd` are proved output-identical to scalar.

---

## 100 MiB Benchmark Highlights

Single-threaded end-to-end JSONL sanitization on a **100.00 MiB** (`104,857,732` bytes, `213,961` records) synthetic mixed prose/code/multilingual corpus with `10,701` injected PII/secret tokens and `92` malformed JSON records (`Intel Core i7-6700HQ @ 2.60 GHz`, AVX2, Arch Linux):

| Implementation | Formally Verified? | Median Time | Throughput | vs. Scalar | vs. Rust | Redactions (S/C/E/SSN/IP) | Quarantined |
| :--- | :---: | ---: | ---: | ---: | ---: | :--- | ---: |
| **Pure Rattle AVX2 SIMD (`-O3`, whole-program)** | **Yes (AnTT)** | **0.591 s** | **169.2 MiB/s** | **2.14×** | **5.43×** | `2197/2066/2129/2214/2095` | `92` |
| **Pure Rattle Scalar (`-O3`, whole-program)** | **Yes (AnTT)** | **1.263 s** | **79.2 MiB/s** | `1.00×` | `2.54×` | `2197/2066/2129/2214/2095` | `92` |
| Rust `regex` + `serde_json` (`--release`, LTO) | No | 3.211 s | 31.1 MiB/s | `0.39×` | `1.00×` | `2197/2066/2129/2214/2095` | `92` |
| Python 3 `re` + `json` | No | 22.471 s | 4.5 MiB/s | `0.06×` | `0.14×` | `2197/2066/2129/2214/2095` | `92` |

- **100% byte-identical** sanitized output and audit receipt between verified Rattle Scalar and verified Rattle AVX2 SIMD across the entire 100 MiB corpus.
- Full methodology, raw `--span-mode` results (`128.7 MiB/s` median / `146.2 MiB/s` peak), AVX2 disassembly evidence (`532` `ymm` instructions), and the upgraded apples-to-apples streaming Rust baseline ([`bench/rust_streaming_baseline`](bench/rust_streaming_baseline/src/main.rs)) are documented in **[`BENCHMARKS.md`](BENCHMARKS.md)**. *(Note: the table above was recorded prior to the `MAX_TOKEN_LEN = 2048` / `\uXXXX` decode / streaming Rust baseline updates; see [`BENCHMARKS.md`](BENCHMARKS.md#6-reproducing-the-benchmarks) to re-run all 5 implementations on native `x86-64-v3` Linux.)*

---

## Quickstart Example

**Input (`input.jsonl`):**

```json
{"id":1,"text":"Contact alice\u0040example.com or 123-45-6789; key=sk-proj-AbCdEf1234567890XyZ"}
{"id":2,"alice@example.com":4111111111111111,"ip":"10.24.0.18"}
{"broken": "unterminated
```

**Run:**

```bash
./bin/arailon-gate --in input.jsonl --out clean.jsonl --receipt receipt.json
```

**Sanitized Output (`clean.jsonl`):** *(object keys & numeric fields preserved verbatim; `\u0040` decoded & redacted; malformed record dropped)*

```json
{"id":1,"text":"Contact [REDACTED_EMAIL] or [REDACTED_SSN]; key=[REDACTED_SECRET]"}
{"id":2,"alice@example.com":4111111111111111,"ip":"[REDACTED_IP]"}
```

**Deterministic Audit Receipt (`receipt.json`):**

```json
{"status":"QUARANTINE","total_bytes":184,"total_records":3,"passed_records":2,"quarantined_records":1,"redactions":{"secret":1,"card":0,"email":1,"ssn":1,"ip":1}}
```

---

## Architecture

```mermaid
flowchart LR
    IN["Chunked Stdin / File<br/>(--chunk-size N, --max-line-bytes M)"] --> GATE["JsonlStreamGate / ChunkSanitizer<br/>(crates/sanitizer)"]
    GATE -->|Line > max-line-bytes| QUAR["Quarantine & Drop Record<br/>(status = QUARANTINE)"]
    GATE --> UTF8["Verified UTF-8 Validator<br/>AVX2 ASCII fast-path<br/>(is_valid_utf8_simd)"]
    UTF8 -->|Invalid UTF-8| QUAR
    UTF8 -->|Valid RFC-3629| JSON["Iterative RFC-8259 JSON Scanner<br/>(stack [u8; 512], #![total])"]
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

| Crate | Rattle (`.rt`) | AnTT (`.antt`) | Role & Key Files |
| :--- | ---: | ---: | :--- |
| [`crates/detectors`](crates/detectors) | 628 LOC | 4,070 LOC | Pure byte/integer deterministic detectors (`MAX_TOKEN_LEN = 2048`), verified Luhn mod-10 checker, leftmost-longest selector, and detector meta-theorems ([`Bounds.antt`](crates/detectors/lemmas/Bounds.antt), [`Window.antt`](crates/detectors/lemmas/Window.antt), [`NonLeak.antt`](crates/detectors/lemmas/NonLeak.antt)) |
| [`crates/simd_scan`](crates/simd_scan) | 203 LOC | 556 LOC | Inline AVX2 `u8x32` vectorized pre-filters (`simd_find_next_trigger`, `simd_find_next_json_stop`, `simd_find_next_json_delim`, `simd_find_non_ascii`) with lane-by-lane equivalence proofs ([`src/lib.rt`](crates/simd_scan/src/lib.rt), [`proofs/Lib.antt`](crates/simd_scan/proofs/Lib.antt)) |
| [`crates/sanitizer`](crates/sanitizer) | 1,356 LOC | 1,571 LOC | Verified RFC-3629 UTF-8 validator, scalar & SIMD span sanitizers, zero-reallocation `ChunkSanitizer` (`OVERLAP_WINDOW = 2049`), iterative RFC-8259 JSONL scanner with `[u8; 512]` stack & `\uXXXX` decode/re-escape, bounded-memory `JsonlStreamGate`, and end-to-end theorems ([`Theorems.antt`](crates/sanitizer/lemmas/Theorems.antt)) |
| [`crates/cli`](crates/cli) | 296 LOC | 43 LOC | Zero-dependency `#![never_panics]` CLI executable (`arailon_gate`, `-O3`, `--whole-program`) supporting Unix pipes, file I/O, `--max-line-bytes`, and fail-fast flag validation ([`src/main.rt`](crates/cli/src/main.rt)) |
| **Total** | **2,483 LOC** | **6,240 LOC** | **8,723 lines total — zero `sorry`, zero axioms, zero `unsafe`** |

---

## Detectors & Hybrid JSON Escape Handling

All five detectors are pure byte/integer finite automata (zero floating-point arithmetic, zero heap allocation, bounded by `MAX_TOKEN_LEN = 2048` bytes) with **leftmost-longest** match selection and deterministic priority tie-breaking:

**Precedence:** `Secret > Card > Email > SSN > IPv4`

| Priority | Class | Replacement Tag | Formal Byte-Level Specification |
| :---: | :--- | :--- | :--- |
| 1 | **Prefixed Secrets** | `[REDACTED_SECRET]` | Left boundary `!is_alnum(prev) && prev != '_'`, right boundary `!is_alnum(next)`:<br>• `sk-` (`>= 19` chars, `<= 2048`, `>= 4` distinct body bytes)<br>• `ghp_` (`>= 24` chars, `<= 2048`, `>= 4` distinct body bytes)<br>• `AKIA` (exact 20 chars: `AKIA` + 16 `[A-Z0-9]`)<br>• JWT `eyJ...` (3 dot-separated base64url segments, `<= 2048` chars — covers production RS256/OIDC JWTs) |
| 2 | **Payment Cards** | `[REDACTED_CARD]` | 13–19 ASCII digits with optional single `' '` or `'-'` separator (max 37 bytes), bounded by `!is_alnum` on both sides, passing verified Luhn mod-10 checksum |
| 3 | **Email** | `[REDACTED_EMAIL]` | RFC-subset `local@domain.tld`: local `<= 64` bytes starting/ending alphanumeric, total `<= 2048` bytes, multi-label domain ending in `>= 2` alpha TLD, bounded by `!is_alnum` on both sides (catches `.alice@`, `-alice@`, `_alice@`, and `foo@bar@example.com`) |
| 4 | **US SSN** | `[REDACTED_SSN]` | Exact 11-byte `DDD-DD-DDDD` bounded by `!is_alnum` on both sides |
| 5 | **Strict IPv4** | `[REDACTED_IP]` | Four canonical `0..=255` decimal octets (no leading zeros like `01`), dot-separated, bounded by `!is_alnum` |

### JSON-String-Aware Quarantine & Hybrid Escape Handling

- **Bounded streaming:** Every JSONL line is capped at `--max-line-bytes` (default 16 MiB, max 256 MiB); oversized lines are discarded on the fly without unbounded buffering and quarantined.
- **Strict validation:** Each line is checked for RFC-3629 UTF-8 (rejecting overlong encodings, UTF-16 surrogates `U+D800..U+DFFF`, code points `> U+10FFFF`, truncated multibyte sequences, and stray continuation bytes) and RFC-8259 JSON via an iterative stack-allocated `[u8; 512]` container stack (max nesting depth 512).
- **Syntax preservation:** Only **JSON string values** are redacted; JSON structure, object keys (with strict `\uXXXX` surrogate-pair validation), numbers, booleans, and `null` pass through verbatim.
- **Three-tier JSON string fast-path:**
  1. **Zero-copy AVX2 clean path (`copy_clean_json_span`):** Strings containing no `\` and no stop/trigger bytes are bulk-copied via `memcpy`—formally proved equivalent to `sanitize_span` (`clean_json_span_identity`).
  2. **Zero-copy 2-byte escape wall path:** Strings with only 2-byte escapes (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`) are scanned segment-by-segment without allocation—formally justified by `detect_wall_json_esc2` proving all 8 decoded bytes act as left/right detector walls.
  3. **Full `\uXXXX` decode → sanitize → re-escape path:** Strings containing `\uXXXX` escapes are decoded with strict UTF-16 surrogate-pair enforcement (rejecting lone surrogates), sanitized contiguously under live `ensures no_leakage`, and canonically re-escaped—defeating evasion attacks like `"alice\u0040example.com"`, `"sk\u002d..."`, `"123\u002d45\u002d6789"`, and boundary-spoofing prefixes like `"foo\u0061123-45-6789"`.

---

## Machine-Checked Formal Proofs (AnTT)

Every crate (`detectors`, `simd_scan`, `sanitizer`, `cli`) passes Rattle's `contracts`, `theorem`, `typing`, and whole-program `verdict` checks with **zero `sorry`s, zero holes, and zero axioms** (full build & audit log in [`VERIFICATION_LOG.txt`](VERIFICATION_LOG.txt)).

| Proven Property | Source & Proof Modules | Formal Statement / Mechanism |
| :--- | :--- | :--- |
| **1. Memory & Arithmetic Safety** | Crate-wide `#![never_panics]`, `#![total]` | Zero panics, zero out-of-bounds slice/buffer/stack indexing, zero integer overflow/underflow on all offset, length, Luhn, and surrogate arithmetic across arbitrary adversarial inputs. |
| **2. Guaranteed $O(n)$ Linear Termination** | `#![total]` + decreasing measures in [`crates/*/proofs/Invariants.antt`](crates/sanitizer/proofs/Invariants.antt) | Every detector, Luhn loop, UTF-8 loop, AVX2 scan, span sanitizer, chunker, JSONL parser, escape decoder/re-escaper, and oversized-line dropper carries a machine-checked strictly decreasing measure bounded linearly in input size. |
| **3. Non-Leakage Postcondition** | [`NonLeak.antt`](crates/detectors/lemmas/NonLeak.antt), [`Theorems.antt`](crates/sanitizer/lemmas/Theorems.antt), [`span.rt`](crates/sanitizer/src/span.rt), [`jsonl.rt`](crates/sanitizer/src/jsonl.rt) | `sanitize_span_non_leakage : (buf : List ℕ) → NoLeakage (sanitize_span 0 buf).0` wired directly into live `ensures no_leakage` on executable `sanitize_span` and `copy_clean_json_span`: $\forall p < \text{len}(\text{out}),\ \text{detect\_len}(\text{prev\_at}(\text{out}, p), \text{out}, p) \equiv 0$. Also proved for arbitrary chunk splits (`stream_chunks_non_leakage`) and 2-byte JSON escape walls (`detect_wall_json_esc2`). |
| **4. Chunk-Boundary Equivalence & In-Place Shift** | [`Window.antt`](crates/detectors/lemmas/Window.antt), [`Theorems.antt`](crates/sanitizer/lemmas/Theorems.antt), [`chunk.rt`](crates/sanitizer/src/chunk.rt) | `stream_chunks_equiv : (chunks : List (List ℕ)) → stream_chunks_go 0 [] chunks ≡ sanitize_span 0 (concat_chunks chunks)` with `OVERLAP_WINDOW = 2049`. `ChunkSanitizer::push` (using zero-reallocation in-place `core::slice::copy_run` + `truncate`) and `finish` are proved `≡ specs.stream_step` and `≡ specs.sanitize_span`. |
| **5. AVX2 SIMD Equivalence** | [`simd_scan/src/lib.rt`](crates/simd_scan/src/lib.rt), [`Bounds.antt`](crates/detectors/lemmas/Bounds.antt), [`span.rt`](crates/sanitizer/src/span.rt), [`utf8.rt`](crates/sanitizer/src/utf8.rt) | `simd_find_next_trigger`, `simd_find_next_json_stop`, `simd_find_next_json_delim`, and `simd_find_non_ascii` prove exact candidate-set equivalence (`bounds` + `clean` zero-false-negatives + `hit` zero-false-positives). Combined with `detect_zero_of_no_trigger` (`TRIGGER_LOOKAHEAD = 64`) and `clean_json_span_identity`, SIMD paths are proved output-identical to scalar specs. |
| **6. Bounded Line Memory & Receipt Accounting** | [`jsonl.rt`](crates/sanitizer/src/jsonl.rt), [`sanitizer/proofs/Lib.antt`](crates/sanitizer/proofs/Lib.antt) | `JsonlStreamGate::{new, new_with_limit, push_chunk, finish}` formally prove `length pending_line ≤ max_line_bytes`, `passed_records + quarantined_records ≡ total_records`, and `quarantined ≡ ltb 0 quarantined_records` across every chunk. |

> **Real security edge case caught by formal verification:** While proving `sanitize_span_non_leakage`, AnTT rejected an earlier version of `secret_tail_go` on an over-long `sk-` prefix ending in `'-'` immediately followed by an SSN (`sk-<MAX_TOKEN_LEN-6 chars>-123-45-6789`). Under the earlier spec, `match_sk` rejected the capped prefix because the byte past the cap was alphanumeric; then `123-45-6789` was replaced by `[REDACTED_SSN]`, whose leading `'['` created a new valid right boundary that exposed an unredacted `sk-` secret in the emitted output. Updating `secret_tail_go` to track the latest `is_alnum(b) && right_ok(buf, i + 1)` made all 5 detectors strictly prefix-monotone, closed the AnTT proof, and is regression-tested in [`tests/adversarial_test.py`](tests/adversarial_test.py).

---

## Honest Trusted Computing Base (TCB) & Caveats

Per Rattle's [`THREAT_MODEL.md`](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md), Rattle is an **unaudited research preview**. A verified verdict guarantees memory safety, absence of undefined behavior, and adherence to proven contracts **subject to these trusted boundaries**:

1. **Proof Checker & Compiler TCB (external to Arailon Gate):**
   - **AnTT kernel, elaborator, and cache:** New implementation not yet independently audited line-by-line.
   - **Rattle front-end MIR lowering:** Proofs verify the lowered MIR; best-effort front-end lowering bugs are known to exist in research previews.
   - **x86-64-v3 & Linux machine model:** Tested against Lean/emulated models, not formally proven to match physical silicon or every kernel edge case.
   - **Build container & tooling:** Bazel sandbox/cache and prebuilt container `dmitriiz/rattle@sha256:5d91e2df0739b9cf20e796fa23d7b18a548431472e8bbff7022b156f0b732471` (cross-checked against upstream `anthropics/rattle` commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`).
2. **Resource Exhaustion Semantics:** Rattle's backend theorem permits clean trap aborts on stack overflow or heap OOM. `JsonlStreamGate` prevents unbounded per-line heap growth via `--max-line-bytes`.
3. **CLI `#[unconfined]` I/O Boundary ([`crates/cli/src/main.rt`](crates/cli/src/main.rt)):** `main`, `write_fd_all`, `write_file_all`, `flush_output`, and `open_path_string` are marked `#[unconfined]` for Linux file/pipe syscalls while remaining under `#![never_panics]`.
4. **Specification Scope:**
   - `NoLeakage` proves zero unredacted matches against the **formal byte-level detector specifications**. Unstructured natural-language PII (e.g., person names) and unprefixed random strings are outside the deterministic byte-automaton spec.
   - `sanitize_jsonl_line` proves memory safety, panic-freedom, `#![total]` linear termination, verified UTF-8 validation, verified `copy_clean_json_span` SIMD fast-path soundness, verified `sanitize_span` (with live `ensures no_leakage` on every scanned/decoded string value), and exact receipt/buffer-bound invariants. End-to-end JSON grammar conformance, `\uXXXX` decode/re-escape parity, and JSONL chunk-boundary equivalence are additionally validated by [`tests/adversarial_test.py`](tests/adversarial_test.py).

---

## CLI Reference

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

**Exit codes:** `0` = success (`PASS`, or `QUARANTINE` without `--strict-exit`) · `1` = I/O error · `2` = invalid CLI arguments or incompatible flags · `3` = quarantined records under `--strict-exit`.

---

## Build, Verification & Benchmark Reproduction

Requires an `x86-64-v3` (AVX2) Linux host (or container) with `>= 16 GiB` RAM for full `@rattle//library/{core,std}` proof checking and whole-program verdict.

```bash
# 1. Full Rattle + AnTT verification & O3 whole-program verified binary build (inside Rattle container)
bazel build \
  //crates/detectors:detectors \
  //crates/simd_scan:simd_scan \
  //crates/sanitizer:sanitizer \
  //crates/cli:arailon_gate

# Export standalone verified static binary
mkdir -p bin && cp bazel-bin/crates/cli/arailon_gate bin/arailon-gate && chmod 755 bin/arailon-gate

# 2. Run adversarial tests (\uXXXX evasion, UTF-16 surrogates, --max-line-bytes, chunk-boundary sweep, CLI checks)
python3 tests/adversarial_test.py bin/arailon-gate

# 3. Generate deterministic 100 MiB corpus and run the full 5-way benchmark comparison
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

See [`VERIFICATION_LOG.txt`](VERIFICATION_LOG.txt) for captured verification logs and [`BENCHMARKS.md`](BENCHMARKS.md) for detailed 100 MiB benchmark analysis.
