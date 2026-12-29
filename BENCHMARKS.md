# Arailon Gate — 100 MiB Throughput Benchmarks

This document reports end-to-end throughput and parity benchmarks comparing the formally verified **Pure Rattle** builds of **Arailon Gate** (both AVX2 SIMD and scalar paths) against unverified **Rust** (`regex` + `serde_json`, `--release`, LTO) and **Python 3** (`re` + `json`) baselines on an identical 100.00 MiB synthetic mixed code/text/multilingual JSONL corpus.

## 1. Testbed & Toolchain

| Component | Specification |
| :--- | :--- |
| **Host OS** | Arch Linux `7.1.8-arch1-3` (`x86_64`) |
| **CPU** | Intel Core i7-6700HQ @ 2.60 GHz (4 cores / 8 threads, up to 3.50 GHz) |
| **SIMD ISA** | `x86-64-v3`: `sse4_2`, `avx`, `avx2`, `bmi1`, `bmi2` (no AVX-512) |
| **RAM** | 31 GiB DDR4 |
| **Rattle Toolchain** | Prebuilt `linux/amd64` container `dmitriiz/rattle@sha256:5d91e2df0739b9cf20e796fa23d7b18a548431472e8bbff7022b156f0b732471` (cross-checked against `anthropics/rattle` `3237c1496bb7566637d2bacf51c67d8c984d4e56`), Bazel `9.3.1` |
| **Rattle Build Flags** | `o3 = True`, `whole_program = True`, `--processor x86-64-v3` (152 KiB static-pie zero-dependency ELF binary) |
| **Rust Baseline** | `rustc 1.97.1`, `regex 1.13.2`, `serde_json 1.0.157`, `[profile.release] opt-level = 3, lto = true` |
| **Python Baseline** | `Python 3.14.7` (`re` + `json` standard library) |

## 2. Synthetic Corpus Composition

Generated deterministically via [`bench/generate_corpus.py`](bench/generate_corpus.py) (PRNG seed `20261223`):

- **Total size:** `104,857,732` bytes (`100.00 MiB`)
- **Total records:** `213,961` JSONL lines
- **Record mix:**
  - ~40% multi-paragraph technical prose (`docs`)
  - ~40% mixed Rust / Python / SQL source code (`code`)
  - ~15% multilingual UTF-8 (Japanese + accented French + prose)
  - ~5% PII/secret-bearing records (`support-log`)
  - ~0.05% intentionally malformed JSON records (`quarantined`)
- **Injected PII/Secret & Quarantine ground truth:**
  - `2,197` Prefixed Secrets (`sk-`, `ghp_`, `AKIA`, JWT `eyJ...`)
  - `2,066` Luhn-valid Payment Cards (contiguous, space-separated, hyphen-separated)
  - `2,129` Email addresses
  - `2,214` US SSNs (`XXX-XX-XXXX`)
  - `2,095` Strict IPv4 addresses
  - `92` malformed JSONL lines (dropped & quarantined)

## 3. End-to-End JSONL Sanitization Results (100.00 MiB)

Methodology: 1 unmeasured warmup run followed by 3 timed runs (2 timed runs for Python) reading from disk (`--in`) and writing sanitized JSONL (`--out`) plus deterministic JSON audit receipt (`--receipt`). Single-threaded execution for all four implementations.

| Implementation | Verified? | Median Time (s) | Throughput (MiB/s) | Speedup vs. Scalar | Speedup vs. Rust | Runs (s) | Redactions (S/C/E/SSN/IP) | Quarantined |
| :--- | :--- | ---: | ---: | ---: | ---: | :--- | :--- | ---: |
| **Pure Rattle AVX2 SIMD (`-O3`, whole-program)** | **Yes (AnTT)** | **0.591** | **169.2** | **2.14×** | **5.43×** | `0.598, 0.591, 0.588` | `2197/2066/2129/2214/2095` | `92` |
| **Pure Rattle Scalar (`-O3`, whole-program)** | **Yes (AnTT)** | **1.263** | **79.2** | `1.00×` | `2.54×` | `1.289, 1.263, 1.244` | `2197/2066/2129/2214/2095` | `92` |
| Rust `regex` + `serde_json` (`--release`, LTO) | No | 3.211 | 31.1 | `0.39×` | `1.00×` | `3.483, 3.211, 3.206` | `2197/2066/2129/2214/2095` | `92` |
| Python 3 `re` + `json` | No | 22.471 | 4.5 | `0.06×` | `0.14×` | `23.497, 21.446` | `2197/2066/2129/2214/2095` | `92` |

### Parity Verification

- **Byte-for-byte identity (Rattle Scalar vs. Rattle AVX2 SIMD):** Verified on every run by `bench/run_benchmarks.py` — both the full 100 MiB sanitized output file and the JSON audit receipt are **100% byte-identical**.
- **Cross-engine detector parity:** All four implementations produce the exact same `10,701` redactions (`2197/2066/2129/2214/2095`) and `92` quarantined records (`213,869` passed records).

## 4. Raw Streaming `--span-mode` Results (100.00 MiB)

Bypassing JSONL parsing to benchmark the raw chunked byte-stream sanitizer (`ChunkSanitizer` with `OVERLAP_WINDOW = 257`, 64 KiB read chunks, `104,768,980` bytes emitted):

| Mode | Verified? | Median Time (s) | Throughput (MiB/s) | Best Run (s / MiB/s) | Runs (s) |
| :--- | :--- | ---: | ---: | :--- | :--- |
| **Pure Rattle AVX2 SIMD (`--span-mode`)** | **Yes (AnTT)** | **0.777** | **128.7** | `0.684 s` (**146.2 MiB/s**) | `0.984, 0.777, 0.684` |
| **Pure Rattle Scalar (`--span-mode`)** | **Yes (AnTT)** | **1.121** | **89.2** | `1.101 s` (`90.8 MiB/s`) | `1.101, 1.138, 1.121` |

Output between `--span-mode --simd` and `--span-mode --scalar` is verified **100% byte-identical** (`104,768,980` bytes).

## 5. Performance Analysis & Upgraded Baselines

1. **Separating architectural gains from compiler/verification overhead:**
   - **Zero DOM allocation:** `serde_json::from_str::<Value>` allocates heap objects, `BTreeMap`/`Map` entries, and owned `String`s for every record and then re-serializes them. Arailon Gate parses RFC-8259 JSON in a single streaming pass with a stack-allocated `[u8; 512]` container stack and reusable scratch buffers, copying valid syntax and clean strings straight into the output buffer via `Vec::extend_from_copies` (`memcpy`).
   - **Fused AVX2 `u8x32` string, delimiter & trigger pre-filters:** `simd_find_next_json_stop` and `simd_find_next_json_delim` scan 32 bytes per iteration using hardware `vmovdqu` / `vpmaxub` / `vpcmpeqb` / `vpmovmskb` instructions. Clean JSON strings take the formally verified `copy_clean_json_span` fast-path; strings with 2-byte escapes only (`\n`, `\"`, `\\`, etc.) use the zero-copy hard-wall path (`detect_wall_json_esc2`); strings with `\uXXXX` decode, sanitize, and re-escape using reusable scratch buffers.
   - **Zero regex NFA/DFA engine overhead:** All 5 detectors are deterministic, bounded (`<= 2048` bytes), single-pass integer automata compiled with `-O3 --whole-program`.
   - **Honest baseline suite:** `bench/rust_baseline` has been upgraded to avoid cloning clean strings (using `regex::Replacer` + `Cow`), eliminate per-match `HashSet`/`Vec` allocations, and match detector boundary semantics. A second unverified baseline, [`bench/rust_streaming_baseline`](bench/rust_streaming_baseline/src/main.rs), implements the exact same zero-DOM streaming JSONL + byte-automaton architecture in Rust so native `x86-64-v3` runs can measure verified Rattle directly against an apples-to-apples streaming Rust engine. *(Note: the 100 MiB numbers in Sections 3–4 above were captured on the prior baseline commit before the `MAX_TOKEN_LEN = 2048` / `\uXXXX` / `[u8; 512]` / `simd_find_next_json_delim` / Rust-baseline updates; re-run Section 6 on native `x86-64-v3` Linux after rebuilding `bin/arailon-gate` to refresh the table.)*
2. **Why JSONL AVX2 mode outpaces raw `--span-mode`:**
   - In JSONL mode, `parse_json_string` skips non-string JSON syntax (such as numeric `"id": 123456` fields) without scanning for PII, and when a JSON string has zero stop/trigger bytes it bulk-copies the entire string directly with zero lookahead rollback.
   - In raw `--span-mode`, `sanitize_prefix_simd` must preserve the formally proven `TRIGGER_LOOKAHEAD = 64` rollback margin before every trigger byte (including numeric JSON IDs and `_` in code identifiers), triggering more scalar boundary checks on code-heavy input. (`ChunkSanitizer::push` now uses zero-reallocation in-place `core::slice::copy_run` + `truncate` for its `OVERLAP_WINDOW = 2049` overlap tail.)

## 6. Reproducing the Benchmarks

```bash
# 1. Generate the deterministic 100 MiB JSONL corpus (includes >500B RS256 JWTs)
python3 bench/generate_corpus.py bench/corpus_100mb.jsonl

# 2. Build both Rust baselines (--release, LTO)
cargo build --release --manifest-path bench/rust_baseline/Cargo.toml
cargo build --release --manifest-path bench/rust_streaming_baseline/Cargo.toml

# 3. Run the full 5-way benchmark suite (writes bench/benchmark_results.json)
python3 bench/run_benchmarks.py \
  bench/corpus_100mb.jsonl \
  bin/arailon-gate \
  bench/rust_baseline/target/release/rust-baseline \
  bench/python_baseline.py \
  bench/rust_streaming_baseline/target/release/rust-streaming-baseline
```
