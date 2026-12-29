#!/usr/bin/env python3
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time

CORPUS = sys.argv[1] if len(sys.argv) > 1 else "/workspace/bench/corpus_100mb.jsonl"
RATTLE_BIN = sys.argv[2] if len(sys.argv) > 2 else "/workspace/bin/arailon-gate"
RUST_BIN = sys.argv[3] if len(sys.argv) > 3 else "/workspace/bench/rust_baseline/target/release/rust-baseline"
PY_SCRIPT = sys.argv[4] if len(sys.argv) > 4 else "/workspace/bench/python_baseline.py"
RUST_STREAM_BIN = sys.argv[5] if len(sys.argv) > 5 else None


def time_cmd(name, cmd, runs=3):
    times = []
    for r in range(runs + 1):
        t0 = time.perf_counter()
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        dt = time.perf_counter() - t0
        if p.returncode != 0:
            raise RuntimeError(f"{name} failed rc={p.returncode}: {p.stderr.decode(errors='replace')}")
        if r > 0:  # discard run 0 as warmup
            times.append(dt)
    return times


def main():
    size_bytes = os.path.getsize(CORPUS)
    size_mb = size_bytes / (1024 * 1024)
    print(f"Corpus: {CORPUS} ({size_bytes:,} bytes = {size_mb:.2f} MiB)")

    with tempfile.TemporaryDirectory() as td:
        out_simd = os.path.join(td, "out_simd.jsonl")
        rec_simd = os.path.join(td, "rec_simd.json")
        out_scalar = os.path.join(td, "out_scalar.jsonl")
        rec_scalar = os.path.join(td, "rec_scalar.json")
        out_rust_stream = os.path.join(td, "out_rust_stream.jsonl")
        rec_rust_stream = os.path.join(td, "rec_rust_stream.json")
        out_rust = os.path.join(td, "out_rust.jsonl")
        rec_rust = os.path.join(td, "rec_rust.json")
        out_py = os.path.join(td, "out_py.jsonl")
        rec_py = os.path.join(td, "rec_py.json")

        results = []

        t_simd = time_cmd("Rattle AVX2 SIMD", [RATTLE_BIN, "--simd", "--in", CORPUS, "--out", out_simd, "--receipt", rec_simd], runs=3)
        results.append(("Pure Rattle AVX2 SIMD (verified, O3)", t_simd, json.load(open(rec_simd))))

        t_scalar = time_cmd("Rattle Scalar", [RATTLE_BIN, "--scalar", "--in", CORPUS, "--out", out_scalar, "--receipt", rec_scalar], runs=3)
        results.append(("Pure Rattle Scalar (verified, O3)", t_scalar, json.load(open(rec_scalar))))

        simd_bytes = open(out_simd, "rb").read()
        scalar_bytes = open(out_scalar, "rb").read()
        assert simd_bytes == scalar_bytes, "MISMATCH between Rattle SIMD and Scalar outputs!"
        assert open(rec_simd, "rb").read() == open(rec_scalar, "rb").read(), "MISMATCH between Rattle SIMD and Scalar receipts!"
        print("[VERIFIED] Corpus output & audit receipt are 100% byte-identical between Rattle Scalar and Rattle AVX2 SIMD!")

        if RUST_STREAM_BIN and os.path.exists(RUST_STREAM_BIN):
            t_rs = time_cmd("Rust streaming", [RUST_STREAM_BIN, CORPUS, out_rust_stream, rec_rust_stream], runs=3)
            results.append(("Rust zero-DOM streaming (unverified, --release)", t_rs, json.load(open(rec_rust_stream))))
            assert open(out_rust_stream, "rb").read() == simd_bytes, "MISMATCH between Rust streaming and Rattle SIMD outputs!"
            print("[VERIFIED] Rust streaming baseline output is 100% byte-identical to Rattle AVX2 SIMD!")

        if os.path.exists(RUST_BIN):
            t_rust = time_cmd("Rust regex", [RUST_BIN, CORPUS, out_rust, rec_rust], runs=3)
            results.append(("Rust regex + serde_json (unverified, --release)", t_rust, json.load(open(rec_rust))))

        if os.path.exists(PY_SCRIPT):
            t_py = time_cmd("Python re", ["python3", PY_SCRIPT, CORPUS, out_py, rec_py], runs=2)
            results.append(("Python 3 re + json (unverified)", t_py, json.load(open(rec_py))))

        summary = []
        print("\n| Implementation | Median Time (s) | Throughput (MiB/s) | Runs (s) | Redactions (S/C/E/SSN/IP) | Quarantined |")
        print("| :--- | ---: | ---: | :--- | :--- | ---: |")
        for label, ts, rec in results:
            med = statistics.median(ts)
            mbps = size_mb / med
            rd = rec["redactions"]
            rstr = f"{rd['secret']}/{rd['card']}/{rd['email']}/{rd['ssn']}/{rd['ip']}"
            tstr = ", ".join(f"{x:.3f}" for x in ts)
            print(f"| {label} | {med:.3f} | {mbps:.1f} | {tstr} | {rstr} | {rec['quarantined_records']} |")
            summary.append({"label": label, "median_s": med, "mib_s": mbps, "runs_s": ts, "receipt": rec})

        with open(os.path.join(os.path.dirname(CORPUS), "benchmark_results.json"), "w") as jf:
            json.dump({"bytes": size_bytes, "mib": size_mb, "results": summary}, jf, indent=2)


if __name__ == "__main__":
    main()
