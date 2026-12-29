#!/usr/bin/env python3
import json
import os
import random
import sys

TARGET_BYTES = int(sys.argv[2]) if len(sys.argv) > 2 else 100 * 1024 * 1024
OUT_PATH = sys.argv[1] if len(sys.argv) > 1 else "/workspace/bench/corpus_100mb.jsonl"

CLEAN_PROSE = [
    "Distributed consensus protocols ensure fault tolerance across replicated state machines even when network partitions isolate subsets of participating nodes for extended intervals.",
    "Formal verification establishes mathematical proofs that program executions satisfy safety and liveness specifications across all possible inputs rather than sampled test cases.",
    "Modern superscalar processors rely on branch prediction, out of order execution, and wide vector pipelines to sustain high instruction throughput on streaming workloads.",
    "Dataset curation pipelines normalize formatting, filter duplicate documents, and enforce strict compliance policies before language model pretraining begins.",
    "Memory safety eliminates spatial and temporal memory errors such as buffer overreads, dangling pointers, and uninitialized reads without requiring garbage collection pauses.",
]

CLEAN_CODE = [
    "fn binary_search(xs: &[usize], key: usize) -> Option<usize> {\n    let (mut lo, mut hi) = (0, xs.len());\n    while lo < hi {\n        let mid = lo + (hi - lo) / 2;\n        if xs[mid] < key { lo = mid + 1; } else { hi = mid; }\n    }\n    if lo < xs.len() && xs[lo] == key { Some(lo) } else { None }\n}",
    "def normalize_records(items):\n    out = []\n    for row in items:\n        title = row.get(\"title\", \"\").strip()\n        if title:\n            out.append(title)\n    return out",
    "SELECT region, COUNT(*) AS active_sessions FROM telemetry_events WHERE status = 'ok' GROUP BY region ORDER BY active_sessions DESC;",
]

UTF8_CLEAN = [
    "多言語コーパスの前処理パイプラインでは、不正なバイト列を隔離し、有効な文書のみを学習用データセットへ通します。",
    "La vérification formelle garantit l'absence de débordements et la terminaison linéaire sur chaque entrée streaming.",
]

PII_EMAILS = [
    "alice.chen@arailon.example.com",
    "ops+alerts@infra.corp.io",
    "dev.team-lead@research.org",
]
PII_CARDS = [
    "4111111111111111",
    "4111-1111-1111-1111",
    "5500 0000 0000 0004",
    "3782-822463-10005",
]
PII_SSNS = ["123-45-6789", "987-65-4321", "456-12-8901"]
PII_IPS = ["192.168.1.42", "10.24.0.18", "172.16.254.1"]
PII_SECRETS = [
    "sk-proj-AbCdEf1234567890XyZwVuTsRqPo",
    "ghp_1234567890abcdefghijKLMNOPQRST",
    "AKIAIOSFODNN7EXAMPLE",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yMDI2LTEyIn0."
    "eyJzdWIiOiJ1c2VyXzEyMzQ1Njc4OTAiLCJpc3MiOiJodHRwczovL2F1dGguYXJhaWxvbi5jb20iLCJhdWQiOiJhcGkiLCJpYXQiOjE3OTgwMDAwMDAsImV4cCI6MTc5ODAwMzYwMH0."
    + ("SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" * 8),
]

def main():
    rng = random.Random(20261223)
    written = 0
    records = 0
    injected = {"email": 0, "card": 0, "ssn": 0, "ip": 0, "secret": 0, "malformed": 0}

    with open(OUT_PATH, "wb") as f:
        while written < TARGET_BYTES:
            r = rng.random()
            if r < 0.0005:
                line = b'{"broken": "unterminated' + b"\n"
                injected["malformed"] += 1
            elif r < 0.05:
                # PII-bearing record
                kind = rng.choice(["email", "card", "ssn", "ip", "secret"])
                if kind == "email":
                    tok = rng.choice(PII_EMAILS)
                elif kind == "card":
                    tok = rng.choice(PII_CARDS)
                elif kind == "ssn":
                    tok = rng.choice(PII_SSNS)
                elif kind == "ip":
                    tok = rng.choice(PII_IPS)
                else:
                    tok = rng.choice(PII_SECRETS)
                injected[kind] += 1
                obj = {
                    "id": records,
                    "source": "support-log",
                    "text": rng.choice(CLEAN_PROSE) + f" Ref: {tok}. " + rng.choice(CLEAN_PROSE),
                }
                line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
            elif r < 0.45:
                obj = {
                    "id": records,
                    "source": "docs",
                    "text": rng.choice(CLEAN_PROSE) + " " + rng.choice(CLEAN_PROSE) + " " + rng.choice(CLEAN_PROSE),
                }
                line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
            elif r < 0.85:
                obj = {
                    "id": records,
                    "source": "code",
                    "lang": "mixed",
                    "code": rng.choice(CLEAN_CODE) + "\n\n" + rng.choice(CLEAN_CODE),
                }
                line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
            else:
                obj = {
                    "id": records,
                    "source": "multilingual",
                    "text": rng.choice(UTF8_CLEAN) + " " + rng.choice(CLEAN_PROSE),
                }
                line = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
            f.write(line)
            written += len(line)
            records += 1

    print(json.dumps({"path": OUT_PATH, "bytes": written, "records": records, "injected": injected}, indent=2))

if __name__ == "__main__":
    main()
