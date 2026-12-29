#!/usr/bin/env python3
import json
import os
import subprocess
import sys
import tempfile

BIN = sys.argv[1] if len(sys.argv) > 1 else "/workspace/bazel-bin/crates/cli/arailon_gate"

LONG_JWT = (
    b"eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImtleS0yMDI2LTEyIn0."
    b"eyJzdWIiOiJ1c2VyXzEyMzQ1Njc4OTAiLCJpc3MiOiJodHRwczovL2F1dGguYXJhaWxvbi5jb20iLCJhdWQiOiJhcGkiLCJpYXQiOjE3OTgwMDAwMDAsImV4cCI6MTc5ODAwMzYwMCwic2NvcGUiOiJyZWFkIHdyaXRlIn0."
    + (b"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" * 8)
)  # > 500 bytes realistic RS256 JWT


def run_gate(data: bytes, extra_args=None):
    args = [BIN] + (extra_args or [])
    p = subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    return p.returncode, p.stdout, p.stderr


def run_file_mode(data: bytes, extra_args=None):
    with tempfile.TemporaryDirectory() as td:
        inp = os.path.join(td, "in.jsonl")
        outp = os.path.join(td, "out.jsonl")
        recp = os.path.join(td, "receipt.json")
        with open(inp, "wb") as f:
            f.write(data)
        args = [BIN, "--in", inp, "--out", outp, "--receipt", recp] + (extra_args or [])
        p = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out = open(outp, "rb").read() if os.path.exists(outp) else b""
        rec = open(recp, "rb").read() if os.path.exists(recp) else b""
        return p.returncode, out, rec


def assert_eq(got, exp, msg):
    if got != exp:
        raise AssertionError(f"{msg}\n  GOT: {got!r}\n  EXP: {exp!r}")


def main():
    # 1. Core positive & negative detector tests inside valid JSONL
    cases = [
        (
            b'{"text":"Contact alice.smith+tag@sub.example.co.uk. for help"}',
            b'{"text":"Contact [REDACTED_EMAIL]. for help"}',
            {"email": 1},
        ),
        (
            b'{"text":"SSN is [123-45-6789] and not 0123-45-6789 or 123-45-67890"}',
            b'{"text":"SSN is [[REDACTED_SSN]] and not 0123-45-6789 or 123-45-67890"}',
            {"ssn": 1},
        ),
        (
            b'{"ip":"0.0.0.0 and 255.255.255.255. bad: 256.1.1.1 01.2.3.4 1.2.3.00"}',
            b'{"ip":"[REDACTED_IP] and [REDACTED_IP]. bad: 256.1.1.1 01.2.3.4 1.2.3.00"}',
            {"ip": 2},
        ),
        # Luhn valid 13-19 digits + invalid check digit, 12-digit, 20-digit, double-sep
        (
            b'{"cards":"4111111111111111 | 4111-1111-1111-1111 | 4111 1111 1111 1111 | 4111111111111112 | 411111111111 | 41111111111111111234 | 4111--1111-1111-1111"}',
            b'{"cards":"[REDACTED_CARD] | [REDACTED_CARD] | [REDACTED_CARD] | 4111111111111112 | 411111111111 | 41111111111111111234 | 4111--1111-1111-1111"}',
            {"card": 3},
        ),
        # Prefixed secrets: sk-, ghp_, AKIA, short JWT + realistic >500B RS256 JWT + low-distinct rejection
        (
            b'{"sec":"sk-proj-AbCdEf1234567890XyZ ghp_1234567890abcdefghijKLMN AKIAIOSFODNN7EXAMPLE eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c '
            + LONG_JWT
            + b' sk-aaaaaaaaaaaaaaaaaaaa"}',
            b'{"sec":"[REDACTED_SECRET] [REDACTED_SECRET] [REDACTED_SECRET] [REDACTED_SECRET] [REDACTED_SECRET] sk-aaaaaaaaaaaaaaaaaaaa"}',
            {"secret": 5},
        ),
        # Overlapping multi-class tokens (leftmost-longest & priority Secret > Card > Email > SSN > IPv4)
        (
            b'{"ov":"123-45-6789@example.com 192.168.1.1@example.com sk-123-45-6789-abcdef123456"}',
            b'{"ov":"[REDACTED_EMAIL] [REDACTED_EMAIL] [REDACTED_SECRET]"}',
            {"email": 2, "secret": 1},
        ),
        # JSON escapes, keys preserved verbatim, numeric fields untouched, \u0040 decoded & canonicalized
        (
            b"{\"alice@example.com\":4111111111111111,\"val\":\"line1\\n\\\"bob@test.org\\\" \\u0040 \\\\ 10.0.0.1\"}",
            b"{\"alice@example.com\":4111111111111111,\"val\":\"line1\\n\\\"[REDACTED_EMAIL]\\\" @ \\\\ [REDACTED_IP]\"}",
            {"email": 1, "ip": 1},
        ),
        # JSON 2-byte escapes ONLY (zero-copy wall path, no \u fallback)
        (
            b"{\"code\":\"line1\\n\\\"bob@test.org\\\" \\\\ \\t 10.0.0.1\\/path\"}",
            b"{\"code\":\"line1\\n\\\"[REDACTED_EMAIL]\\\" \\\\ \\t [REDACTED_IP]\\/path\"}",
            {"email": 1, "ip": 1},
        ),
        # Valid UTF-8 multibyte (CJK + emoji + Latin) with embedded PII
        (
            '{"utf8":"こんにちは 🚀 café user@domain.io — résumé 123-45-6789"}'.encode("utf-8"),
            '{"utf8":"こんにちは 🚀 café [REDACTED_EMAIL] — résumé [REDACTED_SSN]"}'.encode("utf-8"),
            {"email": 1, "ssn": 1},
        ),
        # Regression test: >MAX_TOKEN_LEN (2048) sk- token + "-" + SSN (prefix monotonicity)
        (
            b'{"edge":"sk-' + (b"AbCd1234" * 255) + b"Xy-123-45-6789" + b'"}',
            b'{"edge":"[REDACTED_SECRET]-[REDACTED_SSN]"}',
            {"secret": 1, "ssn": 1},
        ),
        # Boundary test: exact 2048-byte sk- token followed immediately by "-" + SSN
        (
            b'{"edge2":"sk-' + (b"AbCd1234" * 255) + b"XyZ99-123-45-6789" + b'"}',
            b'{"edge2":"[REDACTED_SECRET]-[REDACTED_SSN]"}',
            {"secret": 1, "ssn": 1},
        ),
        # Idempotence / tag non-interference: literal redaction tags adjacent to PII
        (
            b'{"tags":"[REDACTED_SECRET]123-45-6789[REDACTED_EMAIL]alice@example.com[REDACTED_IP]"}',
            b'{"tags":"[REDACTED_SECRET][REDACTED_SSN][REDACTED_EMAIL][REDACTED_EMAIL][REDACTED_IP]"}',
            {"ssn": 1, "email": 1},
        ),
        # Long clean ASCII string (> 200 bytes) exercising AVX2 32-byte bulk skip
        (
            b'{"clean":"' + (b'the quick brown fox jumps over the lazy dog ' * 8) + b'"}',
            b'{"clean":"' + (b'the quick brown fox jumps over the lazy dog ' * 8) + b'"}',
            {},
        ),
        # \uXXXX escape evasion tests across ALL 5 detector classes!
        (
            b'{"evade":"sk\\u002dproj-AbCdEf1234567890XyZ ghp\\u005f1234567890abcdefghijKLMN AK\\u0049AIOSFODNN7EXAMPLE ey\\u004ahbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}',
            b'{"evade":"[REDACTED_SECRET] [REDACTED_SECRET] [REDACTED_SECRET] [REDACTED_SECRET]"}',
            {"secret": 4},
        ),
        (
            b'{"evade2":"alice\\u0040example.com 123\\u002d45\\u002d6789 4111\\u00201111\\u00201111\\u00201111 192\\u002e168.1.1"}',
            b'{"evade2":"[REDACTED_EMAIL] [REDACTED_SSN] [REDACTED_CARD] [REDACTED_IP]"}',
            {"email": 1, "ssn": 1, "card": 1, "ip": 1},
        ),
        # Mixed 2-byte escape BEFORE \uXXXX (verifies no double-counting on fallback rewind!)
        (
            b'{"mix":"123-45-6789\\nfirst \\u0061lice\\u0040example.com"}',
            b'{"mix":"[REDACTED_SSN]\\nfirst [REDACTED_EMAIL]"}',
            {"ssn": 1, "email": 1},
        ),
        # \uXXXX boundary-distortion negatives (must NOT falsely redact when decoded char is alnum)
        (
            b'{"bnd":"foo\\u0061123-45-6789 123-45-6789\\u0061"}',
            b'{"bnd":"fooa123-45-6789 123-45-6789a"}',
            {},
        ),
        # Valid UTF-16 surrogate pair (\uD83D\uDE80 -> rocket emoji) + control-char re-escape (\u0007)
        (
            b'{"sur":"\\uD83D\\uDE80 \\u0007 123-45-6789"}',
            '{"sur":"🚀 \\u0007 [REDACTED_SSN]"}'.encode("utf-8"),
            {"ssn": 1},
        ),
        # Email prefix-character bypass regression tests (., -, _, +, @, >64 prefix + .email)
        (
            b'{"ep":".alice@example.com -bob@example.com _carol@example.com +dan@example.com @eve@example.com foo@bar@example.com '
            + (b"a" * 64)
            + b'.zoe@example.com"}',
            b'{"ep":".[REDACTED_EMAIL] -[REDACTED_EMAIL] _[REDACTED_EMAIL] +[REDACTED_EMAIL] @[REDACTED_EMAIL] foo@[REDACTED_EMAIL] '
            + (b"a" * 64)
            + b'.[REDACTED_EMAIL]"}',
            {"email": 7},
        ),
        # Valid UTF-16 surrogate pair in object key (preserved verbatim)
        (
            b'{"key\\uD83D\\uDE80":"10.0.0.1"}',
            b'{"key\\uD83D\\uDE80":"[REDACTED_IP]"}',
            {"ip": 1},
        ),
    ]

    for idx, (inp, exp_out, exp_red) in enumerate(cases):
        for mode in (["--simd"], ["--scalar"]):
            rc, out, err = run_gate(inp + b"\n", mode)
            assert_eq(rc, 0, f"case {idx} {mode} exit code")
            assert_eq(out, exp_out + b"\n", f"case {idx} {mode} output")
            # Verify Non-Leakage idempotence: re-scanning emitted output yields 0 redactions & identical bytes
            rc2, out2, err2 = run_gate(out, mode)
            assert_eq(rc2, 0, f"case {idx} {mode} re-scan exit code")
            assert_eq(out2, out, f"case {idx} {mode} re-scan byte-identical")
            rec2 = json.loads(err2.decode("utf-8"))
            assert_eq(sum(rec2["redactions"].values()), 0, f"case {idx} {mode} re-scan zero leakage")
            # Verify emitted JSON is syntactically valid JSON!
            json.loads(out.decode("utf-8"))
            rec = json.loads(err.decode("utf-8"))
            assert_eq(rec["status"], "PASS", f"case {idx} {mode} status")
            assert_eq(rec["passed_records"], 1, f"case {idx} {mode} passed")
            assert_eq(rec["quarantined_records"], 0, f"case {idx} {mode} quarantined")
            assert_eq(rec["passed_records"] + rec["quarantined_records"], rec["total_records"], f"case {idx} {mode} sum")
            for k in ("secret", "card", "email", "ssn", "ip"):
                assert_eq(rec["redactions"][k], exp_red.get(k, 0), f"case {idx} {mode} redaction {k}")

    print(f"[PASS] {len(cases)} core detector + JSON escape/surrogate + UTF-8 tests (scalar & AVX2 SIMD identical)")

    # 2. Malformed JSONL, Unpaired Surrogates & Invalid UTF-8 quarantine tests
    bad_lines = [
        b"",                                          # empty line
        b"{bad json",                               # truncated object
        b'{"a": 1,}',                               # trailing comma
        b'{a: 1}',                                    # unquoted key
        b"{\"a\": \"bad\\qescape\"}",
        b"{\"a\": \"\\u123\"}",
        b'{"a": "ctrl\x01char"}',                 # unescaped control char
        b'{"a": 1} trailing',                       # trailing garbage
        b'[' * 520 + b']' * 520,                      # excessive depth > 512
        b'{"u": "\xc0\x80"}',                     # overlong 2-byte UTF-8
        b'{"u": "\xe0\x80\xaf"}',                 # overlong 3-byte UTF-8
        b'{"u": "\xed\xa0\x80"}',                 # UTF-8 surrogate U+D800
        b'{"u": "\xf4\x90\x80\x80"}',             # > U+10FFFF
        b'{"u": "\x80"}',                         # stray continuation byte
        b'{"u": "\xe2\x82"}',                     # truncated multibyte
        b'{"u": "\\uD800"}',                      # lone high UTF-16 surrogate in value
        b'{"u": "\\uDC00"}',                      # lone low UTF-16 surrogate in value
        b'{"u": "\\uDC00\\uD800"}',               # reversed UTF-16 surrogates
        b'{"u": "\\uD800\\u0041"}',               # high surrogate followed by non-low
        b'{"\\uD800": "ok"}',                     # lone high surrogate in object key
        b'{"\\uDC00": "ok"}',                     # lone low surrogate in object key
    ]
    good_line = b'{"ok":"email test@arailon.com"}'
    mixed = b"\n".join(bad_lines + [good_line]) + b"\n"

    for mode in (["--simd"], ["--scalar"]):
        rc, out, err = run_gate(mixed, mode)
        assert_eq(rc, 0, f"quarantine {mode} exit")
        assert_eq(out, b'{"ok":"email [REDACTED_EMAIL]"}\n', f"quarantine {mode} output drops bad lines")
        rec = json.loads(err.decode("utf-8"))
        assert_eq(rec["status"], "QUARANTINE", f"quarantine {mode} status")
        assert_eq(rec["total_records"], len(bad_lines) + 1, f"quarantine {mode} total")
        assert_eq(rec["passed_records"], 1, f"quarantine {mode} passed")
        assert_eq(rec["quarantined_records"], len(bad_lines), f"quarantine {mode} quarantined")
        rc_strict, _, _ = run_gate(mixed, mode + ["--strict-exit"])
        assert_eq(rc_strict, 3, f"quarantine {mode} strict exit")

    print(f"[PASS] {len(bad_lines)} malformed JSONL, surrogate & invalid UTF-8 quarantine tests (scalar & AVX2 SIMD)")

    # 3. Span Chunk-Boundary Sweep (covering 1..=64 + overlap boundary neighborhood + primes/powers of 2)
    span_payload = (
        b"prefix clean text padding to trigger avx2 fast skip across multiple lanes! "
        b"email=.alice.jones@arailon.com; card=4111-1111-1111-1111; ssn=123-45-6789; "
        b"ip=10.20.30.40; aws=AKIAIOSFODNN7EXAMPLE; openai=sk-proj-AbCdEf1234567890XyZ; "
        b"gh=ghp_1234567890abcdefghijKLMN; "
        b"jwt=" + LONG_JWT + b" "
        b"more clean text without any triggers whatsoever so simd skips right past it "
        b"end_ssn=987-65-4321"
    )
    rc_ref_sc, out_ref_sc, _ = run_gate(span_payload, ["--span-mode", "--scalar", "--chunk-size", "65536"])
    rc_ref_si, out_ref_si, _ = run_gate(span_payload, ["--span-mode", "--simd", "--chunk-size", "65536"])
    assert_eq(rc_ref_sc, 0, "span ref scalar rc")
    assert_eq(rc_ref_si, 0, "span ref simd rc")
    assert_eq(out_ref_si, out_ref_sc, "span ref simd == scalar")
    for secret in [
        b"alice.jones@arailon.com", b"4111-1111-1111-1111", b"123-45-6789", b"10.20.30.40",
        b"AKIAIOSFODNN7EXAMPLE", b"sk-proj-", b"ghp_1234", b"eyJhbGci", b"987-65-4321",
    ]:
        assert secret not in out_ref_si, f"Leaked token {secret!r} in {out_ref_si!r}"

    chunk_sizes = list(range(1, 65)) + [
        127, 128, 255, 256, 257, 509, 512, 1021, 1024, 2046, 2047, 2048, 2049, 2050, 2051, 4096
    ]
    for cs in chunk_sizes:
        rc1, o1, _ = run_gate(span_payload, ["--span-mode", "--simd", "--chunk-size", str(cs)])
        assert_eq(rc1, 0, f"span chunk_size={cs} rc")
        assert_eq(o1, out_ref_si, f"span chunk_size={cs} equivalence failed")
    for cs in (1, 2, 3, 7, 11, 19, 31, 32, 33, 64, 257, 2048, 2049, 2050):
        rc2, o2, _ = run_gate(span_payload, ["--span-mode", "--scalar", "--chunk-size", str(cs)])
        assert_eq(rc2, 0, f"span scalar chunk_size={cs} rc")
        assert_eq(o2, out_ref_sc, f"span scalar chunk_size={cs} equivalence failed")

    print(f"[PASS] Span chunk-boundary sweep across {len(chunk_sizes)} chunk sizes (including OVERLAP_WINDOW=2049) byte-identical!")

    # 4. JSONL Streaming Chunk-Boundary Equivalence & File Mode (--in/--out/--receipt)
    jsonl_corpus = b"\n".join([c[0] for c in cases] + bad_lines[:3]) + b"\n" + cases[0][0]
    rc_jref, out_jref, rec_jref = run_file_mode(jsonl_corpus, ["--simd", "--chunk-size", "65536"])
    rc_jref_sc, out_jref_sc, rec_jref_sc = run_file_mode(jsonl_corpus, ["--scalar", "--chunk-size", "65536"])
    assert_eq(rc_jref, 0, "jsonl file ref rc")
    assert_eq(out_jref, out_jref_sc, "jsonl file simd == scalar")
    assert_eq(rec_jref, rec_jref_sc, "jsonl receipt simd == scalar")
    for cs in (1, 2, 3, 5, 7, 13, 31, 32, 33, 64, 128, 256, 257, 512, 2049, 4096):
        rc_c, out_c, rec_c = run_gate(jsonl_corpus, ["--simd", "--chunk-size", str(cs)])
        assert_eq(rc_c, 0, f"jsonl stream chunk_size={cs} rc")
        assert_eq(out_c, out_jref, f"jsonl stream chunk_size={cs} output")
        assert_eq(rec_c, rec_jref, f"jsonl stream chunk_size={cs} receipt")

    print("[PASS] JSONL streaming chunk-boundary equivalence & file CLI (--in/--out/--receipt) verified!")

    # 5. Bounded Line Length (--max-line-bytes) Oversized Quarantine Tests
    # Exact 64 bytes: {"k":"<56 a's>"} -> 6 + 56 + 2 = 64 bytes
    line_63 = b'{"k":"' + (b"a" * 55) + b'"}'
    line_64 = b'{"k":"' + (b"b" * 56) + b'"}'
    line_65 = b'{"k":"' + (b"c" * 57) + b'"}'
    line_huge = b'{"k":"' + (b"d" * 5000) + b'"}'
    line_ok_pii = b'{"s":"123-45-6789"}'
    assert len(line_63) == 63 and len(line_64) == 64 and len(line_65) == 65
    bounded_input = b"\n".join([line_63, line_64, line_65, line_huge, line_ok_pii]) + b"\n" + line_huge  # trailing oversized without \n
    exp_bounded_out = line_63 + b"\n" + line_64 + b"\n" + b'{"s":"[REDACTED_SSN]"}\n'
    for mode in (["--simd"], ["--scalar"]):
        for cs in (1, 7, 32, 64, 128, 4096):
            rc_b, out_b, err_b = run_gate(
                bounded_input,
                mode + ["--max-line-bytes", "64", "--chunk-size", str(cs)],
            )
            assert_eq(rc_b, 0, f"max-line-bytes {mode} cs={cs} rc")
            assert_eq(out_b, exp_bounded_out, f"max-line-bytes {mode} cs={cs} out")
            rec_b = json.loads(err_b.decode("utf-8"))
            assert_eq(rec_b["status"], "QUARANTINE", f"max-line-bytes {mode} cs={cs} status")
            assert_eq(rec_b["total_records"], 6, f"max-line-bytes {mode} cs={cs} total")
            assert_eq(rec_b["passed_records"], 3, f"max-line-bytes {mode} cs={cs} passed")
            assert_eq(rec_b["quarantined_records"], 3, f"max-line-bytes {mode} cs={cs} quarantined")
            assert_eq(rec_b["redactions"]["ssn"], 1, f"max-line-bytes {mode} cs={cs} ssn")

    print("[PASS] --max-line-bytes oversized line quarantine & chunk invariance verified!")

    # 6. CLI Flag Validation Tests (exit code 2 on invalid combinations)
    bad_cli_invocations = [
        ["--span-mode", "--receipt", "/tmp/unused_receipt.json"],
        ["--span-mode", "--strict-exit"],
        ["--span-mode", "--max-line-bytes", "1024"],
        ["--max-line-bytes", "0"],
        ["--max-line-bytes", "300000000"],
        ["--chunk-size", "0"],
        ["--unknown-flag"],
    ]
    for flags in bad_cli_invocations:
        rc_bad, _, _ = run_gate(b"", flags)
        assert_eq(rc_bad, 2, f"CLI validation failed for {flags}")

    print(f"[PASS] {len(bad_cli_invocations)} CLI flag validation tests returned exit code 2!")
    print("ALL ADVERSARIAL TESTS PASSED!")


if __name__ == "__main__":
    main()
