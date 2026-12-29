#!/usr/bin/env python3
import json
import re
import sys

# Equivalent regex patterns for baseline throughput comparison
PAT_SECRET = r"(?<![A-Za-z0-9_])(?:sk-[A-Za-z0-9_-]{15,2044}[A-Za-z0-9]|ghp_[A-Za-z0-9_-]{19,2043}[A-Za-z0-9]|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{3,}[A-Za-z0-9])(?![A-Za-z0-9])"
PAT_EMAIL = r"(?<![A-Za-z0-9])[A-Za-z0-9](?:[A-Za-z0-9._%+\-]{0,62}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}(?![A-Za-z0-9@])"
PAT_CARD = r"(?<![A-Za-z0-9])\d(?:[ \-]?[0-9]){12,18}(?![A-Za-z0-9])"
PAT_SSN = r"(?<![A-Za-z0-9])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9])"
PAT_IP = r"(?<![A-Za-z0-9])(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?![A-Za-z0-9])"

COMBINED = re.compile(
    f"(?P<secret>{PAT_SECRET})|(?P<email>{PAT_EMAIL})|(?P<card>{PAT_CARD})|(?P<ssn>{PAT_SSN})|(?P<ip>{PAT_IP})"
)

def luhn_ok(s: str) -> bool:
    digits = [ord(c) - 48 for c in s if '0' <= c <= '9']
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    dbl = False
    for d in reversed(digits):
        v = (d * 2 - 9 if d >= 5 else d * 2) if dbl else d
        total += v
        dbl = not dbl
    return total % 10 == 0

def sanitize_str(s: str, counts: dict) -> str:
    def repl(m):
        k = m.lastgroup
        txt = m.group(0)
        if k == "secret":
            if (txt.startswith("sk-") and len(set(txt[3:])) < 4) or (txt.startswith("ghp_") and len(set(txt[4:])) < 4):
                return txt
            counts["secret"] += 1
            return "[REDACTED_SECRET]"
        if k == "card":
            if not luhn_ok(txt):
                return txt
            counts["card"] += 1
            return "[REDACTED_CARD]"
        if k == "email":
            counts["email"] += 1
            return "[REDACTED_EMAIL]"
        if k == "ssn":
            counts["ssn"] += 1
            return "[REDACTED_SSN]"
        counts["ip"] += 1
        return "[REDACTED_IP]"
    return COMBINED.sub(repl, s)

def sanitize_obj(v, counts):
    if isinstance(v, str):
        return sanitize_str(v, counts)
    if isinstance(v, list):
        return [sanitize_obj(x, counts) for x in v]
    if isinstance(v, dict):
        return {k: sanitize_obj(val, counts) for k, val in v.items()}
    return v

def main():
    in_path, out_path, rec_path = sys.argv[1], sys.argv[2], sys.argv[3]
    total_bytes = 0
    total_records = 0
    passed = 0
    quarantined = 0
    counts = {"secret": 0, "card": 0, "email": 0, "ssn": 0, "ip": 0}
    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        for raw in fin:
            total_bytes += len(raw)
            total_records += 1
            try:
                text = raw.decode("utf-8")
                obj = json.loads(text)
            except Exception:
                quarantined += 1
                continue
            cleaned = sanitize_obj(obj, counts)
            fout.write((json.dumps(cleaned, ensure_ascii=False) + "\n").encode("utf-8"))
            passed += 1
    receipt = {
        "status": "QUARANTINE" if quarantined > 0 else "PASS",
        "total_bytes": total_bytes,
        "total_records": total_records,
        "passed_records": passed,
        "quarantined_records": quarantined,
        "redactions": counts,
    }
    with open(rec_path, "w") as fr:
        json.dump(receipt, fr)

if __name__ == "__main__":
    main()
