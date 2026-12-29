use regex::{Captures, Regex, Replacer};
use serde_json::Value;
use std::borrow::Cow;
use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};

fn distinct4(bytes: &[u8]) -> bool {
    let mut seen: usize = 0;
    let mut c = [0u8; 3];
    for &b in bytes {
        match seen {
            0 => {
                c[0] = b;
                seen = 1;
            }
            1 => {
                if b != c[0] {
                    c[1] = b;
                    seen = 2;
                }
            }
            2 => {
                if b != c[0] && b != c[1] {
                    c[2] = b;
                    seen = 3;
                }
            }
            _ => {
                if b != c[0] && b != c[1] && b != c[2] {
                    return true;
                }
            }
        }
    }
    false
}

fn luhn_ok(s: &str) -> bool {
    let mut count: usize = 0;
    let mut sum: u32 = 0;
    let mut dbl = false;
    for &b in s.as_bytes().iter().rev() {
        if b.is_ascii_digit() {
            let d = b - b'0';
            let v = if dbl {
                if d >= 5 { d * 2 - 9 } else { d * 2 }
            } else {
                d
            };
            sum += v as u32;
            dbl = !dbl;
            count += 1;
        }
    }
    (13..=19).contains(&count) && sum % 10 == 0
}

#[derive(Default)]
struct Counts {
    secret: u64,
    card: u64,
    email: u64,
    ssn: u64,
    ip: u64,
}

struct SanitizeReplacer<'a> {
    bytes: &'a [u8],
    counts: &'a mut Counts,
}

impl Replacer for SanitizeReplacer<'_> {
    fn replace_append(&mut self, caps: &Captures<'_>, dst: &mut String) {
        let m_all = caps.get(0).unwrap();
        let left_alnum = m_all.start() > 0 && self.bytes[m_all.start() - 1].is_ascii_alphanumeric();
        let right_alnum =
            m_all.end() < self.bytes.len() && self.bytes[m_all.end()].is_ascii_alphanumeric();
        if left_alnum || right_alnum {
            dst.push_str(m_all.as_str());
            return;
        }
        if let Some(m) = caps.name("secret") {
            if m_all.start() > 0 && self.bytes[m_all.start() - 1] == b'_' {
                dst.push_str(m_all.as_str());
                return;
            }
            let txt = m.as_str();
            if (txt.starts_with("sk-") && !distinct4(&txt.as_bytes()[3..]))
                || (txt.starts_with("ghp_") && !distinct4(&txt.as_bytes()[4..]))
            {
                dst.push_str(txt);
                return;
            }
            self.counts.secret += 1;
            dst.push_str("[REDACTED_SECRET]");
        } else if let Some(m) = caps.name("card") {
            let txt = m.as_str();
            if !luhn_ok(txt) {
                dst.push_str(txt);
                return;
            }
            self.counts.card += 1;
            dst.push_str("[REDACTED_CARD]");
        } else if caps.name("email").is_some() {
            if m_all.end() < self.bytes.len() && self.bytes[m_all.end()] == b'@' {
                dst.push_str(m_all.as_str());
                return;
            }
            self.counts.email += 1;
            dst.push_str("[REDACTED_EMAIL]");
        } else if caps.name("ssn").is_some() {
            self.counts.ssn += 1;
            dst.push_str("[REDACTED_SSN]");
        } else {
            self.counts.ip += 1;
            dst.push_str("[REDACTED_IP]");
        }
    }
}

fn sanitize_str(s: &mut String, re: &Regex, counts: &mut Counts) {
    let replaced = re.replace_all(
        s,
        SanitizeReplacer {
            bytes: s.as_bytes(),
            counts,
        },
    );
    if let Cow::Owned(new_s) = replaced {
        *s = new_s;
    }
}

fn sanitize_val(v: &mut Value, re: &Regex, counts: &mut Counts) {
    match v {
        Value::String(s) => sanitize_str(s, re, counts),
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                sanitize_val(item, re, counts);
            }
        }
        Value::Object(map) => {
            for (_, val) in map.iter_mut() {
                sanitize_val(val, re, counts);
            }
        }
        _ => {}
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: rust-baseline <in> <out> <receipt>");
        std::process::exit(2);
    }
    let re = Regex::new(
        r"(?P<secret>(?:sk-[A-Za-z0-9_-]{15,2044}[A-Za-z0-9]|ghp_[A-Za-z0-9_-]{19,2043}[A-Za-z0-9]|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{3,}[A-Za-z0-9]))|(?P<email>[A-Za-z0-9](?:[A-Za-z0-9._%+\-]{0,62}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,})|(?P<card>[0-9](?:[ \-]?[0-9]){12,18})|(?P<ssn>[0-9]{3}-[0-9]{2}-[0-9]{4})|(?P<ip>(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3})",
    )
    .unwrap();

    let fin = File::open(&args[1]).unwrap();
    let fout = File::create(&args[2]).unwrap();
    let mut reader = BufReader::with_capacity(65536, fin);
    let mut writer = BufWriter::with_capacity(65536, fout);

    let mut total_bytes: u64 = 0;
    let mut total_records: u64 = 0;
    let mut passed: u64 = 0;
    let mut quarantined: u64 = 0;
    let mut counts = Counts::default();
    let mut line = Vec::with_capacity(4096);

    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).unwrap();
        if n == 0 {
            break;
        }
        total_bytes += n as u64;
        total_records += 1;
        let Ok(text) = std::str::from_utf8(&line) else {
            quarantined += 1;
            continue;
        };
        let Ok(mut val) = serde_json::from_str::<Value>(text) else {
            quarantined += 1;
            continue;
        };
        sanitize_val(&mut val, &re, &mut counts);
        serde_json::to_writer(&mut writer, &val).unwrap();
        writer.write_all(b"\n").unwrap();
        passed += 1;
    }
    writer.flush().unwrap();

    let status = if quarantined > 0 { "QUARANTINE" } else { "PASS" };
    let rec = format!(
        "{{\"status\":\"{}\",\"total_bytes\":{},\"total_records\":{},\"passed_records\":{},\"quarantined_records\":{},\"redactions\":{{\"secret\":{},\"card\":{},\"email\":{},\"ssn\":{},\"ip\":{}}}}}\n",
        status, total_bytes, total_records, passed, quarantined,
        counts.secret, counts.card, counts.email, counts.ssn, counts.ip
    );
    std::fs::write(&args[3], rec).unwrap();
}
