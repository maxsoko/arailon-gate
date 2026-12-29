//! Zero-DOM, zero-dependency streaming Rust baseline implementing the exact same
//! byte-automaton detectors and streaming RFC-8259 JSONL scanner as Arailon Gate
//! (without formal verification proofs) for an honest architectural comparison.

use std::env;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};

const MAX_TOKEN_LEN: usize = 2048;
const TRIGGER_LOOKAHEAD: usize = 64;
const MAX_JSON_DEPTH: usize = 512;

const KIND_NONE: u8 = 0;
const KIND_SECRET: u8 = 1;
const KIND_CARD: u8 = 2;
const KIND_EMAIL: u8 = 3;
const KIND_SSN: u8 = 4;
const KIND_IP: u8 = 5;

#[derive(Default, Copy, Clone)]
struct Counts {
    secret: u64,
    card: u64,
    email: u64,
    ssn: u64,
    ip: u64,
}

impl Counts {
    fn add(&mut self, other: Counts) {
        self.secret += other.secret;
        self.card += other.card;
        self.email += other.email;
        self.ssn += other.ssn;
        self.ip += other.ip;
    }
}

#[inline]
fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}
#[inline]
fn is_email_local(b: u8) -> bool {
    is_alnum(b) || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}
#[inline]
fn is_email_domain(b: u8) -> bool {
    is_alnum(b) || b == b'-'
}
#[inline]
fn is_secret_char(b: u8) -> bool {
    is_alnum(b) || b == b'_' || b == b'-'
}
#[inline]
fn is_trigger(b: u8) -> bool {
    b.is_ascii_digit() || matches!(b, b'@' | b'-' | b'_' | b'K' | b'J')
}
#[inline]
fn is_json_stop(b: u8) -> bool {
    b < 32 || b >= 128 || b == b'"' || b == b'\\' || is_trigger(b)
}
#[inline]
fn right_ok(buf: &[u8], end: usize) -> bool {
    end == buf.len() || !is_alnum(buf[end])
}

fn distinct4(slice: &[u8]) -> bool {
    let mut seen = 0usize;
    let mut c = [0u8; 3];
    for &b in slice {
        match seen {
            0 => {
                c[0] = b;
                seen = 1;
            }
            1 if b != c[0] => {
                c[1] = b;
                seen = 2;
            }
            2 if b != c[0] && b != c[1] => {
                c[2] = b;
                seen = 3;
            }
            3 if b != c[0] && b != c[1] && b != c[2] => return true,
            _ => {}
        }
    }
    false
}

fn luhn_valid(slice: &[u8]) -> bool {
    let mut sum = 0u32;
    let mut dbl = false;
    for &b in slice.iter().rev() {
        if b.is_ascii_digit() {
            let d = b - b'0';
            let v = if dbl {
                if d >= 5 { d * 2 - 9 } else { d * 2 }
            } else {
                d
            };
            sum += v as u32;
            dbl = !dbl;
        }
    }
    sum % 10 == 0
}

fn match_ssn(prev: u8, buf: &[u8], pos: usize) -> usize {
    if is_alnum(prev) || buf.len() - pos < 11 {
        return 0;
    }
    let s = &buf[pos..pos + 11];
    if s[0].is_ascii_digit()
        && s[1].is_ascii_digit()
        && s[2].is_ascii_digit()
        && s[3] == b'-'
        && s[4].is_ascii_digit()
        && s[5].is_ascii_digit()
        && s[6] == b'-'
        && s[7].is_ascii_digit()
        && s[8].is_ascii_digit()
        && s[9].is_ascii_digit()
        && s[10].is_ascii_digit()
        && right_ok(buf, pos + 11)
    {
        11
    } else {
        0
    }
}

fn parse_octet(buf: &[u8], pos: usize) -> usize {
    if pos >= buf.len() || !buf[pos].is_ascii_digit() {
        return 0;
    }
    let d0 = (buf[pos] - b'0') as usize;
    if d0 == 0 || buf.len() - pos < 2 || !buf[pos + 1].is_ascii_digit() {
        return 1;
    }
    let d1 = (buf[pos + 1] - b'0') as usize;
    if buf.len() - pos < 3 || !buf[pos + 2].is_ascii_digit() {
        return 2;
    }
    let d2 = (buf[pos + 2] - b'0') as usize;
    if d0 * 100 + d1 * 10 + d2 <= 255 { 3 } else { 0 }
}

fn match_ipv4(prev: u8, buf: &[u8], pos: usize) -> usize {
    if is_alnum(prev) {
        return 0;
    }
    let l1 = parse_octet(buf, pos);
    if l1 == 0 || pos + l1 >= buf.len() || buf[pos + l1] != b'.' {
        return 0;
    }
    let p2 = pos + l1 + 1;
    let l2 = parse_octet(buf, p2);
    if l2 == 0 || p2 + l2 >= buf.len() || buf[p2 + l2] != b'.' {
        return 0;
    }
    let p3 = p2 + l2 + 1;
    let l3 = parse_octet(buf, p3);
    if l3 == 0 || p3 + l3 >= buf.len() || buf[p3 + l3] != b'.' {
        return 0;
    }
    let p4 = p3 + l3 + 1;
    let l4 = parse_octet(buf, p4);
    if l4 == 0 {
        return 0;
    }
    let end = p4 + l4;
    if right_ok(buf, end) { end - pos } else { 0 }
}

fn match_card(prev: u8, buf: &[u8], pos: usize) -> usize {
    if is_alnum(prev) || pos >= buf.len() || !buf[pos].is_ascii_digit() {
        return 0;
    }
    let limit = buf.len().min(pos + 37);
    let mut i = pos;
    let mut digits = 0usize;
    let mut prev_sep = false;
    let mut best = 0usize;
    while i < limit {
        let b = buf[i];
        if b.is_ascii_digit() {
            digits += 1;
            i += 1;
            prev_sep = false;
            if digits >= 13 && right_ok(buf, i) && luhn_valid(&buf[pos..i]) {
                best = i;
            }
            if digits >= 19 {
                break;
            }
        } else if !prev_sep && (b == b' ' || b == b'-') {
            prev_sep = true;
            i += 1;
        } else {
            break;
        }
    }
    if best > pos { best - pos } else { 0 }
}

fn match_email(prev: u8, buf: &[u8], pos: usize) -> usize {
    if is_alnum(prev) || pos >= buf.len() || !is_alnum(buf[pos]) {
        return 0;
    }
    let local_lim = buf.len().min(pos + 64);
    let mut at_pos = pos;
    while at_pos < local_lim && is_email_local(buf[at_pos]) {
        at_pos += 1;
    }
    if at_pos <= pos || at_pos >= buf.len() || buf[at_pos] != b'@' || !is_alnum(buf[at_pos - 1]) {
        return 0;
    }
    let dom_lim = buf.len().min(pos + MAX_TOKEN_LEN);
    let mut i = at_pos + 1;
    let mut labels = 0usize;
    let mut cur_len = 0usize;
    let mut cur_alpha = true;
    let mut last_alnum = false;
    let mut best = 0usize;
    while i < dom_lim {
        let b = buf[i];
        if is_email_domain(b) {
            if cur_len == 0 && !is_alnum(b) {
                break;
            }
            cur_len += 1;
            cur_alpha = cur_alpha && b.is_ascii_alphabetic();
            last_alnum = is_alnum(b);
            i += 1;
            let next_not_at = i == buf.len() || buf[i] != b'@';
            if labels >= 1 && cur_len >= 2 && cur_alpha && right_ok(buf, i) && next_not_at {
                best = i;
            }
        } else if b == b'.' && cur_len > 0 && last_alnum {
            labels += 1;
            cur_len = 0;
            cur_alpha = true;
            last_alnum = false;
            i += 1;
        } else {
            break;
        }
    }
    if best > pos { best - pos } else { 0 }
}

fn scan_secret_tail(buf: &[u8], start: usize, lim: usize) -> usize {
    let mut i = start;
    let mut last = 0usize;
    while i < lim {
        let b = buf[i];
        if !is_secret_char(b) {
            break;
        }
        if is_alnum(b) && right_ok(buf, i + 1) {
            last = i + 1;
        }
        i += 1;
    }
    last
}

fn match_secret(prev: u8, buf: &[u8], pos: usize) -> usize {
    if is_alnum(prev) || prev == b'_' || pos >= buf.len() {
        return 0;
    }
    let rem = buf.len() - pos;
    let lim = buf.len().min(pos + MAX_TOKEN_LEN);
    match buf[pos] {
        b's' if rem >= 3 && buf[pos + 1] == b'k' && buf[pos + 2] == b'-' => {
            let end = scan_secret_tail(buf, pos + 3, lim);
            if end >= pos + 19 && right_ok(buf, end) && distinct4(&buf[pos + 3..end]) {
                end - pos
            } else {
                0
            }
        }
        b'g' if rem >= 4 && &buf[pos..pos + 4] == b"ghp_" => {
            let end = scan_secret_tail(buf, pos + 4, lim);
            if end >= pos + 24 && right_ok(buf, end) && distinct4(&buf[pos + 4..end]) {
                end - pos
            } else {
                0
            }
        }
        b'A' if rem >= 20 && &buf[pos..pos + 4] == b"AKIA" => {
            if buf[pos + 4..pos + 20]
                .iter()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && right_ok(buf, pos + 20)
            {
                20
            } else {
                0
            }
        }
        b'e' if rem >= 17 && &buf[pos..pos + 3] == b"eyJ" => {
            let mut p1 = pos + 3;
            while p1 < lim && is_secret_char(buf[p1]) {
                p1 += 1;
            }
            if p1 < pos + 7 || p1 >= lim || buf[p1] != b'.' {
                return 0;
            }
            let mut p2 = p1 + 1;
            while p2 < lim && is_secret_char(buf[p2]) {
                p2 += 1;
            }
            if p2 < p1 + 5 || p2 >= lim || buf[p2] != b'.' {
                return 0;
            }
            let end = scan_secret_tail(buf, p2 + 1, lim);
            if end >= p2 + 5 && right_ok(buf, end) {
                end - pos
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn detect_at(prev: u8, buf: &[u8], pos: usize) -> (u8, usize) {
    let l_sec = match_secret(prev, buf, pos);
    let l_card = match_card(prev, buf, pos);
    let l_email = match_email(prev, buf, pos);
    let l_ssn = match_ssn(prev, buf, pos);
    let l_ip = match_ipv4(prev, buf, pos);

    let mut kind = KIND_NONE;
    let mut best = 0usize;
    if l_sec > best {
        kind = KIND_SECRET;
        best = l_sec;
    }
    if l_card > best {
        kind = KIND_CARD;
        best = l_card;
    }
    if l_email > best {
        kind = KIND_EMAIL;
        best = l_email;
    }
    if l_ssn > best {
        kind = KIND_SSN;
        best = l_ssn;
    }
    if l_ip > best {
        kind = KIND_IP;
        best = l_ip;
    }
    (kind, best)
}

fn sanitize_span(buf: &[u8], out: &mut Vec<u8>) -> Counts {
    let mut i = 0usize;
    let mut prev = 0u8;
    let mut c = Counts::default();
    while i < buf.len() {
        let mut trig = i;
        while trig < buf.len() && !is_trigger(buf[trig]) {
            trig += 1;
        }
        let safe_end = if trig == buf.len() {
            buf.len()
        } else {
            trig.saturating_sub(TRIGGER_LOOKAHEAD)
        };
        if safe_end > i {
            out.extend_from_slice(&buf[i..safe_end]);
            prev = buf[safe_end - 1];
            i = safe_end;
        } else {
            let (kind, mlen) = detect_at(prev, buf, i);
            if mlen > 0 {
                let tag: &[u8] = match kind {
                    KIND_SECRET => {
                        c.secret += 1;
                        b"[REDACTED_SECRET]"
                    }
                    KIND_CARD => {
                        c.card += 1;
                        b"[REDACTED_CARD]"
                    }
                    KIND_EMAIL => {
                        c.email += 1;
                        b"[REDACTED_EMAIL]"
                    }
                    KIND_SSN => {
                        c.ssn += 1;
                        b"[REDACTED_SSN]"
                    }
                    _ => {
                        c.ip += 1;
                        b"[REDACTED_IP]"
                    }
                };
                out.extend_from_slice(tag);
                prev = buf[i + mlen - 1];
                i += mlen;
            } else {
                let b = buf[i];
                out.push(b);
                prev = b;
                i += 1;
            }
        }
    }
    c
}

#[inline]
fn hex_val(b: u8) -> Option<u32> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u32),
        b'A'..=b'F' => Some((b - b'A' + 10) as u32),
        b'a'..=b'f' => Some((b - b'a' + 10) as u32),
        _ => None,
    }
}

fn parse_u16_hex(b: &[u8]) -> Option<u32> {
    Some((hex_val(b[0])? << 12) | (hex_val(b[1])? << 8) | (hex_val(b[2])? << 4) | hex_val(b[3])?)
}

fn push_utf8(cp: u32, out: &mut Vec<u8>) {
    if let Some(ch) = char::from_u32(cp) {
        let mut tmp = [0u8; 4];
        out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
    }
}

fn json_escape_bytes(src: &[u8], out: &mut Vec<u8>) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut i = 0;
    while i < src.len() {
        let start = i;
        while i < src.len() && src[i] >= 32 && src[i] != b'"' && src[i] != b'\\' {
            i += 1;
        }
        if i > start {
            out.extend_from_slice(&src[start..i]);
            if i >= src.len() {
                break;
            }
        }
        let b = src[i];
        match b {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            8 => out.extend_from_slice(b"\\b"),
            12 => out.extend_from_slice(b"\\f"),
            10 => out.extend_from_slice(b"\\n"),
            13 => out.extend_from_slice(b"\\r"),
            9 => out.extend_from_slice(b"\\t"),
            _ => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[(b >> 4) as usize]);
                out.push(HEX[(b & 0xF) as usize]);
            }
        }
        i += 1;
    }
}

fn decode_string_body(line: &[u8], start: usize, decoded: &mut Vec<u8>) -> Option<usize> {
    decoded.clear();
    let mut i = start + 1;
    while i < line.len() {
        let b = line[i];
        if b == b'"' {
            return Some(i + 1);
        } else if b == b'\\' {
            if line.len() - i < 2 {
                return None;
            }
            match line[i + 1] {
                b'"' => {
                    decoded.push(b'"');
                    i += 2;
                }
                b'\\' => {
                    decoded.push(b'\\');
                    i += 2;
                }
                b'/' => {
                    decoded.push(b'/');
                    i += 2;
                }
                b'b' => {
                    decoded.push(8);
                    i += 2;
                }
                b'f' => {
                    decoded.push(12);
                    i += 2;
                }
                b'n' => {
                    decoded.push(10);
                    i += 2;
                }
                b'r' => {
                    decoded.push(13);
                    i += 2;
                }
                b't' => {
                    decoded.push(9);
                    i += 2;
                }
                b'u' => {
                    if line.len() - i < 6 {
                        return None;
                    }
                    let u1 = parse_u16_hex(&line[i + 2..i + 6])?;
                    if (0xD800..=0xDBFF).contains(&u1) {
                        if line.len() - i < 12 || line[i + 6] != b'\\' || line[i + 7] != b'u' {
                            return None;
                        }
                        let u2 = parse_u16_hex(&line[i + 8..i + 12])?;
                        if !(0xDC00..=0xDFFF).contains(&u2) {
                            return None;
                        }
                        let cp = 0x10000 + ((u1 - 0xD800) << 10) + (u2 - 0xDC00);
                        push_utf8(cp, decoded);
                        i += 12;
                    } else if (0xDC00..=0xDFFF).contains(&u1) {
                        return None;
                    } else {
                        push_utf8(u1, decoded);
                        i += 6;
                    }
                }
                _ => return None,
            }
        } else if b < 32 {
            return None;
        } else {
            decoded.push(b);
            i += 1;
        }
    }
    None
}

fn parse_json_string(
    line: &[u8],
    start: usize,
    sanitize: bool,
    out: &mut Vec<u8>,
    counts: &mut Counts,
    decode_buf: &mut Vec<u8>,
    san_buf: &mut Vec<u8>,
) -> Option<usize> {
    let str_out_start = out.len();
    out.push(b'"');
    let mut i = start + 1;
    let mut seg_start = i;

    if sanitize {
        while i < line.len() && !is_json_stop(line[i]) {
            i += 1;
        }
        if i < line.len() && line[i] == b'"' {
            out.extend_from_slice(&line[seg_start..i + 1]);
            return Some(i + 1);
        }
    }

    let mut local = Counts::default();
    while i < line.len() {
        let b = line[i];
        if b == b'"' {
            if sanitize {
                local.add(sanitize_span(&line[seg_start..i], out));
            } else {
                out.extend_from_slice(&line[seg_start..i]);
            }
            out.push(b'"');
            counts.add(local);
            return Some(i + 1);
        } else if b == b'\\' {
            if line.len() - i < 2 {
                return None;
            }
            match line[i + 1] {
                b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                    if sanitize {
                        local.add(sanitize_span(&line[seg_start..i], out));
                    } else {
                        out.extend_from_slice(&line[seg_start..i]);
                    }
                    out.extend_from_slice(&line[i..i + 2]);
                    i += 2;
                    seg_start = i;
                }
                b'u' => {
                    if sanitize {
                        out.truncate(str_out_start);
                        out.push(b'"');
                        let end_pos = decode_string_body(line, start, decode_buf)?;
                        san_buf.clear();
                        let c = sanitize_span(decode_buf, san_buf);
                        json_escape_bytes(san_buf, out);
                        out.push(b'"');
                        counts.add(c);
                        return Some(end_pos);
                    } else {
                        if line.len() - i < 6 {
                            return None;
                        }
                        let u1 = parse_u16_hex(&line[i + 2..i + 6])?;
                        if (0xD800..=0xDBFF).contains(&u1) {
                            if line.len() - i < 12 || line[i + 6] != b'\\' || line[i + 7] != b'u' {
                                return None;
                            }
                            let u2 = parse_u16_hex(&line[i + 8..i + 12])?;
                            if !(0xDC00..=0xDFFF).contains(&u2) {
                                return None;
                            }
                            out.extend_from_slice(&line[seg_start..i + 12]);
                            i += 12;
                            seg_start = i;
                        } else if (0xDC00..=0xDFFF).contains(&u1) {
                            return None;
                        } else {
                            out.extend_from_slice(&line[seg_start..i + 6]);
                            i += 6;
                            seg_start = i;
                        }
                    }
                }
                _ => return None,
            }
        } else if b < 32 {
            return None;
        } else {
            i += 1;
        }
    }
    None
}

fn skip_ws(line: &[u8], mut i: usize) -> usize {
    while i < line.len() && matches!(line[i], b' ' | b'\t' | b'\r') {
        i += 1;
    }
    i
}

fn parse_number(line: &[u8], start: usize) -> Option<usize> {
    let mut i = start;
    if line[i] == b'-' {
        i += 1;
        if i >= line.len() {
            return None;
        }
    }
    match line[i] {
        b'0' => i += 1,
        b'1'..=b'9' => {
            i += 1;
            while i < line.len() && line[i].is_ascii_digit() {
                i += 1;
            }
        }
        _ => return None,
    }
    if i < line.len() && line[i] == b'.' {
        i += 1;
        if i >= line.len() || !line[i].is_ascii_digit() {
            return None;
        }
        while i < line.len() && line[i].is_ascii_digit() {
            i += 1;
        }
    }
    if i < line.len() && matches!(line[i], b'e' | b'E') {
        i += 1;
        if i < line.len() && matches!(line[i], b'+' | b'-') {
            i += 1;
        }
        if i >= line.len() || !line[i].is_ascii_digit() {
            return None;
        }
        while i < line.len() && line[i].is_ascii_digit() {
            i += 1;
        }
    }
    Some(i)
}

fn sanitize_jsonl_line(
    line: &[u8],
    out: &mut Vec<u8>,
    decode_buf: &mut Vec<u8>,
    san_buf: &mut Vec<u8>,
) -> (bool, Counts) {
    let out_start = out.len();
    if std::str::from_utf8(line).is_err() {
        return (false, Counts::default());
    }
    let mut stack = [0u8; MAX_JSON_DEPTH];
    let mut depth = 0usize;
    let mut counts = Counts::default();
    let mut state = 0u8; // 0=VAL, 1=OBJ_KEY_OR_CLOSE, 2=OBJ_KEY, 3=ARR_VAL_OR_CLOSE, 4=AFTER_VAL
    let mut i = 0usize;

    while i <= line.len() {
        let ws = skip_ws(line, i);
        if ws > i {
            out.extend_from_slice(&line[i..ws]);
            i = ws;
        }
        match state {
            4 => {
                if depth == 0 {
                    if i == line.len() {
                        out.push(b'\n');
                        return (true, counts);
                    }
                    out.truncate(out_start);
                    return (false, Counts::default());
                }
                if i >= line.len() {
                    out.truncate(out_start);
                    return (false, Counts::default());
                }
                let top = stack[depth - 1];
                let b = line[i];
                if top == 1 {
                    if b == b',' {
                        out.push(b',');
                        i += 1;
                        state = 2;
                    } else if b == b'}' {
                        out.push(b'}');
                        depth -= 1;
                        i += 1;
                    } else {
                        out.truncate(out_start);
                        return (false, Counts::default());
                    }
                } else if b == b',' {
                    out.push(b',');
                    i += 1;
                    state = 0;
                } else if b == b']' {
                    out.push(b']');
                    depth -= 1;
                    i += 1;
                } else {
                    out.truncate(out_start);
                    return (false, Counts::default());
                }
            }
            1 | 2 => {
                if i >= line.len() {
                    out.truncate(out_start);
                    return (false, Counts::default());
                }
                let b = line[i];
                if state == 1 && b == b'}' {
                    out.push(b'}');
                    depth -= 1;
                    i += 1;
                    state = 4;
                } else if b == b'"' {
                    let Some(after_key) = parse_json_string(line, i, false, out, &mut counts, decode_buf, san_buf) else {
                        out.truncate(out_start);
                        return (false, Counts::default());
                    };
                    let colon = skip_ws(line, after_key);
                    if colon >= line.len() || line[colon] != b':' {
                        out.truncate(out_start);
                        return (false, Counts::default());
                    }
                    out.extend_from_slice(&line[after_key..colon + 1]);
                    i = colon + 1;
                    state = 0;
                } else {
                    out.truncate(out_start);
                    return (false, Counts::default());
                }
            }
            3 => {
                if i >= line.len() {
                    out.truncate(out_start);
                    return (false, Counts::default());
                }
                if line[i] == b']' {
                    out.push(b']');
                    depth -= 1;
                    i += 1;
                    state = 4;
                } else {
                    state = 0;
                }
            }
            _ => {
                if i >= line.len() {
                    out.truncate(out_start);
                    return (false, Counts::default());
                }
                let b = line[i];
                match b {
                    b'{' => {
                        if depth >= MAX_JSON_DEPTH {
                            out.truncate(out_start);
                            return (false, Counts::default());
                        }
                        out.push(b'{');
                        stack[depth] = 1;
                        depth += 1;
                        i += 1;
                        state = 1;
                    }
                    b'[' => {
                        if depth >= MAX_JSON_DEPTH {
                            out.truncate(out_start);
                            return (false, Counts::default());
                        }
                        out.push(b'[');
                        stack[depth] = 0;
                        depth += 1;
                        i += 1;
                        state = 3;
                    }
                    b'"' => {
                        let Some(after) = parse_json_string(line, i, true, out, &mut counts, decode_buf, san_buf) else {
                            out.truncate(out_start);
                            return (false, Counts::default());
                        };
                        i = after;
                        state = 4;
                    }
                    b't' if line.len() - i >= 4 && &line[i..i + 4] == b"true" => {
                        out.extend_from_slice(b"true");
                        i += 4;
                        state = 4;
                    }
                    b'f' if line.len() - i >= 5 && &line[i..i + 5] == b"false" => {
                        out.extend_from_slice(b"false");
                        i += 5;
                        state = 4;
                    }
                    b'n' if line.len() - i >= 4 && &line[i..i + 4] == b"null" => {
                        out.extend_from_slice(b"null");
                        i += 4;
                        state = 4;
                    }
                    b'-' | b'0'..=b'9' => {
                        let Some(after) = parse_number(line, i) else {
                            out.truncate(out_start);
                            return (false, Counts::default());
                        };
                        out.extend_from_slice(&line[i..after]);
                        i = after;
                        state = 4;
                    }
                    _ => {
                        out.truncate(out_start);
                        return (false, Counts::default());
                    }
                }
            }
        }
    }
    out.truncate(out_start);
    (false, Counts::default())
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: rust-streaming-baseline <in> <out> <receipt>");
        std::process::exit(2);
    }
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
    let mut out_buf = Vec::with_capacity(65536 * 2);
    let mut decode_buf = Vec::new();
    let mut san_buf = Vec::new();

    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).unwrap();
        if n == 0 {
            break;
        }
        total_bytes += n as u64;
        total_records += 1;
        let slice = if line.last() == Some(&b'\n') {
            &line[..line.len() - 1]
        } else {
            &line[..]
        };
        let (ok, c) = sanitize_jsonl_line(slice, &mut out_buf, &mut decode_buf, &mut san_buf);
        if ok {
            passed += 1;
            counts.add(c);
            if out_buf.len() >= 65536 {
                writer.write_all(&out_buf).unwrap();
                out_buf.clear();
            }
        } else {
            quarantined += 1;
        }
    }
    if !out_buf.is_empty() {
        writer.write_all(&out_buf).unwrap();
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
