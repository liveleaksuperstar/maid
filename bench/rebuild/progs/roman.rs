// roman: converts between Roman numerals and integers, one value per stdin line.
// A line of digits (1..3999) prints its numeral; a numeral prints its value. Only canonical
// numerals are accepted (IIII, IL, VX, MMMM are rejected): the input must equal what its value
// would print as. Lower case is accepted. Bad lines print "invalid: <line>".
// With -s, prints at the end "sum N" of all valid values. Exit 0, or 1 if any line was invalid.
use std::io::{self, BufRead, Write};

const TABLE: [(u32, &str); 13] = [
    (1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"),
    (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I"),
];

// @fn to_roman | in: n (1..3999) | out: the canonical numeral for n | fx: allocates a String
fn to_roman(mut n: u32) -> String {
    let mut s = String::new();
    for &(v, sym) in TABLE.iter() {
        while n >= v {
            s.push_str(sym);
            n -= v;
        }
    }
    s
}

// @fn digit | in: c (character) | out: Some(value) for I V X L C D M (either case), else None | fx: none
fn digit(c: char) -> Option<u32> {
    match c.to_ascii_uppercase() {
        'I' => Some(1), 'V' => Some(5), 'X' => Some(10), 'L' => Some(50),
        'C' => Some(100), 'D' => Some(500), 'M' => Some(1000), _ => None,
    }
}

// @fn from_roman | in: s (text) | out: Some(value) if s is a canonical numeral of 1..3999, else None | fx: none (rejects non-canonical by re-encoding the value and comparing)
fn from_roman(s: &str) -> Option<u32> {
    let vals: Option<Vec<u32>> = s.chars().map(digit).collect();
    let vals = vals?;
    if vals.is_empty() { return None; }
    // a smaller value before a larger one is subtracted (IV = 4)
    let mut t: i64 = 0;
    for i in 0..vals.len() {
        let v = vals[i] as i64;
        if i + 1 < vals.len() && vals[i] < vals[i + 1] { t -= v } else { t += v }
    }
    if t < 1 || t > 3999 { return None; }
    let t = t as u32;
    if to_roman(t) != s.to_ascii_uppercase() { return None; }
    Some(t)
}

// @fn main | in: argv (-s) ; stdin (lines) | out: exit 0, 1 if any line was invalid, 2 on bad usage | fx: prints the conversion or "invalid: <line>" per line, and "sum N" with -s
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let sum_mode = match args.as_slice() {
        [] => false,
        [a] if a == "-s" => true,
        _ => { eprintln!("usage: roman [-s]"); std::process::exit(2); }
    };
    let stdin = io::stdin();
    let out = io::stdout();
    let mut out = out.lock();
    let (mut sum, mut bad) = (0u64, false);
    for line in stdin.lock().lines() {
        let line = match line { Ok(l) => l, Err(_) => break };
        let t = line.trim();
        if t.is_empty() { continue; }
        let ok = if t.bytes().all(|b| b.is_ascii_digit()) {
            match t.parse::<u32>() {
                Ok(n) if (1..=3999).contains(&n) => { writeln!(out, "{}", to_roman(n)).unwrap(); sum += n as u64; true }
                _ => false,
            }
        } else if let Some(v) = from_roman(t) {
            writeln!(out, "{}", v).unwrap(); sum += v as u64; true
        } else { false };
        if !ok { writeln!(out, "invalid: {}", t).unwrap(); bad = true; }
    }
    if sum_mode { writeln!(out, "sum {}", sum).unwrap(); }
    std::process::exit(if bad { 1 } else { 0 });
}
