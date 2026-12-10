use std::collections::HashMap;
use std::env;
use std::fs;
fn checksum(data: &[u8]) -> u32 { let mut h: u32 = 0x811c9dc5; for b in data { h ^= *b as u32; h = h.wrapping_mul(0x01000193); } h }
fn decode(data: &mut [u8], key: u8) { for b in data.iter_mut() { *b ^= key; } }
fn main() {
    let args: Vec<String> = env::args().collect();
    let mut m: HashMap<String, u32> = HashMap::new();
    for a in &args { let mut d = fs::read(a).unwrap_or_default(); decode(&mut d, 0x5a); m.insert(a.clone(), checksum(&d)); }
    for (k, v) in &m { println!("{k}: {v:08x}"); }
    if m.len() > 3 { std::process::exit(2); }
}
