// Diverse bench 9 (Rust, no_std, opt-level 1): a fixed ring buffer fed by a small command parser.
// Held out: never used in tests/ or to write a rule, a note or a prompt.
#![no_std]
#![no_main]

use core::panic::PanicInfo;

extern "C" {
    fn printf(fmt: *const u8, ...) -> i32;
    fn getchar() -> i32;
    fn abort() -> !;
}

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    unsafe { abort() }
}

// libcore's prebuilt unwinding tables name this symbol; with panic=abort it is never called
#[no_mangle]
pub extern "C" fn rust_eh_personality() {}

const CAP: usize = 8;

struct Ring {
    buf: [u32; CAP],
    head: usize, // next slot to write
    len: usize,
    dropped: u32,
}

enum Cmd {
    Push(u32),
    Pop,
    Sum,
    Clear,
    Bad,
}

impl Ring {
    // when full, the oldest value is overwritten and counted as dropped
    #[inline(never)]
    fn push(&mut self, v: u32) {
        self.buf[self.head] = v;
        self.head = (self.head + 1) % CAP;
        if self.len == CAP {
            self.dropped += 1;
        } else {
            self.len += 1;
        }
    }

    // oldest first
    #[inline(never)]
    fn pop(&mut self) -> Option<u32> {
        if self.len == 0 {
            return None;
        }
        let tail = (self.head + CAP - self.len) % CAP;
        self.len -= 1;
        Some(self.buf[tail])
    }

    // saturating sum of what is held
    #[inline(never)]
    fn sum(&self) -> u32 {
        let mut s: u32 = 0;
        for i in 0..self.len {
            s = s.saturating_add(self.buf[(self.head + CAP - 1 - i) % CAP]);
        }
        s
    }
}

// "+123" push, "-" pop, "=" sum, "c" clear; a number over u32 is Bad
#[inline(never)]
fn parse(line: &[u8]) -> Cmd {
    match line.first() {
        Some(b'+') => {
            let mut v: u32 = 0;
            if line.len() == 1 {
                return Cmd::Bad;
            }
            for &c in &line[1..] {
                if !c.is_ascii_digit() {
                    return Cmd::Bad;
                }
                v = match v.checked_mul(10).and_then(|x| x.checked_add((c - b'0') as u32)) {
                    Some(x) => x,
                    None => return Cmd::Bad,
                };
            }
            Cmd::Push(v)
        }
        Some(b'-') if line.len() == 1 => Cmd::Pop,
        Some(b'=') if line.len() == 1 => Cmd::Sum,
        Some(b'c') if line.len() == 1 => Cmd::Clear,
        _ => Cmd::Bad,
    }
}

#[inline(never)]
fn read_line(buf: &mut [u8; 32]) -> Option<usize> {
    let mut n = 0;
    loop {
        let c = unsafe { getchar() };
        if c < 0 {
            return if n > 0 { Some(n) } else { None };
        }
        if c == b'\n' as i32 {
            return Some(n);
        }
        if n < buf.len() {
            buf[n] = c as u8;
            n += 1;
        }
    }
}

#[no_mangle]
pub extern "C" fn main() -> i32 {
    let mut ring = Ring { buf: [0; CAP], head: 0, len: 0, dropped: 0 };
    let mut line = [0u8; 32];
    let mut bad = 0;
    while let Some(n) = read_line(&mut line) {
        match parse(&line[..n]) {
            Cmd::Push(v) => ring.push(v),
            Cmd::Pop => match ring.pop() {
                Some(v) => unsafe { printf(b"pop %u\n\0".as_ptr(), v); },
                None => unsafe { printf(b"empty\n\0".as_ptr()); },
            },
            Cmd::Sum => unsafe { printf(b"sum %u of %u\n\0".as_ptr(), ring.sum(), ring.len as u32); },
            Cmd::Clear => { ring.len = 0; ring.head = 0; }
            Cmd::Bad => bad += 1,
        }
    }
    unsafe { printf(b"dropped %u bad %d\n\0".as_ptr(), ring.dropped, bad); }
    if bad > 0 { 1 } else { 0 }
}
