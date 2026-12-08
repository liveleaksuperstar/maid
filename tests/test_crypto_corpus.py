"""A small crypto corpus, CRE-style: each cipher built -O0 and -O3, stripped, some with masked or
generated tables. Scores whether maid names the algorithm (exactly, or only as a family) and finds
the key. Run with -s to see the table."""

import os
import shutil
import subprocess

import pytest

from maid import cipherref
from maid.binary import Binary
from maid.db import connect
from maid.evidence import EvidenceStore
from maid.tools import Tools

if shutil.which("gcc") is None:
    pytest.skip("gcc not available", allow_module_level=True)

SBOX = ", ".join(f"0x{b:02x}" for b in cipherref.SBOX)
MASKED = ", ".join(f"0x{b ^ 0x5a:02x}" for b in cipherref.SBOX)
KEY = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
PLAIN = b"attack at dawn! meet at the dock"
CT = b"".join(cipherref.aes_encrypt_block(KEY, PLAIN[i:i + 16]) for i in (0, 16))
C = lambda b: ", ".join(f"0x{x:02x}" for x in b)  # noqa: E731

USE = """
volatile unsigned char sink;
int main(int argc, char **argv) { unsigned char b[32] = {0}; b[0] = argc; run(b); sink = b[1]; return b[2]; }
"""

CORPUS = {
    # name: (source, exact cues, family-only cues)
    "aes": (f"""
static const unsigned char sbox[256] = {{{SBOX}}};
static const unsigned char rcon[10] = {{0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36}};
const unsigned char key[16] = {{{C(KEY)}}};
const unsigned char ct[32] = {{{C(CT)}}};
__attribute__((noinline)) void run(unsigned char *s) {{
    unsigned char rk[16];
    for (int i = 0; i < 16; i++) rk[i] = key[i] ^ rcon[i % 10] ^ ct[i];
    for (int r = 0; r < 10; r++) for (int i = 0; i < 16; i++) s[i] = sbox[s[i] ^ rk[i]];
}}""" + USE, {"AES_RCON"}, {"AES_SBOX"}),
    "aes_masked": (f"""
static unsigned char sbox[256] = {{{MASKED}}};
__attribute__((noinline)) void run(unsigned char *s) {{
    for (int i = 0; i < 256; i++) sbox[i] ^= 0x5a;
    for (int i = 0; i < 16; i++) s[i] = sbox[s[i]];
}}""" + USE, set(), {"AES_SBOX_XOR"}),
    "aes_generated": ("""
static unsigned char sbox[256];
static unsigned char xt(unsigned char a) { return (unsigned char)((a << 1) ^ ((a & 0x80) ? 0x1b : 0)); }
__attribute__((noinline)) void run(unsigned char *s) {
    unsigned char p = 1, q = 1;
    do {
        p = p ^ xt(p);
        q ^= q << 1; q ^= q << 2; q ^= q << 4; if (q & 0x80) q ^= 0x09;
        unsigned char x = q ^ (unsigned char)((q << 1) | (q >> 7)) ^ (unsigned char)((q << 2) | (q >> 6))
            ^ (unsigned char)((q << 3) | (q >> 5)) ^ (unsigned char)((q << 4) | (q >> 4));
        sbox[p] = x ^ 0x63;
    } while (p != 1);
    sbox[0] = 0x63;
    for (int i = 0; i < 16; i++) s[i] = sbox[s[i]];
}""" + USE, {"AES_SBOX_GEN"}, set()),
    "sm4": ("""
static const unsigned char sbox[16] = {0xd6,0x90,0xe9,0xfe,0xcc,0xe1,0x3d,0xb7,0x16,0xb6,0x14,0xc2,0x28,0xfb,0x2c,0x05};
static const unsigned int fk[4] = {0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc};
__attribute__((noinline)) void run(unsigned char *s) {
    for (int i = 0; i < 16; i++) s[i] = sbox[s[i] & 15] ^ (unsigned char)fk[i & 3];
}""" + USE, {"SM4_SBOX", "SM4_FK"}, set()),
    "des": ("""
static const unsigned char ip[64] = {58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,
    64,56,48,40,32,24,16,8,57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7};
static const unsigned char s1[16] = {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7};
__attribute__((noinline)) void run(unsigned char *s) {
    for (int i = 0; i < 16; i++) s[i] = s1[s[ip[i] % 16] & 15];
}""" + USE, {"DES_IP", "DES_SBOX1"}, set()),
    "chacha": ("""
#include <string.h>
__attribute__((noinline)) void run(unsigned char *s) {
    unsigned int st[4];
    memcpy(st, "expand 32-byte k", 16);
    for (int i = 0; i < 16; i++) s[i] ^= ((unsigned char *)st)[i];
}""" + USE, {"CHACHA_SIGMA"}, set()),
    "tea": ("""
__attribute__((noinline)) void run(unsigned char *b) {
    unsigned int *v = (unsigned int *)b, s = 0, k[4] = {1, 2, 3, 4};
    for (int i = 0; i < 32; i++) {
        s += 0x9e3779b9;
        v[0] += ((v[1] << 4) + k[0]) ^ (v[1] + s) ^ ((v[1] >> 5) + k[1]);
        v[1] += ((v[0] << 4) + k[2]) ^ (v[0] + s) ^ ((v[0] >> 5) + k[3]);
    }
}""" + USE, {"TEA_ROUND"}, {"TEA_DELTA", "TEA_DELTA_NEG"}),
    "rc4": ("""
__attribute__((noinline)) void run(unsigned char *b) {
    unsigned char S[256]; int j = 0;
    for (int i = 0; i < 256; i++) S[i] = i;
    for (int i = 0; i < 256; i++) { j = (j + S[i] + b[i % 16]) & 255; unsigned char t = S[i]; S[i] = S[j]; S[j] = t; }
    for (int i = 0; i < 16; i++) b[i] ^= S[i];
}""" + USE, set(), set()),
}


def build(tmp_path, name, src, opt):
    c = tmp_path / f"{name}.c"
    c.write_text(src)
    exe = str(tmp_path / f"{name}{opt}")
    subprocess.run(["gcc", opt, "-s", "-o", exe, str(c)], check=True)
    return exe


def test_crypto_corpus(tmp_path, capsys):
    rows, scores = [], {"exact": 0, "family": 0, "missed": 0}
    for name, (src, exact, family) in CORPUS.items():
        for opt in ("-O0", "-O3"):
            hits = {r.name for r, _, _ in Binary(build(tmp_path, name, src, opt)).sig_hits()}
            got = "exact" if exact and exact & hits else "family" if family & hits else "missed"
            scores[got] += 1
            rows.append(f"{name:14} {opt}  {got:7} {', '.join(sorted(hits)) or '-'}")
    with capsys.disabled():
        print("\n" + "\n".join(rows) + f"\n{scores}")
    # Known misses: rc4 has no constant at all, and at -O0 the generated AES S-box keeps xtime (0x1b)
    # in its own function, too far from the affine 0x63 for the idiom window.
    assert scores["missed"] <= 3, rows
    assert scores["exact"] >= 10, rows


def test_key_located_and_decrypted(tmp_path):
    exe = build(tmp_path, "aes", CORPUS["aes"][0], "-O1")
    exe_sym = exe + ".sym"
    subprocess.run(["gcc", "-O1", "-o", exe_sym, str(tmp_path / "aes.c")], check=True)
    b = Binary(exe_sym)
    tools = Tools(b, EvidenceStore(connect(str(tmp_path / "k.db")), b.sha256))
    sym = {n: (a, size) for a, (n, size) in b.symbols.items()}
    run = sym["run"]
    rec = tools.store.get(tools.crypto_keys(run[0], run[0] + run[1]))
    nm = dict(reversed(ln.split()[::2]) for ln in subprocess.run(
        ["nm", exe_sym], capture_output=True, text=True, check=True).stdout.splitlines() if len(ln.split()) == 3)
    key, ct = int(nm["key"], 16), int(nm["ct"], 16)
    found = {r["addr"] for r in rec["result"]}
    assert key in found and ct in found, rec["text"]
    out = tools.store.get(tools.crypto_try("aes-ecb", key, 16, ct, 32, None))
    assert 'output text: "attack at dawn! meet at the dock"' in out["text"], out["text"]
